//! Actuator state machine: slot map, ready queue, per-Sub gate, global semaphore.
//!
//! All mutations happen on the controller thread. Each step's wait thread reports a [`Reaped`]
//! through the state's `reap_tx`; the controller's run pulls it off its receiver and routes it to
//! [`ActuatorState::handle_reap`].
//!
//! `ready_queue` orders slots that want to spawn — submit-FIFO. The `in_ready_queue` flag dedups: a
//! key already queued (e.g., a slot whose pending was just replaced) doesn't get pushed twice.
//!
//! # Programs, cursors, and accounting
//!
//! An [`Effect`] carries an [`specter_core::ActionProgram`]: a flat `Box<[ProgramOp]>` walked by a
//! `u32` cursor. Each op carries a [`SpawnBody`](specter_core::program::SpawnBody) (the stages it
//! spawns, one for an exec) plus explicit `on_ok` / `on_failed` branch targets — dispatch after a
//! reap is a single [`ProgramOp::target`] lookup on the outcome. The actuator walks the program with
//! stop-on-failure semantics encoded by the lowering pass (Exec/Pipe `on_failed = Terminate`;
//! predicate `on_failed` ≠ Terminate so the predicate outcome doesn't propagate).
//!
//! - **Per plan**: the diff file and the Sub's place at the gate, both carried by the [`Plan`] from
//!   [`ActuatorState::start_plan`] to [`ActuatorState::finish`].
//! - **Per step**: the permit, the processes and the wait thread, from [`ActuatorState::spawn_step`]
//!   to the step's reap; the wait thread releases the permit.
//! - **One completion per Effect**, sent by [`ActuatorState::finish`], the one place a plan ends:
//!   the engine counts Effects, not steps.
//!
//! Between two steps a plan parks in its slot when its step's reap finds no permit for the next.
//! The pump resumes a parked plan ahead of a fresh one: it is the same program, already admitted,
//! so it passes the per-Sub gate it holds, though not the permit cap.

use super::SubprocessActuator;
use crate::EffectCompleteSender;
use crate::permits::{Permit, Permits};
use crate::pipe;
use crate::resolve;
use crate::spawner::{ChildSignaler, ChildWaiter, SpawnHandles, Spawner};
use crate::timer::{self, TimerContext};
use crate::tmp::DiffTmpFile;
use crossbeam::channel::Sender;
use specter_core::program::{BranchTarget, ProgramOp};
use specter_core::{
    DedupKey, Effect, EffectCompletion, EffectOutcome, ProfileId, SubId, Termination,
};
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::thread;
use std::time::SystemTime;

/// Why a step could not start. The warn line that synthesises its `Failed` carries it, so an operator
/// triaging "this predicate took the else-branch unexpectedly" can match it against the cause's own
/// `error!` line and tell "predicate binary missing" from "predicate exited 1".
///
/// **Not part of the engine wire format.** `EffectOutcome::Failed` carries no cause; the dispatch
/// reads only the op's `on_failed` edge, so a predicate that cannot start and one that exits non-zero
/// take the same branch.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum SpawnFailureCause {
    /// A stage's argv / env could not be rendered ([`crate::resolve::ResolveError`]), so no process
    /// of the step was spawned.
    Resolver,
    /// OS-level process spawn failed — [`crate::spawner::Spawner::spawn`] returned an error (ENOENT
    /// on the binary, EAGAIN, EMFILE, …), having rolled back every stage it had spawned.
    OsSpawn,
    /// `thread::Builder::spawn` for the wait thread failed. The step's processes are alive but their
    /// [`crate::spawner::ChildWaiter`] went with the thread's closure; [`reap_orphan`] SIGKILLs and
    /// reaps them before this discriminant surfaces.
    WaitThread,
}

/// A step of a plan ended: the pool's own message, from the step's wait thread to the controller.
pub(super) struct Reaped {
    key: DedupKey,
    outcome: EffectOutcome,
}

/// One Effect's program on its way through the pool: the Effect, the step its walk stands at, the
/// diff file every step reads, and its Sub's place at the gate. Moved, never shared, and ended once,
/// by [`ActuatorState::finish`].
struct Plan {
    effect: Effect,
    cursor: u32,
    diff: Option<DiffTmpFile>,
    hold: GateHold,
}

impl Plan {
    const fn key(&self) -> DedupKey {
        self.effect.key()
    }

    fn op(&self) -> &ProgramOp {
        &self.effect.program.ops()[self.cursor as usize]
    }

    /// Drops the plan with nothing sent, its place at the gate forgotten rather than given back.
    fn abandon(self) {
        self.hold.disarm();
    }
}

/// The per-Sub gate: the Subs with a plan in flight, so a Sub's plans run one at a time. A place is
/// taken and given back only through a [`GateHold`].
#[derive(Default)]
struct SubGate(BTreeSet<SubId>);

impl SubGate {
    fn is_held(&self, sub: SubId) -> bool {
        self.0.contains(&sub)
    }

    /// Takes `sub`'s place for a plan about to start; the pump starts none for a Sub whose place is
    /// taken.
    fn take(&mut self, sub: SubId) -> GateHold {
        let free = self.0.insert(sub);
        debug_assert!(free, "a second plan for {sub:?} passed the gate");
        GateHold(sub)
    }

    fn release(&mut self, hold: GateHold) {
        self.0.remove(&hold.disarm());
    }
}

/// A plan's place at its Sub's gate. Only [`SubGate::release`] gives it back, or [`Plan::abandon`]
/// forgets it as its state ends; dropped otherwise, it would hold its Sub out of the pool for good.
/// That drop panics in a debug build and logs at `error` in a release one, where a panic would take
/// the controller, and every command, down with it.
#[must_use]
struct GateHold(SubId);

impl GateHold {
    /// The Sub whose place this is, the hold consumed without its tripwire.
    const fn disarm(self) -> SubId {
        let sub = self.0;
        std::mem::forget(self);
        sub
    }
}

impl Drop for GateHold {
    fn drop(&mut self) {
        // A second panic while one unwinds aborts the process and hides the first.
        if std::thread::panicking() {
            return;
        }
        tracing::error!(sub = ?self.0, "a plan was dropped before it ended; its Sub is held");
        debug_assert!(false, "a plan of {:?} was dropped before it ended", self.0);
    }
}

/// A step's processes as one job: the pid it goes by ([`crate::pipe::join`]: an exec's child, a
/// pipe's last stage) and the signaler a cancel and shutdown address — an exec's child's own, a
/// pipe's [`crate::pipe::CombinedSignaler`] over every stage.
pub(super) struct Job {
    pub(super) pid: u32,
    pub(super) signaler: Arc<dyn ChildSignaler>,
}

/// A plan whose step is running, and the step's job.
struct Running {
    job: Job,
    plan: Plan,
}

/// What a slot's plan is doing: nothing, running a step, or parked between two steps for a permit.
#[derive(Default)]
enum Live {
    #[default]
    Idle,
    Running(Running),
    Parked(Plan),
}

impl Live {
    /// The running plan, taken out and the slot left idle; any other state stays.
    fn take_running(&mut self) -> Option<Plan> {
        match std::mem::take(self) {
            Self::Running(running) => Some(running.plan),
            other => {
                *self = other;
                None
            }
        }
    }
}

/// Per-`DedupKey` slot: its live plan, and the Effect to run next, Latest-coalesced. A submit
/// replaces `pending` alone, so a plan in flight runs all its steps before `pending` starts.
#[derive(Default)]
struct Slot {
    live: Live,
    pending: Option<Effect>,
    in_ready_queue: bool,
}

impl Slot {
    /// Queues the slot under `key` once; the flag is set exactly while the key is in `ready_queue`.
    fn enqueue(&mut self, key: DedupKey, ready_queue: &mut VecDeque<DedupKey>) {
        if !self.in_ready_queue {
            self.in_ready_queue = true;
            ready_queue.push_back(key);
        }
    }
}

/// The pool for one run of its actuator. Besides the slots, the queue and the gates, it holds the
/// run's collaborators, fixed from `run`'s entry to its return: the actuator's settings, the spawner,
/// the engine's completion sink, and the sender every wait thread reports on.
pub(crate) struct ActuatorState<'a> {
    actuator: &'a SubprocessActuator,
    spawner: &'a dyn Spawner,
    engine: &'a dyn EffectCompleteSender,
    reap_tx: Sender<Reaped>,
    slots: BTreeMap<DedupKey, Slot>,
    ready_queue: VecDeque<DedupKey>,
    gate: SubGate,
    permits: Permits,
    /// Scratch deque reused across [`Self::pump`] calls to hold keys blocked this round on permit /
    /// per-Sub gate unavailability. Restored to the ready queue at the end of `pump`. Living on the
    /// state (rather than allocated fresh inside `pump`) amortises the `VecDeque::new()` heap
    /// allocation across high-frequency same-Sub submit bursts. Empty between pump calls; the
    /// `debug_assert!` at pump entry pins the invariant.
    blocked_scratch: VecDeque<DedupKey>,
}

impl<'a> ActuatorState<'a> {
    pub(super) fn new(
        actuator: &'a SubprocessActuator, spawner: &'a dyn Spawner,
        engine: &'a dyn EffectCompleteSender, reap_tx: Sender<Reaped>,
    ) -> Self {
        Self {
            actuator,
            spawner,
            engine,
            reap_tx,
            slots: BTreeMap::new(),
            ready_queue: VecDeque::new(),
            gate: SubGate::default(),
            permits: Permits::new(actuator.concurrency),
            blocked_scratch: VecDeque::new(),
        }
    }

    /// The job of every slot whose plan is running a step.
    pub(super) fn running_jobs(&self) -> impl Iterator<Item = &Job> {
        self.slots.values().filter_map(|slot| match &slot.live {
            Live::Running(running) => Some(&running.job),
            Live::Idle | Live::Parked(_) => None,
        })
    }

    pub(super) fn has_running(&self) -> bool {
        self.running_jobs().next().is_some()
    }

    /// Submit handler — enqueue or coalesce, then pump. The newest Effect is its slot's next; a plan
    /// in flight, running or parked, runs to its end first.
    pub(super) fn handle_submit(&mut self, effect: Effect) {
        let key = effect.key();
        tracing::trace!(?key, "submit");
        let slot = self.slots.entry(key).or_default();
        slot.pending = Some(effect);
        if matches!(slot.live, Live::Idle) {
            slot.enqueue(key, &mut self.ready_queue);
        }
        self.pump();
    }

    /// Reap handler — the reaped step's plan takes the edge its outcome selects, then the pump runs.
    /// In that order, so the reaped plan can take the permit its step just freed before `pump` hands
    /// it to another (plan-atomicity under contention).
    ///
    /// A reap with no plan running in its slot names nothing: the wait thread of every step is its
    /// one reporter, so it would mean a reap delivered twice, a controller breach. It is logged and
    /// dropped, and changes nothing.
    pub(super) fn handle_reap(&mut self, Reaped { key, outcome }: Reaped) {
        match self.take_running(key) {
            Some(plan) => {
                if let Some((next, permit)) = self.advance(plan, outcome) {
                    self.spawn(next, permit);
                }
            }
            None => tracing::error!(?key, ?outcome, "a reap names no running plan; dropped"),
        }
        self.pump();
    }

    /// Engine-driven per-profile abandon of in-flight effects.
    ///
    /// Sole caller: the controller's `effects_rx` arm on [`specter_core::EffectOp::Cancel`], fed by
    /// the engine's `handle_gate_deadline` emission. The engine is the authority on what's worth
    /// running; this handler is the obeyer.
    ///
    /// **Per matching slot** (slots whose [`DedupKey::profile`] equals `profile`):
    ///
    /// - A running job is sent SIGTERM and left in place, for its reap to end its plan through
    ///   [`Self::finish`]; the slot's `pending`, work the engine has given up on and would not track,
    ///   goes. The signaler short-circuits on `is_dead`, so a race with a natural reap is benign.
    /// - A plan parked between its steps ends at once through [`Self::finish`], `Failed`, giving
    ///   its Sub's place at the gate back.
    /// - Every slot but a running one goes, its `pending` with it.
    ///
    /// Either completion reaches an engine past its gate deadline, which routes it to
    /// `EffectCompleteOutsideAwaiting`. Nothing waits on what the cancel frees — a parked plan holds
    /// no permit, and every key of a Sub is its Profile's — so no pump follows.
    ///
    /// **Ready-queue cleanup is load-bearing.** A cancelled key left queued would be queued a second
    /// time by its slot's next submit, and the pump would find that slot running at the second.
    ///
    /// **Idempotent.** Cancel for a profile with no in-flight effects is a no-op: the filter produces
    /// an empty key set, the `retain` walks the queue with no removals, no signals fire.
    pub(super) fn handle_cancel(&mut self, profile: ProfileId) {
        // Snapshot matching keys before mutation — iterating `self.slots` and mutating individual
        // slots in the same scope would alias. The collected `Vec` is bounded by the number of
        // matching slots (≤ concurrency), so the heap allocation is small and rare. `DedupKey` is
        // `Copy`, so the collect is a memcpy of slotmap-keyed handles, not an unbounded clone.
        let keys: Vec<DedupKey> =
            self.slots.keys().filter_map(|k| (k.profile() == profile).then_some(*k)).collect();
        if keys.is_empty() {
            return;
        }

        for key in &keys {
            // A missing slot rather than an `expect`: the snapshot was taken immediately above on
            // the same controller thread, but this keeps `handle_cancel` total against any future
            // refactor that touches the slot map between snapshot and iteration.
            let Entry::Occupied(mut entry) = self.slots.entry(*key) else {
                continue;
            };
            if let Live::Running(Running { job, .. }) = &entry.get().live {
                if let Err(e) = job.signaler.signal_term() {
                    // Best-effort: a closed signaler (already-reaped job) is benign; the natural
                    // reap still ends the plan.
                    tracing::debug!(?key, pid = job.pid, ?e, "cancel SIGTERM failed");
                }
                entry.get_mut().pending = None;
            } else if let Live::Parked(plan) = entry.remove().live {
                self.finish(plan, EffectOutcome::Failed(Termination::Internal));
            }
        }

        // Drop every cancelled-profile key from the ready queue. O(N) where N = current queue length,
        // bounded by concurrency plus queue headroom. Cancel is rare (gate-deadline only), so the
        // walk is fine; `retain` preserves the FIFO order of the surviving keys.
        self.ready_queue.retain(|k| k.profile() != profile);

        tracing::debug!(
            ?profile,
            count = keys.len(),
            "handle_cancel: SIGTERM + ready-queue clean complete"
        );
    }

    /// Shutdown-phase reap handler. Ends the plan on the reaped step's outcome — no advance, no
    /// pending re-queue, no follow-on pump — and removes its slot, its pending Effect with it, so
    /// phase 3's SIGKILL fan-out won't re-signal an already-reaped job. A reap with no plan running
    /// is logged and dropped, as in [`Self::handle_reap`].
    pub(super) fn handle_reap_drop(&mut self, Reaped { key, outcome }: Reaped) {
        tracing::trace!(?key, ?outcome, "reap drop");
        let Some(plan) = self.take_running(key) else {
            tracing::error!(?key, ?outcome, "a reap names no running plan; dropped");
            return;
        };
        self.finish(plan, outcome);
        self.slots.remove(&key);
    }

    fn take_running(&mut self, key: DedupKey) -> Option<Plan> {
        self.slots.get_mut(&key).and_then(|slot| slot.live.take_running())
    }

    /// Spawns `plan`'s step at its cursor. A step that cannot start fails there and then, and the
    /// failure takes the step's edge as a reaped outcome would: on to the step it names, spawned
    /// the same way, or to the plan's end. Edges point forward, so the loop ends within the program.
    fn spawn(&mut self, mut plan: Plan, mut permit: Permit) {
        loop {
            match self.spawn_step(&plan, permit) {
                Ok(job) => {
                    let slot =
                        self.slots.get_mut(&plan.key()).expect("a plan's slot outlives the plan");
                    slot.live = Live::Running(Running { job, plan });
                    return;
                }
                Err(cause) => tracing::warn!(
                    key = ?plan.key(),
                    cursor = plan.cursor,
                    ?cause,
                    "synthesised EffectOutcome::Failed (the step could not start); dispatching on its on_failed edge",
                ),
            }
            let Some(next) = self.advance(plan, EffectOutcome::Failed(Termination::Internal))
            else {
                return;
            };
            (plan, permit) = next;
        }
    }

    /// Takes the edge `outcome` selects out of `plan`'s step: to the plan's end, or to the step it
    /// names — handed back with a permit to spawn it on, or parked until one frees.
    #[must_use]
    fn advance(&mut self, mut plan: Plan, outcome: EffectOutcome) -> Option<(Plan, Permit)> {
        let outcome = match plan.op().target(&outcome) {
            BranchTarget::Terminate => outcome,
            // "Branch, not guard": a predicate's own outcome never reaches the plan's end.
            BranchTarget::Escape => EffectOutcome::Ok,
            BranchTarget::Continue(step) => {
                plan.cursor = step.get();
                return match self.permits.try_acquire() {
                    Some(permit) => Some((plan, permit)),
                    None => {
                        self.park(plan);
                        None
                    }
                };
            }
        };
        let key = plan.key();
        self.finish(plan, outcome);
        self.reopen(key);
        None
    }

    /// Ends `plan` with `outcome`, the one place a plan ends: its diff file is unlinked, its
    /// completion sent and its Sub's place at the gate given back. Its slot is the caller's.
    fn finish(&mut self, plan: Plan, outcome: EffectOutcome) {
        let Plan { effect, diff, hold, .. } = plan;
        // Unlinked before the completion is sent: on a watch that holds the temp dir, the unlink is
        // then an event of the run, not one after it.
        drop(diff);
        // A closed sink means the engine is gone; the run sees it through its own exits and stops.
        let _ = self.engine.send(EffectCompletion::of(&effect, outcome));
        self.gate.release(hold);
    }

    /// The slot of a plan that ran to its end serves its pending Effect next, or goes.
    fn reopen(&mut self, key: DedupKey) {
        let slot = self.slots.get_mut(&key).expect("a plan's slot outlives the plan");
        if slot.pending.is_some() {
            slot.enqueue(key, &mut self.ready_queue);
        } else {
            self.slots.remove(&key);
        }
    }

    /// Parks `plan` in its slot until a permit frees; the slot is queued for the pump.
    fn park(&mut self, plan: Plan) {
        let key = plan.key();
        let slot = self.slots.get_mut(&key).expect("a plan's slot outlives the plan");
        slot.live = Live::Parked(plan);
        slot.enqueue(key, &mut self.ready_queue);
    }

    /// Spawn ready slots while permits + per-Sub gates allow.
    ///
    /// A parked plan holds its Sub's place already, so only the permit cap stops it; a fresh one,
    /// started from the slot's `pending`, waits while its Sub's place is taken. Items blocked by
    /// either gate are deferred to a transient buffer and restored at end so FIFO is preserved across
    /// pump invocations; a key short of a permit defers every key behind it too, since all contend
    /// for the same semaphore.
    fn pump(&mut self) {
        debug_assert!(
            self.blocked_scratch.is_empty(),
            "blocked_scratch must be empty at pump entry; previous call must have drained it",
        );
        while let Some(key) = self.ready_queue.pop_front() {
            let Some(slot) = self.slots.get_mut(&key) else {
                continue;
            };
            if matches!(slot.live, Live::Idle) && self.gate.is_held(key.sub()) {
                self.blocked_scratch.push_back(key);
                continue;
            }
            let Some(permit) = self.permits.try_acquire() else {
                self.blocked_scratch.push_back(key);
                self.blocked_scratch.extend(self.ready_queue.drain(..));
                break;
            };
            slot.in_ready_queue = false;
            match std::mem::take(&mut slot.live) {
                Live::Parked(plan) => self.spawn(plan, permit),
                Live::Idle => {
                    let effect =
                        slot.pending.take().expect("a queued idle slot holds its pending Effect");
                    self.start_plan(effect, permit);
                }
                Live::Running(_) => unreachable!("a slot running a step is never queued"),
            }
        }
        // Drain (don't consume) so the deque retains its capacity for the next pump. The flag is
        // already true (we set it when we pushed and only cleared it on successful spawn). Re-stamp
        // it to keep "in queue ⇔ flag set" sealed across future refactors.
        while let Some(k) = self.blocked_scratch.pop_front() {
            let slot = self
                .slots
                .get_mut(&k)
                .expect("deferred slot is present (only the active key can be removed mid-pump)");
            slot.in_ready_queue = true;
            self.ready_queue.push_back(k);
        }
    }

    /// Starts `effect`'s plan with `permit`: its diff file is written and its Sub's place at the
    /// gate taken before the first step spawns, since a step that cannot start may still hand the
    /// plan on to a later step.
    fn start_plan(&mut self, effect: Effect, permit: Permit) {
        // Best-effort: on write failure the steps run without `SPECTER_DIFF_PATH`.
        let diff = effect.diff().and_then(|diff| {
            DiffTmpFile::create(
                &self.actuator.temp_dir,
                self.actuator.pid,
                effect.correlation,
                diff,
            )
            .inspect_err(|e| {
                tracing::warn!(
                    correlation = ?effect.correlation,
                    ?e,
                    "tmp diff write failed; proceeding without SPECTER_DIFF_PATH",
                );
            })
            .ok()
        });
        let hold = self.gate.take(effect.sub);
        self.spawn(Plan { effect, cursor: 0, diff, hold }, permit);
    }

    /// Spawns `plan`'s step at its cursor, the step holding `permit` until its reap, and starts the
    /// wait thread that reports its end. The caller installs the plan as its slot's running one
    /// before the controller next reads its reap receiver, so the thread's `Reaped` cannot arrive
    /// first. A step that cannot start leaves nothing running, and its `permit` is released when
    /// this returns.
    ///
    /// Every stage of the op ([`SpawnBody::stages`](specter_core::program::SpawnBody::stages); an
    /// exec is one) resolves against one `now`, so a pipe's stages agree on `${specter.time}` — the
    /// documented contract pins "the wall-clock instant immediately before the kernel runs the user's
    /// command", which for a pipe is the instant all stages start. A stage the resolver refuses
    /// spawns no stage of its step.
    fn spawn_step(&self, plan: &Plan, permit: Permit) -> Result<Job, SpawnFailureCause> {
        let key = plan.key();
        let cursor = plan.cursor;
        let now = SystemTime::now();
        let cwd = resolve::compute_cwd(&plan.effect);
        let diff_path = plan.diff.as_ref().map(DiffTmpFile::path);
        let stages = plan.op().body().stages();

        let specs = stages
            .iter()
            .map(|stage| {
                resolve::resolve_stage(
                    &plan.effect,
                    stage,
                    now,
                    diff_path,
                    &self.actuator.env_snapshot,
                )
            })
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| {
                tracing::error!(?key, cursor, %e, "resolver error; aborting step");
                SpawnFailureCause::Resolver
            })?;
        let children = self.spawner.spawn(&specs, cwd).map_err(|e| {
            tracing::error!(?key, cursor, ?cwd, ?e, "spawn failed");
            SpawnFailureCause::OsSpawn
        })?;

        // Each timer reads its stage's pid and signaler off one handle, so it names the process it
        // stops. Arming ahead of the wait thread is safe: a timer whose step then fails to start
        // finds its stage reaped at the deadline.
        for (stage, (exec, child)) in stages.iter().zip(&children).enumerate() {
            if let Some(deadline) = exec.timeout() {
                let ctx = TimerContext { key, cursor, stage, pid: child.pid };
                timer::arm_timer(
                    deadline,
                    self.actuator.shutdown_grace,
                    Arc::clone(&child.signaler),
                    ctx,
                );
            }
        }

        let SpawnHandles { pid, waiter, signaler } = pipe::join(key, children);
        let wait_thread = thread::Builder::new()
            // Linux keeps 15 bytes of a thread's name: an 8-byte prefix leaves a 7-digit pid whole.
            .name(format!("act-job-{pid}"))
            .spawn({
                let (signaler, reap_tx) = (Arc::clone(&signaler), self.reap_tx.clone());
                move || wait_loop(waiter, &*signaler, key, permit, &reap_tx)
            });
        if let Err(e) = wait_thread {
            tracing::error!(?key, cursor, pid, ?e, "wait thread spawn failed; killing the step");
            reap_orphan(&*signaler, pid);
            return Err(SpawnFailureCause::WaitThread);
        }
        tracing::debug!(?key, cursor, pid, stages = stages.len(), "spawned step");
        Ok(Job { pid, signaler })
    }
}

impl Drop for ActuatorState<'_> {
    /// The panic net. A `run` unwinding past its shutdown drops its state here with every job still
    /// running, and a shutdown whose last drain timed out leaves the jobs it could not reap. Each
    /// is sent SIGTERM then SIGKILL at once, so its wait thread's `waitpid` returns and the kernel
    /// reaps what is left; the grace and the drain are the shutdown's. Every plan still live, running
    /// or parked, is abandoned: its gate and its engine sink end with the state.
    fn drop(&mut self) {
        for slot in self.slots.values_mut() {
            match std::mem::take(&mut slot.live) {
                Live::Running(Running { job, plan }) => {
                    if let Err(e) = job.signaler.signal_term() {
                        tracing::debug!(pid = job.pid, ?e, "drop-fallback SIGTERM failed");
                    }
                    if let Err(e) = job.signaler.signal_kill() {
                        tracing::debug!(pid = job.pid, ?e, "drop-fallback SIGKILL failed");
                    }
                    plan.abandon();
                }
                Live::Parked(plan) => plan.abandon(),
                Live::Idle => {}
            }
        }
    }
}

/// Kill and reap a step whose wait thread failed to start: its processes are alive, but their waiter
/// went with the thread's closure, so without the reap each would stay a zombie until the daemon
/// exits. Both syscalls are best-effort — errors are logged and swallowed; the caller's synthesised
/// `EffectOutcome::Failed` is what the engine observes. A free function so it is tested without the
/// spawn flow, whose `thread::Builder::spawn` failure is not injectable.
fn reap_orphan(signaler: &dyn ChildSignaler, pid: u32) {
    if let Err(e) = signaler.signal_kill() {
        tracing::warn!(pid, ?e, "orphan SIGKILL failed");
    }
    if let Err(e) = signaler.reap_blocking() {
        tracing::warn!(pid, ?e, "orphan reap_blocking failed");
    }
}

/// Wait-thread body. Block on `waiter.wait()`; on return, publish the dead-ratchet backstop, release
/// the permit, and send a [`Reaped`] to the controller.
///
/// Three orderings are load-bearing:
///
/// 1. The waiter sets `dead = true` (production impl) before returning, so a controller signal racing
///    this thread observes `dead = true` and short-circuits — preventing a stale signal against a
///    reaped (and possibly pid-reused) child. This is the canonical *early* publish.
///
/// 2. [`ChildSignaler::mark_dead`] runs after the `catch_unwind` *unconditionally*, regardless of
///    the wait outcome. This is the additive wrapper-layer backstop: a panicking `wait` impl never
///    reaches its own publish, and even a clean `Err` return can leave a custom impl that publishes
///    only on the happy path racing PID-reuse. Calling `mark_dead` here closes the window at the
///    protocol layer; idempotent against the waiter's own early publish on the happy path. A joined
///    pipe's signaler is its [`crate::pipe::CombinedSignaler`], so the call reaches every stage's
///    flag; each stage's own thread inside [`crate::pipe::PipeWaiter`] backstops its stage as well.
///
/// 3. Permit release precedes the report. Spawns for *other* Subs can dispatch immediately on the
///    freed permit even if the reap channel is briefly saturated. Spawns for the *same* Sub still
///    wait for the controller to end the plan and give back its place at the gate when it handles
///    the `Reaped` — by design (per-Sub serialization). The brief window between `drop(permit)` and
///    `handle_reap` is benign: same-Sub items defer one extra pump cycle, no over-spawning.
///
/// The thread holds nothing of the plan: the plan, its diff file with it, stays on the controller,
/// which ends it, so a wait-thread panic caught here cannot unlink the file early.
fn wait_loop(
    waiter: Box<dyn ChildWaiter>, signaler: &dyn ChildSignaler, key: DedupKey, permit: Permit,
    reap_tx: &Sender<Reaped>,
) {
    let outcome = match std::panic::catch_unwind(AssertUnwindSafe(|| waiter.wait())) {
        Ok(Ok(o)) => o,
        Ok(Err(e)) => {
            tracing::warn!(?key, ?e, "wait failed");
            EffectOutcome::Failed(Termination::Internal)
        }
        Err(_) => {
            tracing::error!(?key, "wait panicked");
            EffectOutcome::Failed(Termination::Internal)
        }
    };
    // Backstop publish: idempotent against the waiter's own happy-path mark. Closes the PID-reuse
    // window even when the impl panicked before reaching its own write site. See comment 2 above
    // for the full ordering contract.
    signaler.mark_dead();
    drop(permit);
    if let Err(e) = reap_tx.send(Reaped { key, outcome }) {
        // The controller has shut down ahead of us (post-shutdown orphan: the run's reap receiver
        // dropped with it; the wait thread is the only `Reaped` writer). The reap is no longer
        // interesting — emit at `debug!` so a future refactor that splits the controller /
        // reap-channel lifetime is observable in operator logs instead of silently swallowed.
        tracing::debug!(?key, ?e, "reap_tx send after controller exit");
    }
}

#[cfg(test)]
mod tests {
    //! The state machine driven through its handlers, against the testkit spawner: what each handler
    //! leaves in the slots, the gate and the queue, which the controller harness in `pool.rs` cannot
    //! see.
    use super::super::{SHUTDOWN_GRACE, SubprocessActuator};
    use super::{ActuatorState, Live, Plan, Reaped, Slot};
    use crate::env::EnvSnapshot;
    use crate::spawner::{ChildWaiter, Spawner, StageSpec};
    use crate::testkit::{MockSpawner, SignalRecord};
    use crate::{EffectCompleteSender, SendError};
    use compact_str::CompactString;
    use crossbeam::channel::{Receiver, Sender, bounded, unbounded};
    use specter_core::program::{BranchTarget, ProgramBuilder, SpawnBody};
    use specter_core::{
        ActionProgram, ArgPart, ArgTemplate, CorrelationId, DedupKey, Diff, Effect, EffectCommon,
        EffectCompletion, EffectOutcome, ExecAction, Input, ProfileId, ResourceId, ResourceKind,
        SubId, Termination,
    };
    use std::io;
    use std::num::NonZeroUsize;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    const fn nz(n: usize) -> NonZeroUsize {
        NonZeroUsize::new(n).expect("test setup: n must be non-zero")
    }

    /// Test adapter that lifts an [`EffectCompletion`] envelope into the engine-side
    /// `Input::EffectComplete` so the test's `Receiver<Input>` continues to observe completions in
    /// the engine's vocabulary. Mirrors the bin's [`WakingEffectCompleteSender`] without dragging
    /// in the bin's transport identity.
    ///
    /// [`WakingEffectCompleteSender`]: # "in specter-bin"
    struct TestEngineIn(Sender<Input>);
    impl EffectCompleteSender for TestEngineIn {
        fn send(&self, completion: EffectCompletion) -> Result<(), SendError> {
            self.0.send(Input::EffectComplete(completion)).map_err(|_| SendError::Disconnected)
        }
    }

    /// What a test's state runs against, built once: an actuator with an empty env snapshot, the
    /// testkit spawner, and an engine sink whose completions arrive on `completions`.
    struct Rig {
        actuator: SubprocessActuator,
        spawner: MockSpawner,
        engine: TestEngineIn,
        completions: Receiver<Input>,
    }

    impl Rig {
        fn new(concurrency: usize) -> Self {
            let (tx, completions) = unbounded();
            Self {
                actuator: SubprocessActuator::new_with_grace_and_env(
                    nz(concurrency),
                    SHUTDOWN_GRACE,
                    EnvSnapshot::from_map::<_, &str, &str>([]),
                ),
                spawner: MockSpawner::new(),
                engine: TestEngineIn(tx),
                completions,
            }
        }

        /// A state over the rig, and the receiver its wait threads report on.
        fn state(&self) -> (ActuatorState<'_>, Receiver<Reaped>) {
            let (reap_tx, reap_rx) = bounded(64);
            (ActuatorState::new(&self.actuator, &self.spawner, &self.engine, reap_tx), reap_rx)
        }

        /// The pid of the `n`th process spawned, counting from 0.
        fn pid(&self, n: usize) -> u32 {
            self.spawner.spawns()[n].pid
        }

        /// Ends process `pid` with `outcome`, and returns the report its step's wait thread sends
        /// once it has released the step's permit.
        fn reap(&self, reaped: &Receiver<Reaped>, pid: u32, outcome: EffectOutcome) -> Reaped {
            self.spawner.complete(pid, outcome).expect("a spawned pid");
            reaped.recv_timeout(Duration::from_secs(5)).expect("the step's wait thread reports")
        }

        /// The next completion the engine was sent.
        fn completion(&self) -> EffectCompletion {
            match self.completions.try_recv() {
                Ok(Input::EffectComplete(completion)) => completion,
                other => panic!("expected a completion; got {other:?}"),
            }
        }
    }

    fn perfile_key(sub_seed: u64, profile_seed: u64, res_seed: u64) -> DedupKey {
        use slotmap::KeyData;
        DedupKey::PerFile {
            sub: SubId::from(KeyData::from_ffi(sub_seed)),
            profile: ProfileId::from(KeyData::from_ffi(profile_seed)),
            resource: ResourceId::from(KeyData::from_ffi(res_seed)),
        }
    }

    /// Program with `n` literal `/bin/true` Exec ops chained on `on_ok = Continue` (final op `on_ok =
    /// Escape`); every `on_failed = Terminate`.
    fn n_step_program(n: usize) -> Arc<ActionProgram> {
        assert!(n >= 1, "n_step_program requires at least one step");
        let mut b = ProgramBuilder::new();
        let mut prev: Option<specter_core::program::OpHandle> = None;
        for _ in 0..n {
            if let Some(ph) = prev {
                let next = b.continue_to_next();
                b.patch_on_ok(ph, next).unwrap();
            }
            let h = b.emit(SpawnBody::Exec(ExecAction::new(
                [ArgTemplate::new([ArgPart::literal("/bin/true")])],
                None,
            )));
            b.patch_on_failed(h, BranchTarget::Terminate).unwrap();
            prev = Some(h);
        }
        if let Some(last) = prev {
            b.patch_on_ok(last, BranchTarget::Escape).unwrap();
        }
        Arc::new(b.build().unwrap())
    }

    /// A per-file Effect under `key`, its program `steps` long, its correlation `corr`.
    fn effect(key: DedupKey, corr: u64, steps: usize) -> Effect {
        let DedupKey::PerFile { sub, profile, resource } = key else {
            unreachable!("the tests key per-file Effects alone");
        };
        let common = EffectCommon {
            sub,
            profile,
            anchor: resource,
            correlation: CorrelationId::from(corr),
            forced: false,
            sub_name: CompactString::new(""),
            program: n_step_program(steps),
            anchor_path: Arc::from(PathBuf::from("/tmp")),
            anchor_kind: ResourceKind::Dir,
            exclude: Arc::from(Vec::<CompactString>::new()),
        };
        Effect::per_file(common, resource, CompactString::new(""), Arc::new(Diff::default()))
    }

    /// One process, spawned by `spawner`, for the tests that drive its handles by hand.
    fn spawn_one(spawner: &MockSpawner) -> crate::spawner::SpawnHandles {
        let stage =
            StageSpec { program: "/bin/true".to_owned(), args: Vec::new(), env: Vec::new() };
        spawner.spawn(&[stage], Path::new("/")).expect("spawn").remove(0)
    }

    /// Starts a two-step plan under `key` and leaves it parked: its first step is reaped Ok after
    /// the permit that step freed went to another plan. Returns that permit, which the caller holds.
    fn park_two_step_plan(
        rig: &Rig, state: &mut ActuatorState<'_>, reaped: &Receiver<Reaped>, key: DedupKey,
        corr: u64, step0: usize,
    ) -> crate::permits::Permit {
        state.handle_submit(effect(key, corr, 2));
        let report = rig.reap(reaped, rig.pid(step0), EffectOutcome::Ok);
        let taken = state.permits.try_acquire().expect("step 0's permit is free");
        state.handle_reap(report);
        assert!(matches!(state.slots[&key].live, Live::Parked(_)), "the plan parks");
        taken
    }

    // ---------- wait-thread-spawn-failure recovery ----------

    /// [`super::reap_orphan`] kills a step whose wait thread never started, then reaps it: its waiter
    /// went with the thread's closure, so the reap is the only one it gets.
    #[test]
    fn reap_orphan_kills_then_reaps() {
        let spawner = MockSpawner::new();
        let child = spawn_one(&spawner);

        super::reap_orphan(&*child.signaler, child.pid);

        assert_eq!(
            spawner.signals(),
            [SignalRecord::Kill(child.pid), SignalRecord::Reap(child.pid)],
            "one SIGKILL, then a synchronous reap; never a SIGTERM",
        );
    }

    /// `wait_loop` wraps the waiter in `catch_unwind` and publishes `signaler.mark_dead()` after
    /// the catch. The trait-level backstop is the only writer that can flip the dead-ratchet when
    /// the waiter panics before reaching its own self-mark — without it a racing controller signal
    /// could land on a recycled PID.
    #[test]
    fn wait_loop_marks_dead_on_panicking_waiter() {
        struct PanickingWaiter;
        impl ChildWaiter for PanickingWaiter {
            fn wait(self: Box<Self>) -> io::Result<EffectOutcome> {
                panic!("PanickingWaiter: intentional panic to exercise wait_loop backstop");
            }
        }

        let child = spawn_one(&MockSpawner::new());
        let permits = crate::permits::Permits::new(nz(1));
        let permit = permits.try_acquire().expect("permit available");
        let (reap_tx, _reap_rx) = bounded(1);

        super::wait_loop(
            Box::new(PanickingWaiter),
            &*child.signaler,
            perfile_key(60, 60, 60),
            permit,
            &reap_tx,
        );

        assert!(
            child.signaler.is_dead(),
            "wait_loop's backstop must publish `mark_dead` even when `wait` panicked",
        );
    }

    // ---------- reaps ----------

    /// A reap whose slot runs no plan names nothing — a breach of the one-report-per-step rule. It
    /// sends nothing and moves nothing: not the slot it names, not a live plan of the same Sub at
    /// another key, nor that plan's place at the gate.
    #[test]
    fn a_reap_naming_no_running_plan_changes_nothing() {
        let rig = Rig::new(2);
        let (mut state, _reaped) = rig.state();
        let (live, gated) = (perfile_key(20, 20, 1), perfile_key(20, 20, 2));
        state.handle_submit(effect(live, 1, 1));
        state.handle_submit(effect(gated, 2, 1)); // gated behind `live`, the same Sub's plan

        state.handle_reap(Reaped { key: gated, outcome: EffectOutcome::Ok });

        assert!(rig.completions.try_recv().is_err(), "nothing is sent");
        assert!(matches!(state.slots[&live].live, Live::Running(_)), "the live plan runs on");
        assert!(state.gate.is_held(live.sub()), "and keeps its Sub's place");
        assert!(state.slots[&gated].pending.is_some(), "the named slot keeps its pending Effect");
        assert_eq!(state.ready_queue, [gated]);
    }

    /// A step that fails ends its plan with its outcome, its later steps never spawned; the plan's
    /// slot goes with it and its Sub's place is given back, with no signal sent.
    #[test]
    fn a_failed_step_ends_its_plan_with_its_outcome() {
        let rig = Rig::new(2);
        let (mut state, reaped) = rig.state();
        let key = perfile_key(11, 11, 11);
        state.handle_submit(effect(key, 1, 3));

        let failed = EffectOutcome::Failed(Termination::Exit(2));
        state.handle_reap(rig.reap(&reaped, rig.pid(0), failed));

        let completion = rig.completion();
        assert_eq!(completion.key, key);
        assert!(matches!(completion.outcome, EffectOutcome::Failed(Termination::Exit(2))));
        assert_eq!(rig.spawner.spawns().len(), 1, "no later step spawns");
        assert!(state.slots.is_empty(), "the slot goes with its plan");
        assert!(!state.gate.is_held(key.sub()), "the Sub's place is given back");
        assert!(rig.spawner.signals().is_empty(), "the job ended; nothing signals it");
    }

    /// A step reaped Ok short of the last spawns the next one, in the same slot: the cursor moves,
    /// the plan keeps its Sub's place, and nothing is sent mid-plan.
    #[test]
    fn a_step_ok_short_of_the_last_spawns_the_next() {
        let rig = Rig::new(2);
        let (mut state, reaped) = rig.state();
        let key = perfile_key(10, 10, 10);
        state.handle_submit(effect(key, 1, 3));

        state.handle_reap(rig.reap(&reaped, rig.pid(0), EffectOutcome::Ok));

        assert_eq!(rig.spawner.spawns().len(), 2, "step 1 spawned");
        let Live::Running(running) = &state.slots[&key].live else {
            panic!("step 1 runs in the plan's slot");
        };
        assert_eq!(running.plan.cursor, 1);
        assert!(state.gate.is_held(key.sub()), "one place at the gate per plan, not per step");
        assert!(rig.completions.try_recv().is_err(), "no completion mid-plan");
    }

    /// A step reaped Ok whose next finds no permit parks its plan, queued, at the next cursor, its
    /// Sub's place kept and nothing sent. A submit for the key then replaces `pending` alone.
    #[test]
    fn a_step_reaped_with_no_permit_parks_its_plan() {
        let rig = Rig::new(1);
        let (mut state, reaped) = rig.state();
        let key = perfile_key(13, 13, 13);
        let _taken = park_two_step_plan(&rig, &mut state, &reaped, key, 1, 0);

        let Live::Parked(plan) = &state.slots[&key].live else { unreachable!("parked above") };
        assert_eq!(plan.cursor, 1);
        assert!(state.slots[&key].in_ready_queue);
        assert_eq!(state.ready_queue, [key]);
        assert!(state.gate.is_held(key.sub()), "a parked plan keeps its Sub's place");
        assert!(rig.completions.try_recv().is_err(), "no completion while parked");

        state.handle_submit(effect(key, 99, 1));
        let slot = &state.slots[&key];
        assert!(matches!(slot.live, Live::Parked(_)), "the parked plan is untouched");
        assert_eq!(slot.pending.as_ref().map(|e| e.correlation), Some(CorrelationId::from(99)));
    }

    /// At shutdown a reap ends its plan on the step's own outcome, short of the last step or not,
    /// and the slot goes with the pending Effect behind it.
    #[test]
    fn a_reap_at_shutdown_ends_its_plan_and_drops_the_slot() {
        let rig = Rig::new(2);
        let (mut state, reaped) = rig.state();
        let key = perfile_key(15, 15, 15);
        state.handle_submit(effect(key, 1, 3));
        state.handle_submit(effect(key, 2, 1));

        state.handle_reap_drop(rig.reap(&reaped, rig.pid(0), EffectOutcome::Ok));

        assert!(matches!(rig.completion().outcome, EffectOutcome::Ok));
        assert_eq!(rig.spawner.spawns().len(), 1, "neither a later step nor `pending` spawns");
        assert!(state.slots.is_empty() && state.ready_queue.is_empty());
        assert!(!state.gate.is_held(key.sub()));
    }

    /// The diff file is gone by the time its plan's completion is sent: an engine sink that looks
    /// into the temp dir at each completion finds it empty.
    #[test]
    fn a_plans_diff_file_is_gone_before_its_completion_is_sent() {
        struct TempDirProbe {
            dir: PathBuf,
            held_a_file: Mutex<Vec<bool>>,
        }
        impl EffectCompleteSender for TempDirProbe {
            fn send(&self, _: EffectCompletion) -> Result<(), SendError> {
                let held = std::fs::read_dir(&self.dir).expect("the temp dir").next().is_some();
                self.held_a_file.lock().unwrap().push(held);
                Ok(())
            }
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let actuator = SubprocessActuator::new_with_grace_and_env_and_tmp(
            nz(1),
            SHUTDOWN_GRACE,
            EnvSnapshot::from_map::<_, &str, &str>([]),
            dir.path().to_path_buf(),
            std::process::id(),
        );
        let spawner = MockSpawner::new();
        let probe = TempDirProbe { dir: dir.path().to_path_buf(), held_a_file: Mutex::default() };
        let (reap_tx, reaped) = bounded(1);
        let mut state = ActuatorState::new(&actuator, &spawner, &probe, reap_tx);
        state.handle_submit(effect(perfile_key(50, 50, 50), 1, 1));
        let step = &spawner.spawns()[0];
        assert!(
            step.env
                .iter()
                .any(|(k, v)| k == "SPECTER_DIFF_PATH" && Path::new(v).starts_with(&probe.dir)),
            "the step reads its diff file in the temp dir: {:?}",
            step.env,
        );

        spawner.complete(step.pid, EffectOutcome::Ok).expect("a spawned pid");
        state.handle_reap(reaped.recv_timeout(Duration::from_secs(5)).expect("the step reports"));

        assert_eq!(*probe.held_a_file.lock().unwrap(), [false]);
    }

    // ---------- the gate hold ----------

    /// A plan dropped while its state lives, outside `finish`, would hold its Sub out of the pool
    /// for good: its gate hold makes the drop loud.
    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "dropped before it ended")]
    fn a_plan_dropped_outside_finish_is_loud() {
        let rig = Rig::new(1);
        let (mut state, _reaped) = rig.state();
        let key = perfile_key(30, 30, 30);
        let doomed = effect(key, 1, 1);
        let hold = state.gate.take(doomed.sub);
        let plan = Plan { effect: doomed, cursor: 0, diff: None, hold };
        state.slots.insert(key, Slot { live: Live::Parked(plan), ..Slot::default() });

        state.slots.get_mut(&key).expect("the slot").live = Live::Idle;
    }

    /// A state dropped with live plans — a job running, a plan parked — signals the job SIGTERM then
    /// SIGKILL, and abandons both plans with no tripwire: the gate and the engine sink end with it.
    #[test]
    fn a_state_dropped_with_live_plans_signals_and_abandons_them() {
        let rig = Rig::new(2);
        let (mut state, reaped) = rig.state();
        let running = perfile_key(31, 31, 31);
        state.handle_submit(effect(running, 1, 1));
        let _taken = park_two_step_plan(&rig, &mut state, &reaped, perfile_key(32, 32, 32), 2, 1);

        drop(state);

        let job = rig.pid(0);
        assert_eq!(rig.spawner.signals(), [SignalRecord::Term(job), SignalRecord::Kill(job)]);
    }

    // ---------- handle_cancel (engine-driven per-profile abandon) ----------

    /// The engine's gate-deadline cancel SIGTERMs every running job of the cancelled Profile and
    /// drops its queued work unanswered, keeping the "in queue ⇔ flag set" invariant the pump's
    /// blocked-scratch drain pins; a running job's slot and its Sub's place stay, for its reap to
    /// end. Another Profile's job is untouched.
    #[test]
    fn handle_cancel_sigterms_matching_profile_cleans_queue_preserves_running_plans() {
        let rig = Rig::new(4);
        let (mut state, _reaped) = rig.state();
        let (p1, p2) = (perfile_key(100, 100, 1), perfile_key(100, 100, 2));
        let q = perfile_key(200, 200, 3);
        state.handle_submit(effect(p1, 1, 1));
        state.handle_submit(effect(p2, 2, 1)); // gated behind p1, the same Sub's plan
        state.handle_submit(effect(q, 3, 1));

        state.handle_cancel(p1.profile());

        assert_eq!(rig.spawner.signals(), [SignalRecord::Term(rig.pid(0))], "P's job alone");
        assert!(!state.slots.contains_key(&p2), "P's queued work goes with its slot");
        assert!(rig.completions.try_recv().is_err(), "and its Effect is never answered");
        assert!(state.ready_queue.is_empty(), "no P-keyed slot stays queued");
        assert!(matches!(state.slots[&p1].live, Live::Running(_)), "its reap ends P's plan");
        assert!(state.gate.is_held(p1.sub()) && state.gate.is_held(q.sub()));
    }

    /// At concurrency one, Sub B's job holds the permit Sub A's two-step plan parked for, and A's
    /// Profile is cancelled: A's plan ends Failed at once, its Sub's place is given back and its
    /// slot gone, so a fresh Effect of A spawns once B's job ends.
    #[test]
    fn a_cancel_ends_a_parked_plan_and_frees_its_sub() {
        let rig = Rig::new(1);
        let (mut state, reaped) = rig.state();
        let (a, b) = (perfile_key(40, 40, 40), perfile_key(41, 41, 41));
        state.handle_submit(effect(a, 1, 2));
        state.handle_submit(effect(b, 2, 1));
        let a_step0 = rig.reap(&reaped, rig.pid(0), EffectOutcome::Ok);
        state.pump(); // B takes the permit A's first step freed
        state.handle_reap(a_step0);
        assert!(matches!(state.slots[&a].live, Live::Parked(_)), "A parks for the permit");

        state.handle_cancel(a.profile());

        let completion = rig.completion();
        assert_eq!(completion.key, a);
        assert!(matches!(completion.outcome, EffectOutcome::Failed(Termination::Internal)));
        assert!(!state.gate.is_held(a.sub()), "A's place at the gate is given back");
        assert!(!state.slots.contains_key(&a) && state.ready_queue.is_empty());

        state.handle_submit(effect(a, 3, 1));
        state.handle_reap(rig.reap(&reaped, rig.pid(1), EffectOutcome::Ok));
        assert_eq!(rig.spawner.spawns().len(), 3, "A's fresh Effect spawns once B's job ends");
    }
}
