//! The pool's state: a slot a Sub, the Subs waiting their turn, and the permits.
//!
//! All mutations happen on the controller thread. Each step's wait thread reports a [`Reaped`]
//! through the state's `reap_tx`; the controller's run pulls it off its receiver and routes it to
//! [`ActuatorState::handle_reap`].
//!
//! A Sub's Effects run one at a time, in the order they were submitted: its [`Slot`] holds the plan
//! whose step runs and, behind it, the Effects that wait. A Sub whose slot runs nothing has an Effect
//! waiting, and waits in `ready_queue` for a permit; a plan's end sends its Sub to the queue's back,
//! so Subs take turns where permits are short. The pool coalesces nothing: every Effect it is handed
//! becomes a plan, and every plan is answered ([`Unanswered`]).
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
//! - **Per plan**: the diff file and a permit, carried by the [`Plan`] from
//!   [`ActuatorState::start_plan`] to [`ActuatorState::finish`]: nothing gives the permit back
//!   between two steps, so a plan's steps run back to back.
//! - **Per step**: the processes and the wait thread, from [`ActuatorState::spawn_step`] to the
//!   step's reap.
//! - **One completion per Effect**, sent by [`ActuatorState::finish`], the one place a plan ends:
//!   the engine counts Effects, not steps.

use super::SubprocessActuator;
use crate::EffectCompleteSender;
use crate::lifecycle::Stage;
use crate::permits::{Permit, Permits};
use crate::pipe;
use crate::resolve;
use crate::spawner::Spawner;
use crate::timer::{self, TimerContext};
use crate::tmp::DiffTmpFile;
use crossbeam::channel::Sender;
use specter_core::program::{BranchTarget, ProgramOp};
use specter_core::{
    CorrelationId, DedupKey, Effect, EffectCompletion, EffectOutcome, ProfileId, SubId, Termination,
};
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, VecDeque};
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
    /// `thread::Builder::spawn` for the wait thread failed. The step's processes were alive; the
    /// controller killed them and waited on them before this discriminant surfaces.
    WaitThread,
}

/// A step of a plan ended: the pool's own message, from the step's wait thread to the controller.
/// It names the step's Sub, whose slot runs one plan at a time.
pub(super) struct Reaped {
    sub: SubId,
    outcome: EffectOutcome,
}

/// One Effect's program on its way through the pool: the Effect, the step its walk stands at, the
/// diff file every step reads, the permit its steps run on, and the completion it owes. Moved, never
/// shared, and ended once, by [`ActuatorState::finish`].
struct Plan {
    effect: Effect,
    cursor: u32,
    diff: Option<DiffTmpFile>,
    permit: Permit,
    unanswered: Unanswered,
}

impl Plan {
    const fn key(&self) -> DedupKey {
        self.effect.key()
    }

    fn op(&self) -> &ProgramOp {
        &self.effect.program.ops()[self.cursor as usize]
    }

    /// Drops the plan with nothing sent: the state ends, and its engine sink with it.
    fn abandon(self) {
        self.unanswered.disarm();
    }
}

/// A plan's Effect while no completion answers it, by the Effect's correlation. Only
/// [`ActuatorState::finish`], as it sends the completion, or [`Plan::abandon`], as the state ends,
/// disarms it; dropped otherwise, the Effect's run would wait for it for good. That drop panics in
/// a debug build and logs at `error` in a release one, where a panic would take the controller, and
/// every command, down with it.
#[must_use]
struct Unanswered(CorrelationId);

impl Unanswered {
    /// Consumes the token without its tripwire.
    const fn disarm(self) {
        std::mem::forget(self);
    }
}

impl Drop for Unanswered {
    fn drop(&mut self) {
        // A second panic while one unwinds aborts the process and hides the first.
        if std::thread::panicking() {
            return;
        }
        tracing::error!(correlation = ?self.0, "a plan was dropped before it ended; never answered");
        debug_assert!(false, "the plan of {:?} was dropped before it ended", self.0);
    }
}

/// A plan whose step is running, and the step's stages.
struct Running {
    stages: Arc<[Stage]>,
    plan: Plan,
}

/// A Sub's slot: the plan whose step runs, if any, and behind it the Effects that wait, oldest first.
/// A Sub's plans run one at a time because its slot holds one.
struct Slot {
    running: Option<Running>,
    pending: VecDeque<Effect>,
}

/// The pool for one run of its actuator. Besides the slots, the queue and the permits, it holds the
/// run's collaborators, fixed from `run`'s entry to its return: the actuator's settings, the spawner,
/// the engine's completion sink, and the sender every wait thread reports on.
pub(crate) struct ActuatorState<'a> {
    actuator: &'a SubprocessActuator,
    spawner: &'a dyn Spawner,
    engine: &'a dyn EffectCompleteSender,
    reap_tx: Sender<Reaped>,
    slots: BTreeMap<SubId, Slot>,
    /// The Subs whose slot runs nothing and has an Effect waiting, in the order their turns came.
    ready_queue: VecDeque<SubId>,
    permits: Permits,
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
            permits: Permits::new(actuator.concurrency),
        }
    }

    /// Every stage of every step that runs.
    pub(super) fn running_stages(&self) -> impl Iterator<Item = &Stage> {
        self.slots
            .values()
            .filter_map(|slot| slot.running.as_ref())
            .flat_map(|running| &running.stages[..])
    }

    pub(super) fn has_running(&self) -> bool {
        self.running_stages().next().is_some()
    }

    /// Submit handler: `effect` joins its Sub's slot behind what waits there, then the pump runs. A
    /// Sub with nothing in the pool is given a slot, and its turn in the queue.
    pub(super) fn handle_submit(&mut self, effect: Effect) {
        tracing::trace!(key = ?effect.key(), "submit");
        match self.slots.entry(effect.sub) {
            Entry::Vacant(vacant) => {
                self.ready_queue.push_back(effect.sub);
                vacant.insert(Slot { running: None, pending: VecDeque::from([effect]) });
            }
            Entry::Occupied(occupied) => occupied.into_mut().pending.push_back(effect),
        }
        self.pump();
    }

    /// Reap handler — the reaped step's plan takes the edge its outcome selects, then the pump runs:
    /// a plan that goes on keeps its permit for its next step, and one that ends gives the pump its
    /// permit.
    ///
    /// A reap with no plan running in its slot names nothing: the wait thread of every step is its
    /// one reporter, so it would mean a reap delivered twice, a controller breach. It is logged and
    /// dropped, and changes nothing.
    pub(super) fn handle_reap(&mut self, Reaped { sub, outcome }: Reaped) {
        match self.take_running(sub) {
            Some(plan) => {
                if let Some(next) = self.advance(plan, outcome) {
                    self.spawn(next);
                }
            }
            None => tracing::error!(?sub, ?outcome, "a reap names no running plan; dropped"),
        }
        self.pump();
    }

    /// Engine-driven per-profile abandon of in-flight effects.
    ///
    /// Sole caller: the controller's `effects_rx` arm on [`specter_core::EffectOp::Cancel`], fed by
    /// the engine's `handle_gate_deadline` emission. The engine is the authority on what's worth
    /// running; this handler is the obeyer.
    ///
    /// **Per slot of `profile`'s Subs** (a slot's Effects are its Sub's, so one Profile's):
    ///
    /// - A running step's stages are told to stop and left in place, for its reap to end its plan
    ///   through [`Self::finish`]; the Effects waiting behind it, work the engine has given up on
    ///   and would not track, go unanswered. A stage that has ended is sent nothing, so a race with
    ///   a natural reap is benign.
    /// - A slot that runs nothing goes, its Effects with it, and its Sub leaves the queue.
    ///
    /// The running step's completion reaches an engine past its gate deadline, which routes it to
    /// `EffectCompleteOutsideAwaiting`. Nothing waits on what the cancel frees — a slot that runs
    /// nothing holds no permit — so no pump follows.
    pub(super) fn handle_cancel(&mut self, profile: ProfileId) {
        self.slots.retain(|sub, slot| match &slot.running {
            Some(Running { stages, plan }) => {
                if plan.effect.profile == profile {
                    for stage in stages.iter() {
                        if let Err(e) = stage.stop() {
                            // Best-effort: the step's natural reap still ends the plan.
                            tracing::debug!(?sub, pid = stage.pid(), ?e, "cancel SIGTERM failed");
                        }
                    }
                    slot.pending.clear();
                }
                true
            }
            None => slot.pending.front().is_some_and(|effect| effect.profile != profile),
        });
        self.ready_queue.retain(|sub| self.slots.contains_key(sub));
        tracing::debug!(
            ?profile,
            "handle_cancel: running steps told to stop, waiting Effects dropped"
        );
    }

    /// Shutdown-phase reap handler. Ends the plan on the reaped step's outcome — no advance, no
    /// re-queue, no follow-on pump — and removes its slot, the Effects waiting there with it, so
    /// phase 3's SIGKILL fan-out won't re-signal an already-reaped step. A reap with no plan running
    /// is logged and dropped, as in [`Self::handle_reap`].
    pub(super) fn handle_reap_drop(&mut self, Reaped { sub, outcome }: Reaped) {
        tracing::trace!(?sub, ?outcome, "reap drop");
        let Some(plan) = self.take_running(sub) else {
            tracing::error!(?sub, ?outcome, "a reap names no running plan; dropped");
            return;
        };
        self.finish(plan, outcome);
        self.slots.remove(&sub);
    }

    fn take_running(&mut self, sub: SubId) -> Option<Plan> {
        self.slots.get_mut(&sub)?.running.take().map(|running| running.plan)
    }

    /// Spawns `plan`'s step at its cursor. A step that cannot start fails there and then, and the
    /// failure takes the step's edge as a reaped outcome would: on to the step it names, spawned
    /// the same way, or to the plan's end. Edges point forward, so the loop ends within the program.
    fn spawn(&mut self, mut plan: Plan) {
        loop {
            match self.spawn_step(&plan) {
                Ok(stages) => {
                    let slot = self
                        .slots
                        .get_mut(&plan.effect.sub)
                        .expect("a plan's slot outlives the plan");
                    slot.running = Some(Running { stages, plan });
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
            plan = next;
        }
    }

    /// Takes the edge `outcome` selects out of `plan`'s step: to the step it names, handed back to
    /// spawn on the plan's own permit, or to the plan's end.
    #[must_use]
    fn advance(&mut self, mut plan: Plan, outcome: EffectOutcome) -> Option<Plan> {
        let outcome = match plan.op().target(&outcome) {
            BranchTarget::Terminate => outcome,
            // "Branch, not guard": a predicate's own outcome never reaches the plan's end.
            BranchTarget::Escape => EffectOutcome::Ok,
            BranchTarget::Continue(step) => {
                plan.cursor = step.get();
                return Some(plan);
            }
        };
        let sub = plan.effect.sub;
        self.finish(plan, outcome);
        self.reopen(sub);
        None
    }

    /// Ends `plan` with `outcome`, the one place a plan ends: its diff file is unlinked, its
    /// completion sent and its permit given back. Its slot is the caller's.
    fn finish(&self, plan: Plan, outcome: EffectOutcome) {
        let Plan { effect, diff, permit, unanswered, .. } = plan;
        // Unlinked before the completion is sent: on a watch that holds the temp dir, the unlink is
        // then an event of the run, not one after it.
        drop(diff);
        // A closed sink means the engine is gone; the run sees it through its own exits and stops.
        let _ = self.engine.send(EffectCompletion::of(&effect, outcome));
        unanswered.disarm();
        drop(permit);
    }

    /// The slot of a plan that ran to its end rejoins the queue's back where Effects wait, or goes.
    fn reopen(&mut self, sub: SubId) {
        let slot = self.slots.get(&sub).expect("a plan's slot outlives the plan");
        if slot.pending.is_empty() {
            self.slots.remove(&sub);
        } else {
            self.ready_queue.push_back(sub);
        }
    }

    /// While a permit is free, starts the oldest Effect of the Sub at the queue's front.
    fn pump(&mut self) {
        while let Some(&sub) = self.ready_queue.front() {
            let Some(permit) = self.permits.try_acquire() else {
                break;
            };
            self.ready_queue.pop_front();
            let effect = self
                .slots
                .get_mut(&sub)
                .and_then(|slot| slot.pending.pop_front())
                .expect("a queued Sub has an Effect waiting");
            self.start_plan(effect, permit);
        }
    }

    /// Starts `effect`'s plan on `permit`, which it holds to its end: its diff file is written before
    /// the first step spawns, since a step that cannot start may still hand the plan on to a later
    /// step.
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
        self.spawn(Plan {
            unanswered: Unanswered(effect.correlation),
            effect,
            cursor: 0,
            diff,
            permit,
        });
    }

    /// Spawns `plan`'s step at its cursor and starts the wait thread that reports its end. The caller
    /// installs the plan as its slot's running one before the controller next reads its reap
    /// receiver, so the thread's `Reaped` cannot arrive first. A step that cannot start leaves
    /// nothing running.
    ///
    /// Every stage of the op ([`SpawnBody::stages`](specter_core::program::SpawnBody::stages); an
    /// exec is one) resolves against one `now`, so a pipe's stages agree on `${specter.time}` — the
    /// documented contract pins "the wall-clock instant immediately before the kernel runs the user's
    /// command", which for a pipe is the instant all stages start. A stage the resolver refuses
    /// spawns no stage of its step.
    fn spawn_step(&self, plan: &Plan) -> Result<Arc<[Stage]>, SpawnFailureCause> {
        let key = plan.key();
        let cursor = plan.cursor;
        let now = SystemTime::now();
        let cwd = resolve::compute_cwd(&plan.effect);
        let diff_path = plan.diff.as_ref().map(DiffTmpFile::path);
        let execs = plan.op().body().stages();

        let specs = execs
            .iter()
            .map(|exec| {
                resolve::resolve_stage(
                    &plan.effect,
                    exec,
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
        let stages: Arc<[Stage]> = self
            .spawner
            .spawn(&specs, cwd)
            .map_err(|e| {
                tracing::error!(?key, cursor, ?cwd, ?e, "spawn failed");
                SpawnFailureCause::OsSpawn
            })?
            .into_iter()
            .map(Stage::new)
            .collect();

        // A pipe goes by its last stage's pid, the one a shell's `$!` names.
        let pid = stages.last().expect("a spawn hands back a process a stage").pid();
        let wait_thread = thread::Builder::new()
            // Linux keeps 15 bytes of a thread's name: an 8-byte prefix leaves a 7-digit pid whole.
            .name(format!("act-job-{pid}"))
            .spawn({
                let (stages, reap_tx) = (Arc::clone(&stages), self.reap_tx.clone());
                move || wait_step(&stages, key, &reap_tx)
            });
        if let Err(e) = wait_thread {
            tracing::error!(?key, cursor, pid, ?e, "wait thread spawn failed; killing the step");
            for stage in stages.iter() {
                if let Err(e) = stage.kill() {
                    tracing::warn!(pid = stage.pid(), ?e, "SIGKILL of an unwaited step failed");
                }
            }
            for stage in stages.iter() {
                stage.wait();
            }
            return Err(SpawnFailureCause::WaitThread);
        }
        // Each timer is armed once the wait thread stands, so a step whose timer cannot be armed is
        // left to that thread: it is killed, and its reap fails it. A deadline is a bound its
        // operator set, and it does not fail open for want of a thread.
        let armed = execs.iter().enumerate().try_for_each(|(index, exec)| {
            exec.timeout().map_or(Ok(()), |deadline| {
                let ctx = TimerContext { key, cursor, stage: index };
                timer::arm_timer(deadline, self.actuator.stop_grace, Arc::clone(&stages), ctx)
            })
        });
        if let Err(e) = armed {
            tracing::error!(?key, cursor, pid, ?e, "timer thread spawn failed; killing the step");
            for stage in stages.iter() {
                if let Err(e) = stage.kill() {
                    tracing::warn!(pid = stage.pid(), ?e, "SIGKILL of an untimed step failed");
                }
            }
        }
        tracing::debug!(?key, cursor, pid, stages = stages.len(), "spawned step");
        Ok(stages)
    }
}

impl Drop for ActuatorState<'_> {
    /// The panic net. A `run` unwinding past its shutdown drops its state here with every step still
    /// running, and a shutdown whose last drain timed out leaves the steps it could not reap. Each
    /// stage is told to stop and killed at once, so its wait thread's wait returns and the kernel
    /// reaps what is left; the grace and the drain are the shutdown's. Every plan still running is
    /// abandoned: its engine sink ends with the state.
    fn drop(&mut self) {
        for slot in self.slots.values_mut() {
            let Some(Running { stages, plan }) = slot.running.take() else {
                continue;
            };
            for stage in stages.iter() {
                if let Err(e) = stage.stop() {
                    tracing::debug!(pid = stage.pid(), ?e, "drop-fallback SIGTERM failed");
                }
                if let Err(e) = stage.kill() {
                    tracing::debug!(pid = stage.pid(), ?e, "drop-fallback SIGKILL failed");
                }
            }
            plan.abandon();
        }
    }
}

/// The wait thread's body: waits on its step's stages, then reports how the step ended.
///
/// The report is owed whatever the wait does: each stage's own wait ends it on a wait that fails or
/// panics, and the catch here holds what is left outside those, a pipe's fold, whose stops call into
/// the child. The thread holds nothing of the plan: the plan, its diff file with it, stays on the
/// controller, which ends it, so a panic caught here cannot unlink the file early.
fn wait_step(stages: &[Stage], key: DedupKey, reap_tx: &Sender<Reaped>) {
    let outcome = std::panic::catch_unwind(AssertUnwindSafe(|| pipe::wait(key, stages)))
        .unwrap_or_else(|_| {
            tracing::error!(?key, "wait panicked");
            EffectOutcome::Failed(Termination::Internal)
        });
    if let Err(e) = reap_tx.send(Reaped { sub: key.sub(), outcome }) {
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
    //! leaves in the slots and the queue, which the controller harness in `pool.rs` cannot see.
    use super::super::SubprocessActuator;
    use super::{ActuatorState, Reaped};
    use crate::testkit::{MockSpawner, SignalRecord, actuator};
    use crate::{EffectCompleteSender, SendError};
    use compact_str::CompactString;
    use crossbeam::channel::{Receiver, Sender, bounded, unbounded};
    use specter_core::program::{BranchTarget, ProgramBuilder, SpawnBody};
    use specter_core::{
        ActionProgram, ArgPart, ArgTemplate, CorrelationId, DedupKey, Diff, Effect, EffectCommon,
        EffectCompletion, EffectOutcome, ExecAction, Input, ProfileId, ResourceId, ResourceKind,
        SubId, Termination,
    };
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
                actuator: actuator(nz(concurrency)),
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

        /// Ends process `pid` with `outcome`, and returns the report its step's wait thread sends.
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

        /// The correlation of each step spawned, in the order the steps spawned.
        fn started(&self) -> Vec<u64> {
            self.spawner
                .spawns()
                .iter()
                .map(|spawn| {
                    let (_, correlation) = spawn
                        .env
                        .iter()
                        .find(|(key, _)| key == "SPECTER_CORRELATION")
                        .expect("every step reads its correlation");
                    correlation.parse().expect("a correlation is a number")
                })
                .collect()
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

    // ---------- reaps ----------

    /// A reap whose slot runs no plan names nothing — a breach of the one-report-per-step rule. It
    /// sends nothing and moves nothing: not the slot it names, nor another Sub's plan.
    #[test]
    fn a_reap_naming_no_running_plan_changes_nothing() {
        let rig = Rig::new(1);
        let (mut state, _reaped) = rig.state();
        let (live, queued) = (perfile_key(20, 20, 1), perfile_key(21, 21, 2));
        state.handle_submit(effect(live, 1, 1));
        state.handle_submit(effect(queued, 2, 1)); // its turn waits for the one permit

        state.handle_reap(Reaped { sub: queued.sub(), outcome: EffectOutcome::Ok });

        assert!(rig.completions.try_recv().is_err(), "nothing is sent");
        assert!(state.slots[&live.sub()].running.is_some(), "the live plan runs on");
        assert_eq!(state.slots[&queued.sub()].pending.len(), 1, "the named slot keeps its Effect");
        assert_eq!(state.ready_queue, [queued.sub()]);
    }

    /// A step that fails ends its plan with its outcome, its later steps never spawned; the plan's
    /// slot goes with it, with no signal sent.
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
        assert!(rig.spawner.signals().is_empty(), "the job ended; nothing signals it");
    }

    /// A step reaped Ok short of the last spawns the next one, in the same slot: the cursor moves,
    /// and nothing is sent mid-plan.
    #[test]
    fn a_step_ok_short_of_the_last_spawns_the_next() {
        let rig = Rig::new(2);
        let (mut state, reaped) = rig.state();
        let key = perfile_key(10, 10, 10);
        state.handle_submit(effect(key, 1, 3));

        state.handle_reap(rig.reap(&reaped, rig.pid(0), EffectOutcome::Ok));

        assert_eq!(rig.spawner.spawns().len(), 2, "step 1 spawned");
        let Some(running) = &state.slots[&key.sub()].running else {
            panic!("step 1 runs in the plan's slot");
        };
        assert_eq!(running.plan.cursor, 1);
        assert!(rig.completions.try_recv().is_err(), "no completion mid-plan");
    }

    /// A plan keeps its permit between its steps. At concurrency one, A's two-step plan runs and B
    /// waits; A's first step ends, and a submit the controller takes before that step's report starts
    /// nothing: the report spawns A's second step, and B and C follow it in turn.
    #[test]
    fn a_plan_keeps_its_permit_between_its_steps() {
        let rig = Rig::new(1);
        let (mut state, reaped) = rig.state();
        state.handle_submit(effect(perfile_key(1, 1, 1), 1, 2));
        state.handle_submit(effect(perfile_key(2, 2, 2), 2, 1));
        let step0 = rig.reap(&reaped, rig.pid(0), EffectOutcome::Ok);

        state.handle_submit(effect(perfile_key(3, 3, 3), 3, 1));
        assert_eq!(rig.started(), [1], "the submit starts nothing");
        state.handle_reap(step0);
        for n in 1..3 {
            state.handle_reap(rig.reap(&reaped, rig.pid(n), EffectOutcome::Ok));
        }

        assert_eq!(rig.started(), [1, 1, 2, 3]);
    }

    /// At shutdown a reap ends its plan on the step's own outcome, short of the last step or not,
    /// and the slot goes with the Effect waiting behind it.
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
        let actuator = SubprocessActuator { temp_dir: dir.path().to_path_buf(), ..actuator(nz(1)) };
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

    // ---------- the queue ----------

    /// A Sub's Effects start in the order they were submitted, whatever their keys' order.
    #[test]
    fn a_subs_effects_start_in_the_order_they_were_submitted() {
        let rig = Rig::new(4);
        let (mut state, reaped) = rig.state();
        for (resource, corr) in [(3, 1), (1, 2), (2, 3)] {
            state.handle_submit(effect(perfile_key(1, 1, resource), corr, 1));
        }
        for n in 0..2 {
            state.handle_reap(rig.reap(&reaped, rig.pid(n), EffectOutcome::Ok));
        }

        assert_eq!(rig.started(), [1, 2, 3]);
    }

    /// Subs take turns where permits are short: a plan's end sends its Sub to the queue's back,
    /// behind a Sub that waited, so with one permit A's three Effects and B's one start A, B, A, A.
    #[test]
    fn subs_take_turns_where_permits_are_short() {
        let rig = Rig::new(1);
        let (mut state, reaped) = rig.state();
        for corr in 1..=3 {
            state.handle_submit(effect(perfile_key(1, 1, corr), corr, 1));
        }
        state.handle_submit(effect(perfile_key(2, 2, 9), 9, 1));
        for n in 0..3 {
            state.handle_reap(rig.reap(&reaped, rig.pid(n), EffectOutcome::Ok));
        }

        assert_eq!(rig.started(), [1, 9, 2, 3]);
    }

    /// Thirty thousand Effects of one Sub whose turn has not come leave one slot, queued once.
    #[test]
    fn thirty_thousand_effects_of_one_sub_leave_one_slot_queued_once() {
        let rig = Rig::new(1);
        let (mut state, _reaped) = rig.state();
        state.handle_submit(effect(perfile_key(2, 2, 99), 99, 1)); // its plan holds the one permit
        for resource in 1..=30_000 {
            state.handle_submit(effect(perfile_key(1, 1, resource), resource, 1));
        }

        let sub = perfile_key(1, 1, 1).sub();
        assert_eq!(state.ready_queue, [sub]);
        assert_eq!(state.slots.len(), 2);
        assert_eq!(state.slots[&sub].pending.len(), 30_000);
    }

    /// Effects of one key wait their turns behind the plan in flight, every step of it, and each is
    /// answered: nothing is coalesced.
    #[test]
    fn effects_of_one_key_wait_their_turns_and_each_is_answered() {
        let rig = Rig::new(4);
        let (mut state, reaped) = rig.state();
        let key = perfile_key(1, 1, 1);
        state.handle_submit(effect(key, 1, 2));
        state.handle_submit(effect(key, 2, 1));
        state.handle_submit(effect(key, 3, 1));
        for n in 0..4 {
            state.handle_reap(rig.reap(&reaped, rig.pid(n), EffectOutcome::Ok));
        }

        assert_eq!(rig.started(), [1, 1, 2, 3]);
        let answered: Vec<u64> = (0..3).map(|_| rig.completion().correlation.as_u64()).collect();
        assert_eq!(answered, [1, 2, 3]);
    }

    // ---------- a plan dropped ----------

    /// A plan dropped while its state lives, outside `finish`, would leave its run waiting for good:
    /// its `Unanswered` makes the drop loud.
    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "dropped before it ended")]
    fn a_plan_dropped_outside_finish_is_loud() {
        let rig = Rig::new(1);
        let (mut state, _reaped) = rig.state();
        let key = perfile_key(30, 30, 30);
        state.handle_submit(effect(key, 1, 1));

        state.slots.get_mut(&key.sub()).expect("the plan's slot").running = None;
    }

    /// A state dropped with a plan running, another Sub's Effect waiting for the permit, signals
    /// the running step SIGTERM then SIGKILL, and abandons its plan with no tripwire: the engine
    /// sink ends with the state.
    #[test]
    fn a_state_dropped_with_a_plan_running_signals_and_abandons_it() {
        let rig = Rig::new(1);
        let (mut state, _reaped) = rig.state();
        state.handle_submit(effect(perfile_key(31, 31, 31), 1, 2));
        state.handle_submit(effect(perfile_key(32, 32, 32), 2, 1));

        drop(state);

        let step = rig.pid(0);
        assert_eq!(rig.spawner.signals(), [SignalRecord::Term(step), SignalRecord::Kill(step)]);
    }

    // ---------- handle_cancel (engine-driven per-profile abandon) ----------

    /// The engine's gate-deadline cancel of a Profile tells each of its Subs' running steps to stop
    /// and drops the Effects waiting behind it unanswered, and a Sub of it waiting its turn leaves
    /// the queue with its slot; a running step's slot stays, for its reap to end its plan. Another
    /// Profile's plan is untouched.
    #[test]
    fn handle_cancel_sigterms_matching_profile_cleans_queue_preserves_running_plans() {
        let rig = Rig::new(2);
        let (mut state, _reaped) = rig.state();
        let (p, p_queued) = (perfile_key(100, 100, 1), perfile_key(101, 100, 2));
        let q = perfile_key(200, 200, 3);
        state.handle_submit(effect(p, 1, 1));
        state.handle_submit(effect(perfile_key(100, 100, 4), 2, 1)); // waits behind p, in its slot
        state.handle_submit(effect(q, 3, 1));
        state.handle_submit(effect(p_queued, 4, 1)); // P's other Sub: no permit is left

        state.handle_cancel(p.profile());

        assert_eq!(rig.spawner.signals(), [SignalRecord::Term(rig.pid(0))], "P's step alone");
        let slot = &state.slots[&p.sub()];
        assert!(slot.running.is_some(), "its reap ends P's plan");
        assert!(slot.pending.is_empty(), "the Effect behind it goes");
        assert!(!state.slots.contains_key(&p_queued.sub()), "P's queued Sub goes with its slot");
        assert!(state.ready_queue.is_empty());
        assert!(rig.completions.try_recv().is_err(), "and no Effect dropped is answered");
        assert!(state.slots[&q.sub()].running.is_some(), "Q's plan runs on");
    }
}
