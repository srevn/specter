//! The pool's state: a slot a watch, the watches waiting their turn, and the permits.
//!
//! All mutations happen on the controller thread. Each step's wait thread reports a [`ReapedStep`]
//! through the state's `reap_tx`; the controller's run pulls it off its receiver and routes it to
//! [`ActuatorState::on_reap`].
//!
//! A watch's Effects run one at a time, in the order they were submitted: its [`Slot`] holds the
//! plan whose step runs and, behind it, the Effects that wait. A watch whose slot runs nothing has
//! an Effect waiting, and waits in `ready_queue` for a permit; a plan's end sends its watch to the
//! queue's back, so watches take turns where permits are short. The pool coalesces nothing: each
//! Effect becomes a plan as its turn comes, and every plan is answered ([`UnansweredEffect`]). An
//! Effect that still waits as the daemon stops goes with the state, unanswered.
//!
//! # Programs, cursors, and accounting
//!
//! An [`Effect`] carries an [`specter_core::ActionProgram`]: a flat `Box<[ProgramOp]>` walked by a
//! `u32` cursor. Each op carries a [`SpawnBody`](specter_core::program::SpawnBody) (the stages it
//! spawns, one for an exec) plus explicit `on_ok` / `on_failed` branch targets — dispatch after a
//! reap is a single [`ProgramOp::target`] lookup on the outcome. The actuator walks the program with
//! stop-on-failure semantics encoded by the lowering pass (Exec/Pipe `on_failed = Terminate`;
//! predicate `on_failed` ≠ Terminate so the predicate outcome doesn't propagate). A step that never
//! started was not reaped and takes no edge: its plan ends there ([`ActuatorState::spawn`]).
//!
//! - **Per run**: the diff file, in its watch's [`Slot`], from the start of the first of the run's
//!   plans to the end of the last.
//! - **Per plan**: a permit, carried by the [`Plan`] from [`ActuatorState::start_plan`] to
//!   [`ActuatorState::finish`]: nothing gives it back between two steps, so a plan's steps run back
//!   to back.
//! - **Per step**: the processes and the wait thread, from [`ActuatorState::spawn_step`] to the
//!   step's reap.
//! - **One completion per Effect**, sent by [`ActuatorState::finish`], the one place a plan ends:
//!   the engine counts Effects, not steps.

use super::SubprocessActuator;
use crate::EffectCompleteSender;
use crate::lifecycle::{Stage, Step};
use crate::permits::{Permit, Permits};
use crate::pipe;
use crate::resolve;
use crate::spawner::Spawner;
use crate::temp::DiffTempFile;
use crate::timer;
use crossbeam::channel::Sender;
use specter_core::program::{BranchTarget, ProgramOp};
use specter_core::{CorrelationId, Effect, EffectCompletion, EffectOutcome, Termination, WatchId};
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, VecDeque};
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::thread;
use std::time::SystemTime;
use tracing::field::display;

/// A step of a plan ended: the pool's own message, from the step's wait thread to the controller.
/// It names the step's watch, whose slot runs one plan at a time.
#[derive(Clone, Copy)]
pub(super) struct ReapedStep {
    watch: WatchId,
    outcome: EffectOutcome,
}

/// One Effect's program on its way through the pool: the Effect, the step its walk stands at, the
/// permit its steps run on, and the completion it owes. Moved, never shared, and ended once, by
/// [`ActuatorState::finish`].
struct Plan {
    effect: Effect,
    cursor: u32,
    permit: Permit,
    unanswered: UnansweredEffect,
}

impl Plan {
    /// The op its cursor stands at. A plan whose program holds no op never asks: it ends where it
    /// starts ([`ActuatorState::start_plan`]).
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
struct UnansweredEffect(CorrelationId);

impl UnansweredEffect {
    /// Consumes the token without its tripwire.
    const fn disarm(self) {
        std::mem::forget(self);
    }
}

impl Drop for UnansweredEffect {
    fn drop(&mut self) {
        // A second panic while one unwinds aborts the process and hides the first.
        if std::thread::panicking() {
            return;
        }
        tracing::error!(correlation = %self.0, "a plan was dropped before it ended; never answered");
        debug_assert!(false, "the plan of {:?} was dropped before it ended", self.0);
    }
}

/// A plan whose step is running, and the step.
struct RunningPlan {
    step: Arc<Step>,
    plan: Plan,
}

/// A watch's slot: the plan whose step runs, if any, behind it the Effects that wait, oldest first,
/// and the diff file they read. A watch's plans run one at a time because its slot holds one, and
/// what it holds is one run's ([`RunWiring::effects_rx`](super::RunWiring::effects_rx)).
struct Slot {
    running: Option<RunningPlan>,
    pending: VecDeque<Effect>,
    /// Written as the first of the run's plans starts, and gone with the slot; `None` until then,
    /// and where the run is handed no diff or none could be written.
    ///
    /// The slot goes where a plan ends before its run's next Effect has come, and that Effect's plan
    /// writes the file again, by another name: as each does of a run whose command cannot start,
    /// where nobody reads it.
    diff_file: Option<DiffTempFile>,
}

/// The pool for one run of its actuator. Besides the slots, the queue and the permits, it holds the
/// run's collaborators, fixed from `run`'s entry to its return: the actuator's settings, the spawner,
/// the engine's completion sink, and the sender every wait thread reports on.
pub(crate) struct ActuatorState<'a> {
    actuator: &'a SubprocessActuator,
    spawner: &'a dyn Spawner,
    engine: &'a dyn EffectCompleteSender,
    reap_tx: Sender<ReapedStep>,
    slots: BTreeMap<WatchId, Slot>,
    /// The watches whose slot runs nothing and has an Effect waiting, in the order their turns came.
    ready_queue: VecDeque<WatchId>,
    permits: Permits,
}

impl<'a> ActuatorState<'a> {
    pub(super) fn new(
        actuator: &'a SubprocessActuator, spawner: &'a dyn Spawner,
        engine: &'a dyn EffectCompleteSender, reap_tx: Sender<ReapedStep>,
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
            .flat_map(|running| &running.step.stages[..])
    }

    pub(super) fn has_running(&self) -> bool {
        self.running_stages().next().is_some()
    }

    /// Submit handler: `effect` waits in its watch's slot ([`Self::queue`]), then the pump runs.
    pub(super) fn on_submit(&mut self, effect: Effect) {
        self.queue(effect);
        self.pump();
    }

    /// `effect` joins its watch's slot, behind what waits there. A watch with nothing in the pool
    /// is given a slot, and its turn in the queue.
    fn queue(&mut self, effect: Effect) {
        tracing::trace!(watch = %effect.watch_name, file = effect.file().map(display), "submit");
        match self.slots.entry(effect.watch) {
            Entry::Vacant(vacant) => {
                self.ready_queue.push_back(effect.watch);
                vacant.insert(Slot {
                    running: None,
                    pending: VecDeque::from([effect]),
                    diff_file: None,
                });
            }
            Entry::Occupied(occupied) => occupied.into_mut().pending.push_back(effect),
        }
    }

    /// Reap handler: the reaped step's plan takes the edge its outcome selects, on to its next step
    /// on the permit it holds, or to its end; then the pump runs, for a plan that ended gave its
    /// permit back.
    ///
    /// `next`, the Effect the channel holds next, is queued before the end is judged. A run's Effects
    /// come one after another: where none of the reaped plan's run waits and more has been sent,
    /// `next` is of it, and keeps the watch's slot, the run's diff file in it.
    pub(super) fn on_reap(&mut self, reaped: ReapedStep, next: Option<Effect>) {
        if let Some(effect) = next {
            self.queue(effect);
        }
        if let Some(plan) = self.take_running(reaped) {
            match plan.op().target(reaped.outcome) {
                BranchTarget::Continue(step) => self.spawn(Plan { cursor: step.get(), ..plan }),
                BranchTarget::Terminate => self.finish(plan, reaped.outcome),
                // "Branch, not guard": a predicate's own outcome never reaches the plan's end.
                BranchTarget::Escape => self.finish(plan, EffectOutcome::Ok),
            }
        }
        self.pump();
    }

    /// [`Self::on_reap`] once the daemon stops: nothing more starts, neither the plan's next step
    /// nor an Effect that waits, so the plan ends as its step did, whatever the step's edge. A
    /// predicate with no `else` that the stop ended has one that would end the plan well.
    pub(super) fn on_reap_drop(&mut self, reaped: ReapedStep) {
        tracing::trace!(id = %reaped.watch, outcome = ?reaped.outcome, "reap drop");
        if let Some(plan) = self.take_running(reaped) {
            self.finish(plan, reaped.outcome);
        }
    }

    /// The plan whose step `reaped` names, taken out of its slot. Where none runs there the report
    /// names nothing: a step's wait thread is its one reporter, so it was delivered twice, a
    /// controller breach, logged and dropped.
    fn take_running(&mut self, ReapedStep { watch, outcome }: ReapedStep) -> Option<Plan> {
        let running = self.slots.get_mut(&watch).and_then(|slot| slot.running.take());
        if running.is_none() {
            tracing::error!(id = %watch, ?outcome, "a reap names no running plan; dropped");
        }
        running.map(|running| running.plan)
    }

    /// Spawns `plan`'s step at its cursor. One that never started, or got no thread to wait on it,
    /// ends the plan there, whatever edge its failure has: a predicate that gave no answer has said
    /// neither yes nor no.
    fn spawn(&mut self, plan: Plan) {
        match self.spawn_step(&plan) {
            Ok(step) => {
                let slot = self
                    .slots
                    .get_mut(&plan.effect.watch)
                    .expect("a plan's slot outlives the plan");
                slot.running = Some(RunningPlan { step, plan });
            }
            Err(ended) => self.finish(plan, EffectOutcome::Failed(ended)),
        }
    }

    /// Ends `plan` with `outcome`, the one place a plan ends: its slot goes, or, where Effects wait
    /// there, its watch rejoins the queue's back; its completion is sent, and its permit given back.
    fn finish(&mut self, plan: Plan, outcome: EffectOutcome) {
        let Plan { effect, permit, unanswered, .. } = plan;
        // Before the completion is sent, for the run's diff file goes with the slot: on a watch that
        // holds the temp dir, its unlink is then an event of the run, not one after it.
        if self.slots[&effect.watch].pending.is_empty() {
            self.slots.remove(&effect.watch);
        } else {
            self.ready_queue.push_back(effect.watch);
        }
        // A closed sink means the engine is gone; the run sees it through its own exits and stops.
        let _ = self.engine.send(EffectCompletion::new(&effect, outcome));
        unanswered.disarm();
        drop(permit);
    }

    /// While a permit is free, starts the oldest Effect of the watch at the queue's front.
    fn pump(&mut self) {
        while let Some(&watch) = self.ready_queue.front() {
            let Some(permit) = self.permits.try_acquire() else {
                break;
            };
            self.ready_queue.pop_front();
            let effect = self
                .slots
                .get_mut(&watch)
                .and_then(|slot| slot.pending.pop_front())
                .expect("a queued watch has an Effect waiting");
            self.start_plan(effect, permit);
        }
    }

    /// Starts `effect`'s plan on `permit`, which it holds to its end, its run's diff file written
    /// where none of the run's plans has. A program of no command has no first step: its plan ends
    /// there, well, and the permit goes back.
    fn start_plan(&mut self, effect: Effect, permit: Permit) {
        let plan =
            Plan { unanswered: UnansweredEffect(effect.correlation), effect, cursor: 0, permit };
        // Before the diff file is written: such a plan has no step to read it.
        if plan.effect.program.ops().is_empty() {
            return self.finish(plan, EffectOutcome::Ok);
        }
        let slot = self.slots.get_mut(&plan.effect.watch).expect("a plan's slot outlives the plan");
        if slot.diff_file.is_none()
            && let Some(diff) = plan.effect.diff()
        {
            let (_, base) = resolve::resolve_cwd(&plan.effect);
            // Best-effort: on write failure the steps run without `SPECTER_DIFF_PATH`.
            slot.diff_file =
                DiffTempFile::create(&self.actuator.temp_dir, self.actuator.pid, base, diff)
                    .inspect_err(|error| {
                        tracing::warn!(
                            watch = %plan.effect.watch_name,
                            file = plan.effect.file().map(display),
                            correlation = %plan.effect.correlation,
                            ?error,
                            "tmp diff write failed; proceeding without SPECTER_DIFF_PATH",
                        );
                    })
                    .ok();
        }
        self.spawn(plan);
    }

    /// Spawns `plan`'s step at its cursor and starts the wait thread that reports its end. The caller
    /// installs the plan as its slot's running one before the controller next reads its reap
    /// receiver, so the thread's `ReapedStep` cannot arrive first. An error leaves nothing running,
    /// and is how the step ended.
    ///
    /// Every stage of the op ([`SpawnBody::stages`](specter_core::program::SpawnBody::stages); an
    /// exec is one) resolves against one `now`, so a pipe's stages agree on `${specter.time}` — the
    /// documented contract pins "the wall-clock instant immediately before the kernel runs the user's
    /// command", which for a pipe is the instant all stages start. A stage the resolver refuses
    /// spawns no stage of its step.
    fn spawn_step(&self, plan: &Plan) -> Result<Arc<Step>, Termination> {
        let (name, file, index) =
            (&plan.effect.watch_name, plan.effect.file().map(display), plan.cursor);
        let now = SystemTime::now();
        let (cwd, _) = resolve::resolve_cwd(&plan.effect);
        let diff_path = self.slots[&plan.effect.watch].diff_file.as_ref().map(DiffTempFile::path);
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
            .map_err(|error| {
                tracing::error!(
                    watch = %name,
                    file,
                    step = index,
                    %error,
                    "resolver error; aborting step"
                );
                Termination::Unstarted { errno: None }
            })?;
        let children = self.spawner.spawn(&specs, cwd).map_err(|error| {
            tracing::error!(watch = %name, file, step = index, ?cwd, ?error, "spawn failed");
            Termination::Unstarted { errno: error.raw_os_error() }
        })?;
        let step = Arc::new(Step {
            watch: Arc::clone(name),
            file: plan.effect.file().cloned(),
            index,
            stages: children.into_iter().map(Stage::new).collect(),
        });

        // A pipe goes by its last stage's pid, the one a shell's `$!` names.
        let pid = step.stages.last().expect("a spawn hands back a process a stage").pid();
        let wait_thread = thread::Builder::new()
            // Linux keeps 15 bytes of a thread's name: an 8-byte prefix leaves a 7-digit pid whole.
            .name(format!("act-job-{pid}"))
            .spawn({
                let (step, watch, reap_tx) =
                    (Arc::clone(&step), plan.effect.watch, self.reap_tx.clone());
                move || wait_step(&step, watch, &reap_tx)
            });
        if let Err(error) = wait_thread {
            tracing::error!(
                watch = %name,
                file,
                step = index,
                pid,
                ?error,
                "wait thread spawn failed; killing the step"
            );
            for stage in &step.stages {
                if let Err(kill_error) = stage.kill() {
                    tracing::warn!(
                        pid = stage.pid(),
                        error = ?kill_error,
                        "SIGKILL of an unwaited step failed"
                    );
                }
            }
            for stage in &step.stages {
                stage.wait();
            }
            // Its commands started, and ran until they were killed here.
            return Err(Termination::Internal);
        }
        // Each timer is armed once the wait thread stands, so a step whose timer cannot be armed is
        // left to that thread: it is killed, and its reap fails it. A deadline is the one bound on
        // a command, and it does not fail open for want of a thread.
        let armed = execs.iter().enumerate().try_for_each(|(stage, exec)| {
            timer::arm_timer(exec.timeout(), self.actuator.stop_grace, Arc::clone(&step), stage)
        });
        if let Err(error) = armed {
            tracing::error!(
                watch = %name,
                file,
                step = index,
                pid,
                ?error,
                "timer thread spawn failed; killing the step"
            );
            for stage in &step.stages {
                if let Err(kill_error) = stage.kill() {
                    tracing::warn!(
                        pid = stage.pid(),
                        error = ?kill_error,
                        "SIGKILL of an untimed step failed"
                    );
                }
            }
        }
        tracing::debug!(
            watch = %name,
            file,
            step = index,
            pid,
            stages = step.stages.len(),
            "spawned step"
        );
        Ok(step)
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
            let Some(RunningPlan { step, plan }) = slot.running.take() else {
                continue;
            };
            for stage in &step.stages {
                if let Err(error) = stage.stop() {
                    tracing::debug!(pid = stage.pid(), ?error, "drop-fallback SIGTERM failed");
                }
                if let Err(error) = stage.kill() {
                    tracing::debug!(pid = stage.pid(), ?error, "drop-fallback SIGKILL failed");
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
/// the child. The thread holds nothing of the plan or of its run: both stay on the controller, so a
/// panic caught here cannot unlink the run's diff file early.
fn wait_step(step: &Step, watch: WatchId, reap_tx: &Sender<ReapedStep>) {
    let file = step.file.as_ref().map(display);
    let outcome =
        std::panic::catch_unwind(AssertUnwindSafe(|| pipe::wait(step))).unwrap_or_else(|_| {
            tracing::error!(watch = %step.watch, file, step = step.index, "wait panicked");
            EffectOutcome::Failed(Termination::Internal)
        });
    if let Err(error) = reap_tx.send(ReapedStep { watch, outcome }) {
        // The controller has shut down ahead of us (post-shutdown orphan: the run's reap receiver
        // dropped with it; the wait thread is the only `ReapedStep` writer). The reap is no longer
        // interesting — emit at `debug!` so a future refactor that splits the controller /
        // reap-channel lifetime is observable in operator logs instead of silently swallowed.
        tracing::debug!(
            watch = %step.watch,
            file,
            step = step.index,
            ?error,
            "reap_tx send after controller exit"
        );
    }
}

#[cfg(test)]
mod tests {
    //! The state machine driven through its handlers, against the testkit spawner: what each handler
    //! leaves in the slots and the queue, which the controller harness in `pool.rs` cannot see.
    use super::super::SubprocessActuator;
    use super::{ActuatorState, ReapedStep};
    use crate::testkit::{
        EngineIn, MockSpawner, SignalRecord, actuator, file_effect, per_file_effect, steps_program,
    };
    use crate::{EffectCompleteSender, SendError};
    use crossbeam::channel::{Receiver, bounded, unbounded};
    use specter_core::testkit::{key, non_zero, predicate_then_program, true_program};
    use specter_core::{EffectCompletion, EffectOutcome, Termination, WatchId};
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    /// What a test's state runs against, built once: an actuator with an empty env snapshot, the
    /// testkit spawner, and an engine sink whose completions arrive on `completions`.
    struct Rig {
        actuator: SubprocessActuator,
        spawner: MockSpawner,
        engine: EngineIn,
        completions: Receiver<EffectCompletion>,
    }

    impl Rig {
        fn new(concurrency: usize) -> Self {
            let (tx, completions) = unbounded();
            Self {
                actuator: actuator(non_zero(concurrency)),
                spawner: MockSpawner::new(),
                engine: EngineIn(tx),
                completions,
            }
        }

        /// A state over the rig, and the receiver its wait threads report on.
        fn state(&self) -> (ActuatorState<'_>, Receiver<ReapedStep>) {
            let (reap_tx, reap_rx) = bounded(64);
            (ActuatorState::new(&self.actuator, &self.spawner, &self.engine, reap_tx), reap_rx)
        }

        /// The pid of the process spawned at `index`, counting from 0.
        fn pid(&self, index: usize) -> u32 {
            self.spawner.spawns()[index].pid
        }

        /// Ends process `pid` with `outcome`, and returns the report its step's wait thread sends.
        fn reap(
            &self, reaped: &Receiver<ReapedStep>, pid: u32, outcome: EffectOutcome,
        ) -> ReapedStep {
            self.spawner.complete(pid, outcome).expect("a spawned pid");
            reaped.recv_timeout(Duration::from_secs(5)).expect("the step's wait thread reports")
        }

        /// The next completion the engine was sent.
        fn completion(&self) -> EffectCompletion {
            self.completions.try_recv().expect("the engine was sent a completion")
        }

        /// The correlation of each step spawned, in the order the steps spawned.
        fn started(&self) -> Vec<u64> {
            self.spawner
                .spawns()
                .iter()
                .map(|spawn| {
                    let correlation = spawn.var("SPECTER_CORRELATION");
                    correlation
                        .expect("every step reads its correlation")
                        .parse()
                        .expect("a number")
                })
                .collect()
        }
    }

    // ---------- reaps ----------

    /// A reap whose slot runs no plan names nothing — a breach of the one-report-per-step rule. It
    /// sends nothing and moves nothing: not the slot it names, nor another watch's plan.
    #[test]
    fn a_reap_naming_no_running_plan_changes_nothing() {
        let rig = Rig::new(1);
        let (mut state, _reaped) = rig.state();
        let live = per_file_effect(20, 1, true_program(), Path::new("/"));
        let queued = per_file_effect(21, 2, true_program(), Path::new("/"));
        let (live_watch, queued_watch) = (live.watch, queued.watch);
        state.on_submit(live);
        state.on_submit(queued); // its turn waits for the one permit

        state.on_reap(ReapedStep { watch: queued_watch, outcome: EffectOutcome::Ok }, None);

        assert!(rig.completions.try_recv().is_err(), "nothing is sent");
        assert!(state.slots[&live_watch].running.is_some(), "the live plan runs on");
        assert_eq!(state.slots[&queued_watch].pending.len(), 1, "the named slot keeps its Effect");
        assert_eq!(state.ready_queue, [queued_watch]);
    }

    /// A step that fails ends its plan with its outcome, its later steps never spawned; the plan's
    /// slot goes with it, with no signal sent.
    #[test]
    fn a_failed_step_ends_its_plan_with_its_outcome() {
        let rig = Rig::new(2);
        let (mut state, reaped) = rig.state();
        let effect = per_file_effect(11, 1, steps_program([["/bin/true"]; 3]), Path::new("/"));
        let (watch, correlation) = (effect.watch, effect.correlation);
        state.on_submit(effect);

        let failed = EffectOutcome::Failed(Termination::Exit { code: 2 });
        state.on_reap(rig.reap(&reaped, rig.pid(0), failed), None);

        let completion = rig.completion();
        assert_eq!((completion.watch, completion.correlation), (watch, correlation));
        assert!(matches!(completion.outcome, EffectOutcome::Failed(Termination::Exit { code: 2 })));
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
        let effect = per_file_effect(10, 1, steps_program([["/bin/true"]; 3]), Path::new("/"));
        let watch = effect.watch;
        state.on_submit(effect);

        state.on_reap(rig.reap(&reaped, rig.pid(0), EffectOutcome::Ok), None);

        assert_eq!(rig.spawner.spawns().len(), 2, "step 1 spawned");
        let Some(running) = &state.slots[&watch].running else {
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
        let two_steps = steps_program([["/bin/true"]; 2]);
        state.on_submit(per_file_effect(1, 1, two_steps, Path::new("/")));
        state.on_submit(per_file_effect(2, 2, true_program(), Path::new("/")));
        let step0 = rig.reap(&reaped, rig.pid(0), EffectOutcome::Ok);

        state.on_submit(per_file_effect(3, 3, true_program(), Path::new("/")));
        assert_eq!(rig.started(), [1], "the submit starts nothing");
        state.on_reap(step0, None);
        for index in 1..3 {
            state.on_reap(rig.reap(&reaped, rig.pid(index), EffectOutcome::Ok), None);
        }

        assert_eq!(rig.started(), [1, 1, 2, 3]);
    }

    /// Once the daemon stops, a reap ends its plan as its step ended, whatever the step's edge: short
    /// of the last step, and at a predicate the stop ended, with no `else`, whose edge would end
    /// the plan well. Nothing starts after it, neither a later step nor the Effect that waits, with
    /// which the run's diff file goes.
    #[test]
    fn a_reap_at_shutdown_ends_its_plan_as_its_step_ended_and_starts_nothing() {
        let predicate = true_program().ops()[0].body().stages()[0].clone();
        let conditional = predicate_then_program(predicate.clone(), predicate);
        let stopped = EffectOutcome::Failed(Termination::Stopped);
        for (program, ended) in
            [(steps_program([["/bin/true"]; 3]), EffectOutcome::Ok), (conditional, stopped)]
        {
            let rig = Rig::new(2);
            let (mut state, reaped) = rig.state();
            state.on_submit(per_file_effect(15, 1, program, Path::new("/")));
            state.on_submit(per_file_effect(15, 2, true_program(), Path::new("/")));

            state.on_reap_drop(rig.reap(&reaped, rig.pid(0), ended));

            assert_eq!(rig.completion().outcome, ended);
            assert_eq!(rig.started(), [1], "neither a later step nor what waits starts");
            let step = &rig.spawner.spawns()[0];
            let diff_file = step.var("SPECTER_DIFF_PATH").expect("the run's diff file");
            drop(state);
            assert!(!Path::new(diff_file).exists(), "the file goes with the state");
        }
    }

    /// A run's commands read one diff file, there as the first of them is answered and gone as the
    /// last is: an engine sink looks into the temp dir at each completion. The run's second Effect
    /// is still in the channel as its first command is reaped, and finds the file all the same. The
    /// watch's next run reads another.
    #[test]
    fn a_runs_commands_read_one_diff_file_gone_before_the_last_is_answered() {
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
        let actuator =
            SubprocessActuator { temp_dir: dir.path().to_path_buf(), ..actuator(non_zero(1)) };
        let spawner = MockSpawner::new();
        let probe = TempDirProbe { dir: dir.path().to_path_buf(), held_a_file: Mutex::default() };
        let (reap_tx, reaped) = bounded(1);
        let mut state = ActuatorState::new(&actuator, &spawner, &probe, reap_tx);
        let effect = |correlation| per_file_effect(50, correlation, true_program(), Path::new("/"));
        state.on_submit(effect(1));
        for (index, next) in [Some(effect(2)), None].into_iter().enumerate() {
            spawner
                .complete(spawner.spawns()[index].pid, EffectOutcome::Ok)
                .expect("a spawned pid");
            let reaped = reaped.recv_timeout(Duration::from_secs(5)).expect("the step reports");
            state.on_reap(reaped, next);
        }
        state.on_submit(effect(3));

        let spawns = spawner.spawns();
        let [first, second, next_run] =
            [0, 1, 2].map(|index| spawns[index].var("SPECTER_DIFF_PATH").expect("a diff file"));
        assert!(Path::new(first).starts_with(dir.path()), "in the temp dir: {first}");
        assert_eq!(first, second, "one run, one file");
        assert_ne!(second, next_run, "another run, another file");
        assert_eq!(*probe.held_a_file.lock().unwrap(), [true, false]);
    }

    /// A program of no command ends its plan well where it starts: nothing spawns, its slot goes,
    /// and the Effect after it starts on the one permit it gave back.
    #[test]
    fn a_program_of_no_command_ends_its_plan_as_it_starts() {
        let rig = Rig::new(1);
        let (mut state, _reaped) = rig.state();
        let effect = per_file_effect(40, 1, Arc::default(), Path::new("/"));
        let (watch, correlation) = (effect.watch, effect.correlation);

        state.on_submit(effect);
        state.on_submit(per_file_effect(41, 2, true_program(), Path::new("/")));

        let completion = rig.completion();
        assert_eq!((completion.watch, completion.correlation), (watch, correlation));
        assert!(matches!(completion.outcome, EffectOutcome::Ok));
        assert_eq!(rig.started(), [2], "it spawns nothing, and the next starts");
        assert!(!state.slots.contains_key(&watch), "its slot goes with it");
    }

    // ---------- the queue ----------

    /// A watch's Effects start in the order they were submitted, whatever their files' order.
    #[test]
    fn a_watchs_effects_start_in_the_order_they_were_submitted() {
        let rig = Rig::new(4);
        let (mut state, reaped) = rig.state();
        for (file, correlation) in [("b", 1), ("c", 2), ("a", 3)] {
            state.on_submit(file_effect(file, &[], correlation, true_program(), Path::new("/")));
        }
        for index in 0..2 {
            state.on_reap(rig.reap(&reaped, rig.pid(index), EffectOutcome::Ok), None);
        }

        assert_eq!(rig.started(), [1, 2, 3]);
    }

    /// Watches take turns where permits are short: a plan's end sends its watch to the queue's back,
    /// behind a watch that waited, so with one permit A's three Effects and B's one start A, B, A, A.
    #[test]
    fn watches_take_turns_where_permits_are_short() {
        let rig = Rig::new(1);
        let (mut state, reaped) = rig.state();
        for correlation in 1..=3 {
            state.on_submit(per_file_effect(1, correlation, true_program(), Path::new("/")));
        }
        state.on_submit(per_file_effect(2, 9, true_program(), Path::new("/")));
        for index in 0..3 {
            state.on_reap(rig.reap(&reaped, rig.pid(index), EffectOutcome::Ok), None);
        }

        assert_eq!(rig.started(), [1, 9, 2, 3]);
    }

    /// Thirty thousand Effects of one watch whose turn has not come leave one slot, queued once.
    #[test]
    fn thirty_thousand_effects_of_one_watch_leave_one_slot_queued_once() {
        let rig = Rig::new(1);
        let (mut state, _reaped) = rig.state();
        // Its plan holds the one permit.
        state.on_submit(per_file_effect(2, 99, true_program(), Path::new("/")));
        for correlation in 1..=30_000 {
            let effect = per_file_effect(1, correlation, true_program(), Path::new("/"));
            state.on_submit(effect);
        }

        let watch: WatchId = key(1);
        assert_eq!(state.ready_queue, [watch]);
        assert_eq!(state.slots.len(), 2);
        assert_eq!(state.slots[&watch].pending.len(), 30_000);
    }

    /// Effects of one file wait their turns behind the plan in flight, every step of it, and each
    /// is answered: nothing is coalesced.
    #[test]
    fn effects_of_one_file_wait_their_turns_and_each_is_answered() {
        let rig = Rig::new(4);
        let (mut state, reaped) = rig.state();
        let two_steps = steps_program([["/bin/true"]; 2]);
        state.on_submit(per_file_effect(1, 1, two_steps, Path::new("/")));
        state.on_submit(per_file_effect(1, 2, true_program(), Path::new("/")));
        state.on_submit(per_file_effect(1, 3, true_program(), Path::new("/")));
        for index in 0..4 {
            state.on_reap(rig.reap(&reaped, rig.pid(index), EffectOutcome::Ok), None);
        }

        assert_eq!(rig.started(), [1, 1, 2, 3]);
        let answered: Vec<u64> = (0..3).map(|_| rig.completion().correlation.as_u64()).collect();
        assert_eq!(answered, [1, 2, 3]);
    }

    // ---------- a plan dropped ----------

    /// A plan dropped while its state lives, outside `finish`, would leave its run waiting for good:
    /// its `UnansweredEffect` makes the drop loud.
    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "dropped before it ended")]
    fn a_plan_dropped_outside_finish_is_loud() {
        let rig = Rig::new(1);
        let (mut state, _reaped) = rig.state();
        let effect = per_file_effect(30, 1, true_program(), Path::new("/"));
        let watch = effect.watch;
        state.on_submit(effect);

        state.slots.get_mut(&watch).expect("the plan's slot").running = None;
    }

    /// A state dropped with a plan running, another watch's Effect waiting for the permit, signals
    /// the running step SIGTERM then SIGKILL, and abandons its plan with no tripwire: the engine
    /// sink ends with the state.
    #[test]
    fn a_state_dropped_with_a_plan_running_signals_and_abandons_it() {
        let rig = Rig::new(1);
        let (mut state, _reaped) = rig.state();
        let two_steps = steps_program([["/bin/true"]; 2]);
        state.on_submit(per_file_effect(31, 1, two_steps, Path::new("/")));
        state.on_submit(per_file_effect(32, 2, true_program(), Path::new("/")));

        drop(state);

        let step = rig.pid(0);
        assert_eq!(rig.spawner.signals(), [SignalRecord::Term(step), SignalRecord::Kill(step)]);
    }
}
