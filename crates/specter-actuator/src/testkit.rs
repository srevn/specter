//! Test fixtures behind the `testkit` Cargo feature.
//!
//! [`MockSpawner`] stands in for the crate's spawner without forking: it records every stage it
//! spawns and every signal each process it hands back is sent, and each process ends when the test
//! says, with what the test says — at once ([`MockSpawner::complete`]), or at the next signal it is
//! sent ([`MockSpawner::complete_on_signal`]). The pool's queue, its concurrency and its shutdown
//! are tested against it without forking real children.

use crate::spawner::{Child, Spawner, StageSpec};
use crate::{EffectCompleteSender, SendError};
use compact_str::CompactString;
use crossbeam::channel::{Receiver, Sender, bounded};
use specter_core::program::{BranchTarget, MultiStage, ProgramBuilder, SpawnBody};
use specter_core::testkit::{effect, key};
use specter_core::{
    ActionProgram, ArgPart, ArgTemplate, Diff, Effect, EffectCompletion, EffectOutcome,
    EffectTarget, EntryKind, EntryRef, ExecAction, FsIdentity, ResourceId,
};
use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// One recorded stage — what the controller passed to `Spawner::spawn`, a stage at a time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpawnRecord {
    pub pid: u32,
    pub argv: Vec<String>,
    pub env: Vec<(String, String)>,
    pub cwd: PathBuf,
}

/// A signal a spawned process was sent, by its pid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignalRecord {
    Term(u32),
    Kill(u32),
}

/// Pure-Rust `Spawner` test fixture.
#[derive(Debug)]
pub struct MockSpawner {
    next_pid: AtomicU32,
    spawns: Mutex<Vec<SpawnRecord>>,
    signals: Arc<Mutex<Vec<SignalRecord>>>,
    /// Per-pid completion sender; the child's wait reads from the corresponding receiver. Tests
    /// inject outcomes via `complete`.
    completions: Mutex<BTreeMap<u32, Sender<EffectOutcome>>>,
    /// Per pid, the outcome its process ends with at the next signal it is sent, where the test armed
    /// one ([`Self::complete_on_signal`]).
    on_signal: Arc<Mutex<BTreeMap<u32, EffectOutcome>>>,
    /// If set, every `spawn` returns this error instead of recording the call. Used to test the
    /// spawn-fail synthesis path.
    inject_spawn_error: Mutex<Option<io::ErrorKind>>,
}

impl Default for MockSpawner {
    fn default() -> Self {
        Self {
            next_pid: AtomicU32::new(10000),
            spawns: Mutex::new(Vec::new()),
            signals: Arc::new(Mutex::new(Vec::new())),
            completions: Mutex::new(BTreeMap::new()),
            on_signal: Arc::new(Mutex::new(BTreeMap::new())),
            inject_spawn_error: Mutex::new(None),
        }
    }
}

impl MockSpawner {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Snapshot the recorded spawn calls without draining.
    pub fn spawns(&self) -> Vec<SpawnRecord> {
        self.spawns.lock().unwrap().clone()
    }

    /// Drain and return the recorded signal calls.
    pub fn take_signals(&self) -> Vec<SignalRecord> {
        std::mem::take(&mut self.signals.lock().unwrap())
    }

    /// Snapshot the recorded signal calls without draining.
    pub fn signals(&self) -> Vec<SignalRecord> {
        self.signals.lock().unwrap().clone()
    }

    /// Cause the spawned child with `pid` to return `outcome` from its `wait`. Returns `Err` if `pid`
    /// was never spawned or its child has been dropped.
    pub fn complete(&self, pid: u32, outcome: EffectOutcome) -> Result<(), &'static str> {
        // Clone the Sender so the lock is released before send (avoids holding the Mutex across the
        // channel operation).
        let end = self.completions.lock().unwrap().get(&pid).cloned().ok_or("unknown pid")?;
        end.send(outcome).map_err(|_| "the child was dropped")
    }

    /// Cause the spawned child with `pid` to return `outcome` from its `wait` at the next signal it
    /// is sent, as a process ends that the signal kills, or that traps it and exits.
    pub fn complete_on_signal(&self, pid: u32, outcome: EffectOutcome) {
        self.on_signal.lock().unwrap().insert(pid, outcome);
    }

    /// Configure subsequent `spawn` calls to return the given error kind.
    pub fn inject_spawn_error(&self, kind: io::ErrorKind) {
        *self.inject_spawn_error.lock().unwrap() = Some(kind);
    }

    /// Clear any previously-set spawn-error injection.
    pub fn clear_spawn_error(&self) {
        *self.inject_spawn_error.lock().unwrap() = None;
    }
}

impl Spawner for MockSpawner {
    fn spawn(&self, stages: &[StageSpec<'_>], cwd: &Path) -> io::Result<Vec<Box<dyn Child>>> {
        // Copy out of the lock before checking — Mutex guard's significant Drop should not span the
        // if-let body.
        let injected = *self.inject_spawn_error.lock().unwrap();
        if let Some(kind) = injected {
            return Err(io::Error::from(kind));
        }
        let mut children: Vec<Box<dyn Child>> = Vec::with_capacity(stages.len());
        for stage in stages {
            let pid = self.next_pid.fetch_add(1, Ordering::SeqCst);
            let (end, ending) = bounded::<EffectOutcome>(1);
            self.completions.lock().unwrap().insert(pid, end.clone());
            self.spawns.lock().unwrap().push(SpawnRecord {
                pid,
                argv: std::iter::once(&stage.program).chain(&stage.args).cloned().collect(),
                env: stage
                    .env
                    .iter()
                    .map(|e| (e.key.to_owned(), e.value.as_ref().to_owned()))
                    .collect(),
                cwd: cwd.to_owned(),
            });
            children.push(Box::new(MockChild {
                pid,
                end,
                ending,
                signals: Arc::clone(&self.signals),
                on_signal: Arc::clone(&self.on_signal),
            }));
        }
        Ok(children)
    }
}

/// A process the mock spawned: its wait answers what is sent on its own end, by the test or by the
/// signal the test armed.
struct MockChild {
    pid: u32,
    end: Sender<EffectOutcome>,
    ending: Receiver<EffectOutcome>,
    signals: Arc<Mutex<Vec<SignalRecord>>>,
    on_signal: Arc<Mutex<BTreeMap<u32, EffectOutcome>>>,
}

impl MockChild {
    /// Records `signal` and, where the test armed one, ends the process with its outcome.
    fn receive(&self, signal: SignalRecord) {
        self.signals.lock().unwrap().push(signal);
        let armed = self.on_signal.lock().unwrap().remove(&self.pid);
        if let Some(outcome) = armed {
            // A full end already holds what the wait will answer.
            let _ = self.end.try_send(outcome);
        }
    }
}

impl Child for MockChild {
    fn pid(&self) -> u32 {
        self.pid
    }

    fn wait(&self) -> io::Result<EffectOutcome> {
        // The child holds a sender of its own end, so the channel never closes under its wait.
        Ok(self.ending.recv().expect("a child's own end never closes"))
    }

    fn signal_term(&self) -> io::Result<()> {
        self.receive(SignalRecord::Term(self.pid));
        Ok(())
    }

    fn signal_kill(&self) -> io::Result<()> {
        self.receive(SignalRecord::Kill(self.pid));
        Ok(())
    }
}

/// The engine's end of the actuator, as a test holds it: each completion sent on as it came.
#[derive(Debug)]
pub struct EngineIn(pub Sender<EffectCompletion>);

impl EffectCompleteSender for EngineIn {
    fn send(&self, completion: EffectCompletion) -> Result<(), SendError> {
        self.0.send(completion).map_err(|_| SendError)
    }
}

/// `steps` run in turn, each an `Exec` of its literal argv that no deadline stops: a step's success
/// goes on to the next, the last's escapes, and any step's failure ends the plan with its outcome.
#[must_use]
pub fn steps_program<S, A>(steps: S) -> Arc<ActionProgram>
where
    S: IntoIterator<Item = A>,
    A: IntoIterator,
    A::Item: Into<CompactString>,
{
    let mut builder = ProgramBuilder::new();
    let mut steps = steps.into_iter().peekable();
    while let Some(argv) = steps.next() {
        let step = builder.emit(SpawnBody::Exec(literal_exec(argv)));
        let on_ok =
            if steps.peek().is_some() { builder.continue_to_next() } else { BranchTarget::Escape };
        builder.patch_on_ok(step, on_ok).expect("the next slot and an escape are both accepted");
        builder.patch_on_failed(step, BranchTarget::Terminate).expect("a terminate is accepted");
    }
    Arc::new(builder.build().expect("each step's edges patched, its next step emitted"))
}

/// One op piping `stages`, each an `Exec` of its literal argv that no deadline stops: its success
/// escapes and its failure ends the plan.
#[must_use]
pub fn pipe_program<S, A>(stages: S) -> Arc<ActionProgram>
where
    S: IntoIterator<Item = A>,
    A: IntoIterator,
    A::Item: Into<CompactString>,
{
    let stages = MultiStage::new(stages.into_iter().map(literal_exec).collect())
        .expect("a pipe of two stages or more");
    let mut builder = ProgramBuilder::new();
    let pipe = builder.emit(SpawnBody::Pipe(stages));
    builder.patch_on_ok(pipe, BranchTarget::Escape).expect("an escape is accepted");
    builder.patch_on_failed(pipe, BranchTarget::Terminate).expect("a terminate is accepted");
    Arc::new(builder.build().expect("one op, both edges patched"))
}

/// An `Exec` of the literal `argv`, which no deadline stops.
fn literal_exec<A>(argv: A) -> ExecAction
where
    A: IntoIterator,
    A::Item: Into<CompactString>,
{
    ExecAction::new(
        argv.into_iter().map(|arg| ArgTemplate::new([ArgPart::literal(arg)])),
        Duration::MAX,
    )
}

/// The per-file Effect of Sub `sub` on Profile `profile`, for the file at slot `resource`, correlated
/// `correlation`: `program` run in `cwd`.
///
/// Each id is the [`key`] of the slot its argument names, and the file's segment and diff are empty.
#[must_use]
pub fn per_file_effect(
    sub: u64, profile: u64, resource: u64, correlation: u64, program: Arc<ActionProgram>,
    cwd: &Path,
) -> Effect {
    Effect {
        sub: key(sub),
        profile: key(profile),
        correlation: correlation.into(),
        program,
        anchor_path: Arc::from(cwd),
        target: EffectTarget::PerFile {
            resource: key(resource),
            relative: CompactString::default(),
            diff: Arc::default(),
        },
        ..effect()
    }
}

/// The per-file Effect for the file at `relative`, of a fire that created `created`, each a file at
/// its path under the anchor and its inode: `program` run in `cwd`, correlated `correlation`, its
/// ids the null keys.
#[must_use]
pub fn file_effect(
    relative: &str, created: &[(&str, u64)], correlation: u64, program: Arc<ActionProgram>,
    cwd: &Path,
) -> Effect {
    let entries = created.iter().map(|&(path, inode)| EntryRef {
        relative: path.into(),
        kind: EntryKind::File,
        fs_id: FsIdentity::synthetic(inode, 0),
    });
    Effect {
        correlation: correlation.into(),
        program,
        anchor_path: Arc::from(cwd),
        target: EffectTarget::PerFile {
            resource: ResourceId::default(),
            relative: relative.into(),
            diff: Arc::new(Diff { created: entries.collect(), ..Diff::default() }),
        },
        ..effect()
    }
}

/// The subtree Effect of Sub `sub` on Profile `profile`, correlated `correlation` and carrying no
/// diff: `program` run in `cwd`.
///
/// Each id is the [`key`] of the slot its argument names.
#[must_use]
pub fn subtree_effect(
    sub: u64, profile: u64, correlation: u64, program: Arc<ActionProgram>, cwd: &Path,
) -> Effect {
    Effect {
        sub: key(sub),
        profile: key(profile),
        correlation: correlation.into(),
        program,
        anchor_path: Arc::from(cwd),
        ..effect()
    }
}

#[cfg(test)]
impl MockSpawner {
    /// `count` stages over processes the mock spawned, each running `/bin/true` in `/`, as the pool
    /// holds a step's.
    pub(crate) fn stages(&self, count: usize) -> Vec<crate::lifecycle::Stage> {
        let specs: Vec<_> = (0..count).map(|_| stage(&["/bin/true"])).collect();
        let children = self.spawn(&specs, Path::new("/")).expect("the mock spawns");
        children.into_iter().map(crate::lifecycle::Stage::new).collect()
    }

    /// A step of `count` stages, as [`Self::stages`] makes them: the first op of a subtree Effect's
    /// program.
    pub(crate) fn step(&self, count: usize) -> crate::lifecycle::Step {
        crate::lifecycle::Step {
            watch: "build".into(),
            file: None,
            index: 0,
            stages: self.stages(count).into(),
        }
    }
}

/// An actuator over `concurrency` permits, as [`crate::SubprocessActuator::new`] makes one but for
/// its env snapshot, which is empty: no command reads the test's own environment through
/// `${env.<NAME>}`. A test sets another setting over it by name, in a struct update.
#[cfg(test)]
pub(crate) fn actuator(concurrency: std::num::NonZeroUsize) -> crate::SubprocessActuator {
    crate::SubprocessActuator {
        env_snapshot: crate::env::EnvSnapshot::from_vars_os([]),
        ..crate::SubprocessActuator::new(concurrency, None)
    }
}

/// A stage running `command` — its program, then its arguments — with no env of its own.
#[cfg(test)]
pub(crate) fn stage(command: &[&str]) -> StageSpec<'static> {
    let (program, args) = command.split_first().expect("a stage names its program");
    StageSpec {
        program: (*program).to_owned(),
        args: args.iter().map(|&arg| arg.to_owned()).collect(),
        env: Vec::new(),
    }
}

/// What `body` returns, run on a thread of its own; the test fails where five seconds pass first,
/// so a rule broken by a wait that never ends fails the run rather than hangs it.
#[cfg(test)]
pub(crate) fn in_time<T: Send + 'static>(body: impl FnOnce() -> T + Send + 'static) -> T {
    let (returned, answer) = bounded(1);
    std::thread::spawn(move || {
        let _ = returned.send(body());
    });
    answer.recv_timeout(std::time::Duration::from_secs(5)).expect("it returns within five seconds")
}
