//! The spawn seam: what the OS lets the pool do with a step's processes — start them, then wait on
//! and signal each through one handle, a [`Child`].

use specter_core::EffectOutcome;
use std::borrow::Cow;
use std::fmt;
use std::io;
use std::path::Path;

/// One `(name, value)` env-var pair the spawner passes to the child.
///
/// `key` is `&'static str` because every env-var name the resolver emits is a literal
/// (`"SPECTER_*"`); allocating those at the trait boundary would be pure waste. `value` is `Cow<'_,
/// str>` so the resolver can borrow from the [`specter_core::Effect`] (anchor path lossy-rendered,
/// a per-file Effect's file, `watch_name`, etc.) when the data is already there, and own only the
/// strings it genuinely synthesises (newline-joined diff lists, formatted timestamp, parent-dir
/// lossy, joined target path). The trait shape thereby matches the producer's natural lifetimes
/// instead of forcing a flatten-to-owned hop.
///
/// The lifetime `'a` ties the borrow to the source data — the [`specter_core::Effect`] and the
/// optional diff-temp path, both of which outlive the synchronous [`Spawner`] call.
#[derive(Clone, Debug)]
pub(crate) struct EnvVar<'a> {
    pub key: &'static str,
    pub value: Cow<'a, str>,
}

/// Process spawner — the single I/O seam between the actuator's (otherwise pure) state machine and
/// the OS.
///
/// It spawns a step's processes and wires a pipe's links, and nothing more: what a process is to
/// the pool — its stage's life ([`crate::lifecycle::Stage`]), its timer, a pipe's fold — is decided
/// above it, the same for every implementation.
///
/// Production = [`crate::os::OsSpawner`] (`std::process::Command`); tests = `testkit::MockSpawner`.
/// The controller thread is the sole caller and never hands its `&dyn Spawner` to another thread,
/// so the trait asks for neither `Send` nor `Sync`.
pub(crate) trait Spawner {
    /// Spawns one process per stage, each at the head of a process group of its own and each stage's
    /// stdout the next stage's stdin, and hands each back in stage order; an exec is one stage. It
    /// stops at the first that is refused, and holds no link's descriptor past its return.
    fn spawn(
        &self, stages: &[StageSpec<'_>], cwd: &Path,
    ) -> Result<Vec<Box<dyn Child>>, SpawnRefusal>;
}

/// The refusal of a stage, the one after those that `started`, which are handed back for the pool
/// to end.
#[derive(Debug)]
pub(crate) struct SpawnRefusal {
    pub started: Vec<Box<dyn Child>>,
    /// Its errno is the system's word, which the step's ending says
    /// ([`Termination::Unstarted`](specter_core::Termination::Unstarted)); one with none says that
    /// the system was never asked, as std's does of an argument that holds a NUL.
    pub error: io::Error,
}

/// One stage's command as the resolver rendered it: the program, its arguments, and the env it adds
/// to the daemon's own.
#[derive(Debug)]
pub(crate) struct StageSpec<'a> {
    pub program: String,
    pub args: Vec<String>,
    pub env: Vec<EnvVar<'a>>,
}

/// A spawned process, as the OS lets its parent wait on it and signal it.
///
/// `Send + Sync`: its stage is shared by the threads that wait on it, time it and stop it.
pub(crate) trait Child: fmt::Debug + Send + Sync {
    /// The process's id.
    fn pid(&self) -> u32;
    /// Blocks until the process ends, and reaps it. Its number is free for reuse once this returns,
    /// so a second call would reap whatever took it.
    fn wait(&self) -> io::Result<EffectOutcome>;
    /// Sends SIGTERM to the group the process leads; a group already gone is no error.
    fn signal_term(&self) -> io::Result<()>;
    /// Sends SIGKILL to the group the process leads; a group already gone is no error.
    fn signal_kill(&self) -> io::Result<()>;
}
