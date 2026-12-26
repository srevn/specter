//! What reads the disk for the engine: a pool of worker threads ([`pool`]), and the walks they make,
//! one per [`specter_core::ProbeRead`] ([`walk`]).

use specter_core::ProbeFailure;

mod pool;
mod walk;

/// What a probe answers when the prober itself faults — a worker panic, or a walk that finds its
/// own scope broken — rather than the filesystem refusing a read: `Denied` with `EIO`, which no
/// syscall returned. The engine routes it as it routes any refusal, the loud answer a path that
/// should never run deserves.
const PROBER_FAULT: ProbeFailure = ProbeFailure::Denied { errno: libc::EIO };

pub use pool::{WorkerProber, default_concurrency};
pub use walk::WALK_DESCRIPTORS;
