//! What reads the disk for the engine: a pool of worker threads ([`pool`]), and the walks they make,
//! one per [`specter_core::ProbeRead`] ([`walk`]).

mod pool;
mod walk;

pub use pool::{WorkerProber, default_concurrency};
pub use walk::WALK_DESCRIPTORS;
