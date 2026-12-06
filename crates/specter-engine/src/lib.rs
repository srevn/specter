//! `specter-engine` — pure step machine.

// `forbid` cannot be lifted at any inner scope, so no unsafe code compiles in the engine.
#![forbid(unsafe_code)]

mod burst;
mod claims;
mod counter;
mod coverage;
mod descent;
mod discovery;
mod engine;
mod fire;
mod graft;
mod path;
mod probe;
mod timer;
mod transitions;
mod watch;

pub use burst::UnwatchedEntries;
// `covers` is the only cross-crate coverage primitive. `nearest_covering_ancestor` is engine-internal
// (`pub(crate)` in `coverage`): it is the reconfirm query core, with no external consumer.
pub use coverage::covers;
pub use engine::Engine;
// `TimerHeap` itself is engine-internal (`pub(crate)`); only `TimerEntry` crosses the crate boundary
// — the bin layer reads its fields off the `Engine::pop_expired` return value.
pub use timer::TimerEntry;

#[cfg(feature = "testkit")]
pub mod testkit;
