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
pub use coverage::covers;
pub use engine::Engine;
pub use timer::TimerEntry;

#[cfg(feature = "testkit")]
pub mod testkit;
