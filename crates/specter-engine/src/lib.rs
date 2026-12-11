//! `specter-engine` — pure step machine.

// `forbid` cannot be lifted at any inner scope, so no unsafe code compiles in the engine.
#![forbid(unsafe_code)]

mod account;
mod burst;
mod claims;
mod counter;
mod coverage;
mod descent;
mod discovery;
mod engine;
mod fire;
mod graft;
mod input;
mod output;
mod path;
mod probe;
mod timer;
mod transitions;
mod watch;

pub use account::{Watch, WatchReaction};
pub use coverage::covers;
pub use engine::Engine;
pub use input::Input;
pub use output::StepOutput;
pub use probe::ProbeOp;
pub use timer::TimerEntry;
pub use watch::WatchOp;

#[cfg(feature = "testkit")]
pub mod testkit;
