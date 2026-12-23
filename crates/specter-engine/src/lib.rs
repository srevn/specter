//! `specter-engine` — pure step machine.

// `forbid` cannot be lifted at any inner scope, so no unsafe code compiles in the engine.
#![forbid(unsafe_code)]

mod burst;
mod claim;
mod counter;
mod coverage;
mod descent;
mod discovery;
mod engine;
mod fire;
mod graft;
mod input;
mod probe;
mod step;
mod transitions;
mod tree;
mod wanted;
mod watch;

pub use engine::Engine;
pub use input::Input;
pub use probe::ProbeOp;
pub use step::StepOutput;
pub use watch::{
    AbsorbWindow, Baseline, FireHistory, ReactionAccount, RunEnd, TreeSnapshot, WatchAccount,
};

#[cfg(feature = "testkit")]
pub mod testkit;
