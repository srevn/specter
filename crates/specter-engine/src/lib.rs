//! `specter-engine` — pure step machine.

// `forbid` cannot be lifted at any inner scope, so no unsafe code compiles in the engine.
#![forbid(unsafe_code)]

mod account;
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
mod model;
mod output;
mod path;
mod probe;
mod timer;
mod transitions;
mod wanted;

pub use account::{ReactionAccount, WatchAccount};
pub use engine::Engine;
pub use input::Input;
pub use model::{AbsorbWindow, Baseline, FireHistory, RunEnd, TimerKind, TreeSnapshot};
pub use output::{StepOutput, StepOutputParts};
pub use probe::ProbeOp;
pub use timer::TimerEntry;

#[cfg(feature = "testkit")]
pub mod testkit;
