//! `specter-config` — TOML parsing and validation.
//!
//! Stateless translation layer: a TOML text in and a [`Config`] out, the command line's words in
//! and a [`Cli`] out. Nothing here asks the disk, so a config is refused for its text alone. No
//! engine or actor deps.

// Config is pure data — TOML parse + clap argv. No FFI need exists or is foreseeable; `forbid` is
// the strictest level (cannot be locally overridden by `#[allow]`), as in `core` and `engine`.
#![forbid(unsafe_code)]

mod action;
mod cli;
mod config;
mod duration;
mod error;
mod raw;
mod template;

pub use cli::{
    AbsorbArgs, Cli, ClientArgs, ColorWhen, Command, DaemonArgs, ListArgs, LogArgs, NameTargetArgs,
    OutputFormat, ShowArgs, StatusArgs, TailArgs, WaitArgs, WaitKind,
};
pub use config::{Config, LogConfig, LogLevel};
pub use duration::DisplayDuration;
pub use error::{ConfigError, IssueKind, ValidationIssue};
pub use template::{TemplateError, parse_arg};
