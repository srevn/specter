//! `specter-config` — TOML parsing, validation, hot-reload diff.
//!
//! Stateless translation layer. Inputs: TOML strings, file paths, CLI argv. Outputs: [`Config`],
//! [`SubRegistryDiff`](specter_core::SubRegistryDiff), [`Cli`]. No engine or actor deps.

// Config is pure data — TOML parse + clap argv + a SubRegistryDiff. No FFI need exists or is
// foreseeable; `forbid` is the strictest level (cannot be locally overridden by `#[allow]`), matching
// the discipline of `core` / `engine`.
#![forbid(unsafe_code)]

mod action;
mod cli;
mod config;
mod diff;
mod duration;
mod error;
mod metadata;
mod path;
mod raw;
mod template;

pub use cli::{
    AbsorbArgs, Cli, ClientArgs, ColorWhen, Command, DaemonArgs, ListArgs, NameTargetArgs,
    OutputFormat, ShowArgs, StatusArgs, TailArgs, WaitArgs, WaitKind,
};
pub use config::{Config, LogConfig, LogDestination, LogLevel, SubSpec, WatchTarget};
pub use diff::diff;
pub use duration::DisplayDuration;
pub use error::{ConfigError, IssueKind, ValidationIssue};
pub use metadata::FileMetadata;
pub use template::{TemplateError, parse_arg};
