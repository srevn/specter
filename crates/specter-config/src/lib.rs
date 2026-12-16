//! `specter-config` — TOML parsing and validation.
//!
//! Stateless translation layer. Inputs: TOML strings, file paths, CLI argv. Outputs: [`Config`],
//! [`Cli`], and a path resolved as a watch's is ([`canonicalize_lenient`]). No engine or actor deps.

// Config is pure data — TOML parse + clap argv. No FFI need exists or is foreseeable; `forbid` is
// the strictest level (cannot be locally overridden by `#[allow]`), as in `core` and `engine`.
#![forbid(unsafe_code)]

mod action;
mod cli;
mod config;
mod duration;
mod error;
mod path;
mod raw;
mod template;

pub use cli::{
    AbsorbArgs, Cli, ClientArgs, ColorWhen, Command, DaemonArgs, ListArgs, NameTargetArgs,
    OutputFormat, ShowArgs, StatusArgs, TailArgs, WaitArgs, WaitKind,
};
pub use config::{Config, LogConfig, LogDestination, LogLevel};
pub use duration::DisplayDuration;
pub use error::{ConfigError, IssueKind, ValidationIssue};
pub use path::{PathError, canonicalize_lenient};
pub use template::{TemplateError, parse_arg};
