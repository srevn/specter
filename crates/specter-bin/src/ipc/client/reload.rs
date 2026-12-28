//! `specter reload` client handler — operator-requested config reload over IPC. Equivalent in effect
//! to a SIGHUP, but told as [`specter_core::ReloadTrigger::Ipc`]'s.
//!
//! The answer is the reload's: `ok` once the daemon took the file, and
//! [`crate::ipc::protocol::WireErrorCode::ReloadRefused`] with each mistake of a file it refused,
//! which exits `1` as every unit-ack verb's error does.

use specter_config::ClientArgs;
use std::process::ExitCode;

use crate::ipc::client::connect::Verb;
use crate::ipc::protocol::WireRequest;

pub(crate) fn run(args: &ClientArgs) -> ExitCode {
    Verb::new(args, "reload").one_shot_unit(&WireRequest::Reload)
}
