//! `specter reload` client handler — operator-requested config reload over IPC. Equivalent in effect
//! to a SIGHUP, but with the per-operator attribution surfaced via
//! [`crate::ipc::protocol::ReloadTrigger::Ipc`].
//!
//! The answer is the reload's: `ok` once the daemon took the file, and
//! [`crate::ipc::protocol::WireErrorCode::ReloadRefused`] with the loader's message for a file it
//! refused, which exits `1` as every unit-ack verb's error does.

use specter_config::ClientArgs;
use std::process::ExitCode;

use crate::ipc::client::connect::Verb;
use crate::ipc::protocol::WireRequest;

pub(crate) fn run(args: &ClientArgs) -> ExitCode {
    Verb::new(args, "reload").one_shot_unit(&WireRequest::Reload)
}
