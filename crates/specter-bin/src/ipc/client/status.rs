//! `specter status` client handler.
//!
//! Resolves the daemon's socket path (CLI override or per-platform default), connects, ships a
//! [`WireRequest::Status`], parses the [`ResponsePayload::Status`], and prints it by
//! [`crate::ipc::render::status`] (default `-o human`) or as JSON (`-o json`).
//!
//! Exit codes match the rest of the client surface: `0` success, `1` connect / protocol /
//! unexpected-response failure.

use specter_config::StatusArgs;
use std::process::ExitCode;

use crate::ipc::client::connect::Verb;
use crate::ipc::protocol::{ResponsePayload, WireRequest};
use crate::ipc::render::status;

/// Run the `specter status` round-trip.
pub(crate) fn run(args: &StatusArgs) -> ExitCode {
    let verb = Verb::new(&args.client, "status");
    let status = match verb.round_trip(&WireRequest::Status) {
        Ok(ResponsePayload::Status(status)) => *status,
        Ok(payload) => return verb.fail_response(payload),
        Err(code) => return code,
    };
    verb.render_response(args.output, &status, status::render)
}
