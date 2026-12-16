//! `specter status` client handler.
//!
//! Resolves the daemon's socket path (CLI override or per-platform default), connects, ships a
//! [`WireRequest::Status`], parses the [`ResponsePayload::Status`], and dispatches to
//! [`crate::ipc::render::status`] (default `-o human`) or serialises the response verbatim (`-o
//! json`).
//!
//! Exit codes mirror the daemon convention: `0` success, `1` connect/protocol failure, `2` reserved
//! for the stub (unreachable once this verb is dispatched here).

use specter_config::StatusArgs;
use std::process::ExitCode;

use crate::ipc::client::connect::Verb;
use crate::ipc::protocol::{ResponsePayload, WireRequest};
use crate::ipc::render::status;

/// Run the `specter status` round-trip.
pub(crate) fn run(args: &StatusArgs) -> ExitCode {
    let verb = Verb::new(&args.client, "status");
    let status = match verb.round_trip(&WireRequest::Status) {
        Ok(ResponsePayload::Status(status)) => status,
        Ok(payload) => return verb.fail_response(payload),
        Err(code) => return code,
    };
    verb.render_response(args.output, &status, status::render)
}
