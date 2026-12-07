//! `specter list` client handler.
//!
//! Same shape as [`super::status::run`]: round-trip through [`super::connect::Verb::round_trip`],
//! dispatch on the output format, render through [`crate::ipc::render::list`] or emit the
//! deserialised JSON verbatim.
//!
//! Exit codes match the rest of the client surface: `0` success, `1` connect / protocol /
//! unexpected-response failure.

use specter_config::ListArgs;
use std::process::ExitCode;

use crate::ipc::client::connect::Verb;
use crate::ipc::protocol::{ResponsePayload, WireRequest};
use crate::ipc::render::list;

/// Run the `specter list` round-trip.
///
/// `-o json` re-serialises the deserialised carrier so the JSON on stdout matches the daemon's
/// emission byte-for-byte (the wire shape is the single canonical form). `-o human` defers column
/// gating to [`list::render`] — the server's response is lossless regardless of `args.wide`.
pub(crate) fn run(args: &ListArgs) -> ExitCode {
    let verb = Verb::new(&args.client, "list");
    let list = match verb.round_trip(&WireRequest::List) {
        Ok(ResponsePayload::List(list)) => list,
        Ok(payload) => return verb.fail_response(payload),
        Err(code) => return code,
    };
    verb.render_response(args.output, &list, |buf, response, styler| {
        list::render(buf, response, args.wide, styler);
    })
}
