//! `specter show <name>` client handler.
//!
//! Same shape as [`super::status::run`]. A name of the config's is answered whether its block is on
//! or off, and one nothing has is refused, so operators chain `specter show foo && do-thing` to gate
//! on existence in their config.
//!
//! Exit codes match the rest of the client surface: `0` success, `1` connect / protocol /
//! unexpected-response failure, the daemon's structured `Err` among them.

use compact_str::CompactString;
use specter_config::ShowArgs;
use std::process::ExitCode;

use crate::ipc::client::connect::Verb;
use crate::ipc::protocol::{ResponsePayload, WireRequest};
use crate::ipc::render::show;

/// Run the `specter show` round-trip.
pub(crate) fn run(args: &ShowArgs) -> ExitCode {
    let request = WireRequest::Show { name: CompactString::from(args.name.as_str()) };
    let verb = Verb::new(&args.client, "show");
    let show = match verb.round_trip(&request) {
        Ok(ResponsePayload::Show(show)) => show,
        Ok(payload) => return verb.fail_response(payload),
        Err(code) => return code,
    };
    verb.render_response(args.output, &show, show::render)
}
