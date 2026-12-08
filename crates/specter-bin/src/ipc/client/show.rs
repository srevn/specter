//! `specter show <name>` client handler.
//!
//! Distinct exit-code discipline: `Unknown` → `1` (typo / stale name), `Active` / `Disabled` → `0`
//! (the operator-declared name resolved). Operators chain `specter show foo && do-thing` to gate on
//! existence in the operator's config.
//!
//! The exit-code derivation lives at the bottom of the response match, after rendering — that keeps
//! the `Unknown → 1` rule single-source across `-o human` and `-o json`.

use compact_str::CompactString;
use specter_config::{OutputFormat, ShowArgs};
use std::process::ExitCode;

use crate::ipc::client::connect::Verb;
use crate::ipc::protocol::{ResponsePayload, ShowResponse, WireRequest};
use crate::ipc::render::show;

/// Run the `specter show` round-trip.
///
/// `name` is converted into [`CompactString`] at the call site so the wire request reuses the same
/// string shape the server's [`crate::ipc::protocol::WireRequest::Show`] holds.
pub(crate) fn run(args: &ShowArgs) -> ExitCode {
    let request = WireRequest::Show { name: CompactString::from(args.name.as_str()) };
    let verb = Verb::new(&args.client, "show");
    let show = match verb.round_trip(&request) {
        Ok(ResponsePayload::Show(show)) => show,
        Ok(payload) => return verb.fail_response(payload),
        Err(code) => return code,
    };
    render_show(verb, args.output, &show)
}

/// Render the [`ShowResponse`] and derive the exit code from its arm. Lifting the derivation above
/// the format match keeps the rule single-source across `-o human` and `-o json`. The stdout
/// [`Styler`](crate::ipc::render::style::Styler) resolves only on the `-o human` path — `-o json`
/// bypasses color entirely.
fn render_show(verb: Verb<'_>, output: OutputFormat, show: &ShowResponse) -> ExitCode {
    if let Err(code) = verb.try_render_response(output, show, show::render) {
        return code;
    }
    // Exit code derives from the response arm, not the output format — a delivered (or pipe-closed)
    // render falls through here — so the `Unknown → 1` rule stays single-source across `-o human`
    // and `-o json`.
    match show {
        ShowResponse::Unknown { .. } => ExitCode::from(1),
        ShowResponse::Active(_) | ShowResponse::Disabled { .. } => ExitCode::SUCCESS,
    }
}
