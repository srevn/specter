//! `specter disable <name>` client handler — a runtime override that holds a watch off by name, a
//! dynamic one with its matches, and one that is off already as any other. The override stands until
//! `enable` clears it, or until a reload takes a file without the watch's `[[watch]]` block.
//!
//! Exit-code discipline matches the other unit-ack verbs (`enable` / `reload`): `0` on `Ok`, `1` on
//! any structured failure (connect / send / receive / daemon-side `Err`). The structured `code:`
//! prefix on stderr (e.g. `unknown_watch`, `is_a_match`) lets operator scripts distinguish failure
//! modes without a per-mode exit code — the wire-stable codes carry the categorisation.

use compact_str::CompactString;
use specter_config::NameTargetArgs;
use std::process::ExitCode;

use crate::ipc::client::connect::Verb;
use crate::ipc::protocol::WireRequest;

pub(crate) fn run(args: &NameTargetArgs) -> ExitCode {
    let request = WireRequest::Disable { name: CompactString::from(args.name.as_str()) };
    Verb::new(&args.client, "disable").one_shot_unit(&request)
}
