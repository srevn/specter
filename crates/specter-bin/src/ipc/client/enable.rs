//! `specter enable <name>` client handler — clears a runtime disable override, and the watch attaches
//! anew where the file holds its block enabled. One that is on already answers `Ok`.
//!
//! Where the file holds the block off, the override is cleared all the same, and the answer is
//! [`crate::ipc::protocol::WireErrorCode::Disabled`].
//!
//! Exit-code discipline matches the other unit-ack verbs.

use compact_str::CompactString;
use specter_config::NameTargetArgs;
use std::process::ExitCode;

use crate::ipc::client::connect::Verb;
use crate::ipc::protocol::WireRequest;

pub(crate) fn run(args: &NameTargetArgs) -> ExitCode {
    let request = WireRequest::Enable { name: CompactString::from(args.name.as_str()) };
    Verb::new(&args.client, "enable").one_shot_unit(&request)
}
