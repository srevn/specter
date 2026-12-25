//! `specter absorb <name> [--for <dur>]` client handler — arm a fold-without-fire window on the named
//! watch. The next fireable burst (or an in-flight one) advances the baseline silently instead of
//! firing, folding an expected replication rather than echoing it.
//!
//! Exit-code discipline matches the other unit-ack verbs (`disable` / `enable` / `reload`): `0` on
//! `Ok`, `1` on any structured failure (connect / send / receive / daemon-side `Err`). The structured
//! `code:` prefix on stderr (e.g. `unknown_watch`, `minted_watch_no_op`, `shutting_down`) lets
//! operator scripts distinguish failure modes without a per-mode exit code.

use compact_str::CompactString;
use specter_config::AbsorbArgs;
use specter_core::millis;
use std::process::ExitCode;

use crate::ipc::client::connect::Verb;
use crate::ipc::protocol::WireRequest;

pub(crate) fn run(args: &AbsorbArgs) -> ExitCode {
    let request = WireRequest::Absorb {
        name: CompactString::from(args.name.as_str()),
        duration_ms: args.for_.map(millis),
    };
    Verb::new(&args.client, "absorb").one_shot_unit(&request)
}
