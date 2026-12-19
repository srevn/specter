//! Operator-facing IPC clients — connect to the daemon over the UNIX socket, ship one
//! [`crate::ipc::protocol::WireRequest`], parse the [`crate::ipc::protocol::ResponsePayload`] (or
//! stream [`crate::ipc::wire::WireLine`]s, for the subscribe-arm verbs), and render through
//! [`crate::ipc::render`].
//!
//! Every one-shot handler follows the same shape: `verb.round_trip(request)` → match the response →
//! emit. The data verbs (`status`, `list`, `show`) collapse the human/JSON emission into
//! [`connect::Verb::try_render_response`] (`status` / `list` via the exit-0
//! [`connect::Verb::render_response`] wrapper); the unit-ack verbs (`disable`, `enable`, `reload`,
//! `absorb`) collapse the Ok/non-Ok arm into [`connect::Verb::one_shot_unit`]. The two streaming
//! handlers reach [`subscribe::Subscription`] instead of `round_trip` because the post-ack horizon
//! is per-event, not per-call.
//!
//! # Visibility
//!
//! Every export is `pub(crate)`. The verb entry points (`status::run`, etc.) are reached by
//! [`crate::run`] via the top-level subcommand dispatcher in `lib.rs`.

pub(crate) mod absorb;
pub(crate) mod connect;
pub(crate) mod disable;
pub(crate) mod enable;
pub(crate) mod list;
pub(crate) mod reload;
pub(crate) mod show;
pub(crate) mod status;
pub(crate) mod subscribe;
pub(crate) mod tail;
pub(crate) mod wait;
