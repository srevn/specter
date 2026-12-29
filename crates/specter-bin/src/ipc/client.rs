//! Operator-facing IPC clients — connect to the daemon over the UNIX socket, ship one
//! [`crate::ipc::protocol::WireRequest`], parse the [`crate::ipc::protocol::ResponsePayload`] (or
//! stream [`crate::ipc::wire::WireLine`]s, for the subscribe-arm verbs), and render through
//! [`crate::ipc::render`].
//!
//! Every one-shot handler follows the same shape: `verb.round_trip(request)` → match the response →
//! emit. The data verbs (`status`, `list`, `show`) collapse the human/JSON emission into
//! [`connect::Verb::render_response`]; the unit-ack verbs (`disable`, `enable`, `reload`, `absorb`)
//! collapse the Ok/non-Ok arm into [`connect::Verb::one_shot_unit`]. The two streaming handlers
//! (`tail`, `wait`) ask by [`subscribe::open`], which keeps the connection for the lines behind the
//! answer.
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

#[cfg(test)]
mod tests {
    use crate::ipc::framing::encode_line;
    use crate::ipc::protocol::ResponsePayload;
    use crate::ipc::wire::{WireLine, WireTime};
    use clap::Parser as _;
    use serde_json::{Value, json};
    use specter_config::Cli;
    use specter_core::Diagnostic;
    use specter_core::testkit::line;
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::iter;
    use std::num::NonZeroU32;
    use std::os::unix::net::UnixListener;
    use std::process::ExitCode;
    use std::thread;
    use std::time::UNIX_EPOCH;

    /// `specter <arguments>`, run at a daemon standing in, which reads what is asked, sends `said`
    /// in one write, and closes: the request, and what the run exits with.
    fn run_at(arguments: &str, said: &[u8]) -> (Value, ExitCode) {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let socket = dir.path().join("specter.sock");
        let listener = UnixListener::bind(&socket).expect("bind the stand-in daemon");
        let at = format!("--socket={}", socket.display());
        let argv = iter::once("specter").chain(arguments.split(' ')).chain([&*at]);
        let cli = Cli::try_parse_from(argv).expect("a command line");
        thread::scope(|scope| {
            let daemon = scope.spawn(|| {
                let (stream, _) = listener.accept().expect("accept the client");
                let mut reader = BufReader::new(stream);
                let mut request = String::new();
                reader.read_line(&mut request).expect("read what is asked");
                reader.get_mut().write_all(said).expect("say it");
                serde_json::from_str(&request).expect("a request is JSON")
            });
            let exit = crate::run(cli);
            (daemon.join().expect("the stand-in daemon was asked"), exit)
        })
    }

    /// Each verb asks what its arguments say.
    #[test]
    fn each_verb_asks_what_its_arguments_say() {
        for (arguments, request) in [
            ("status", json!({"op": "status"})),
            ("list", json!({"op": "list"})),
            ("show w", json!({"op": "show", "name": "w"})),
            ("disable w", json!({"op": "disable", "name": "w"})),
            ("enable w", json!({"op": "enable", "name": "w"})),
            ("absorb w", json!({"op": "absorb", "name": "w", "duration_ms": null})),
            ("absorb w --for 30s", json!({"op": "absorb", "name": "w", "duration_ms": 30_000})),
            ("reload", json!({"op": "reload"})),
            ("tail", json!({"op": "subscribe", "name": null, "tags": []})),
            (
                "tail --filter watch_fired --filter run_failed",
                json!({"op": "subscribe", "name": null, "tags": ["watch_fired", "run_failed"]}),
            ),
            (
                "wait w",
                json!({"op": "subscribe", "name": "w", "tags": ["watch_fired", "watch_detached"]}),
            ),
            (
                "wait w --kind detach",
                json!({"op": "subscribe", "name": "w", "tags": ["watch_detached"]}),
            ),
        ] {
            let (asked, _) = run_at(arguments, &encode_line(&ResponsePayload::Ok));
            assert_eq!(asked, request, "specter {arguments}");
        }
    }

    /// A stream ends by what does, here a fire that came with the answer and the daemon's close right
    /// behind it: a `tail` exits `0` at the close; a `wait` exits `0` at the fire, `1` at the close,
    /// and `124` at a deadline that has passed, whatever stands to be read.
    #[test]
    fn a_stream_ends_by_what_does() {
        let fired = line("w", Diagnostic::WatchFired { count: NonZeroU32::MIN, forced: None });
        let mut said = encode_line(&ResponsePayload::Ok);
        said.extend(encode_line(&WireLine::new(WireTime::from(UNIX_EPOCH), &fired)));
        for (arguments, status) in [
            ("tail", 0),
            ("wait w", 0),
            ("wait w --timeout 1h", 0),
            ("wait w --timeout 0s", 124),
            ("wait w --kind detach", 1),
            ("wait w --kind detach --timeout 1h", 1),
        ] {
            let (_, exit) = run_at(arguments, &said);
            assert_eq!(exit, ExitCode::from(status), "specter {arguments}");
        }
    }
}
