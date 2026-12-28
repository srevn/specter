//! `specter tail` client handler.
//!
//! Subscribes to the lines under the tags its `--filter`s name, every line where they name none,
//! and emits each line the daemon sends through [`diagnostic`] (default `-o human`) or the wire's
//! own JSON line (`-o json`).
//!
//! # Exit codes
//!
//! - `0` — graceful EOF (the daemon closed the per-conn socket on shutdown ⇒ the next read returns
//!   EOF) or a downstream pipe consumer closed (`BrokenPipe`).
//! - `1` — connect / subscribe / read I/O failure (a parse failure on one streamed line is logged
//!   to stderr but the loop continues).
//! - `2` — an argument clap refuses, a `--filter` that names no line's tag among them.
//!
//! # Filter semantics
//!
//! `--filter` is OR across tags — `--filter watch_fired --filter watch_detached` admits either one.
//! Empty filter (the default) admits every line. The daemon selects: the subscribe names the tags,
//! and the stream carries the lines under them alone, its `_missed` marker among them whatever they
//! name, so the lines a filter leaves out take no room in this reader's queue.
//!
//! # Output buffering
//!
//! Stdout is locked once for the loop's duration so per-line writes reach the kernel pipe immediately
//! on each `flush()`. Operators piping to `jq` / `grep` see one line at a time without depending on
//! Rust's per-process stdout buffering policy (which is block-buffered when piped, line-buffered on
//! a tty).

use specter_config::{OutputFormat, TailArgs};
use std::io::{self, Write};
use std::process::ExitCode;

use crate::ipc::client::connect::Verb;
use crate::ipc::client::subscribe;
use crate::ipc::framing::encode_line;
use crate::ipc::render::diagnostic;
use crate::ipc::render::style::Styler;
use crate::ipc::wire::WireLine;

/// Run the `specter tail` stream loop.
pub(crate) fn run(args: &TailArgs) -> ExitCode {
    let verb = Verb::new(&args.client, "tail");
    let mut subscription = match subscribe::open(verb, None, args.filter.clone()) {
        Ok(s) => s,
        Err(code) => return code,
    };

    // Indefinite tail: clear the connect-time 5s deadline so the read blocks until the next event
    // arrives (or EOF when the daemon closes the conn on shutdown).
    if let Err(error) = subscription.set_read_timeout(None) {
        return verb.fail(format_args!("clear read deadline failed: {error}"));
    }

    // Resolve the stdout Styler once for the loop's lifetime. The `-o json` path ignores it (it
    // re-emits the wire bytes verbatim); the `-o human` path threads it into every
    // `diagnostic::render`.
    let styler = verb.stdout_styler();

    let mut stdout = io::stdout().lock();
    // One render buffer reused for the lifetime of the stream loop — amortizes the per-event
    // allocation the previous owned-String `render` shape paid. Symmetric with
    // [`crate::ipc::client::subscribe::Subscription`]'s reused inbound `line_buf`. The 256-byte
    // initial capacity covers the common diagnostic line (~120 bytes) without growing on the first
    // hit.
    let mut buf = String::with_capacity(256);
    loop {
        match subscription.read_next() {
            Ok(Some(line)) => {
                if let Err(error) = emit(&mut stdout, &line, args.output, &mut buf, styler) {
                    // Downstream pipe consumer closed (`BrokenPipe`) or any other stdout failure:
                    // graceful exit. The daemon's stream is healthy; the operator's consumer (`head
                    // -1`, etc.) just stopped reading.
                    if error.kind() == io::ErrorKind::BrokenPipe {
                        return ExitCode::SUCCESS;
                    }
                    return verb.fail(format_args!("write failed: {error}"));
                }
            }
            Ok(None) => return ExitCode::SUCCESS,
            Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                verb.emit_error(format_args!("malformed diagnostic line: {error}"));
            }
            Err(error) => return verb.fail(format_args!("read failed: {error}")),
        }
    }
}

/// Write one event to `out` and flush. Returns the underlying `io::Error` on any failure so the
/// caller can distinguish `BrokenPipe` (graceful exit) from genuine write failures.
///
/// `buf` is the caller's reused render buffer — the Human branch clears and refills it through
/// [`diagnostic::render`]'s writer-shape surface (painting via `styler`); the Json branch is
/// untouched and goes through [`encode_line`]'s owned [`Vec<u8>`] path, ignoring `styler`. Threading
/// the buffer keeps the per-event amortization legible at the call site without inlining the I/O
/// error matching into the stream loop.
///
/// JSON output re-serializes the parsed [`WireLine`] rather than passing through the daemon's
/// original bytes: a line read back writes the bytes the daemon wrote, which
/// `a_line_round_trips_via_serde` pins over every pinned line. [`encode_line`]'s
/// [`crate::ipc::framing::InfallibleSerialize`] bound asserts the re-emit's `Vec<u8>`-build cannot
/// fail (audited at the marker impl in [`crate::ipc::wire`]).
fn emit<W: Write>(
    out: &mut W, line: &WireLine<'_>, output: OutputFormat, buf: &mut String, styler: Styler,
) -> io::Result<()> {
    match output {
        OutputFormat::Human => {
            buf.clear();
            diagnostic::render(buf, line, styler);
            out.write_all(buf.as_bytes())?;
        }
        OutputFormat::Json => {
            out.write_all(&encode_line(line))?;
        }
    }
    out.flush()
}
