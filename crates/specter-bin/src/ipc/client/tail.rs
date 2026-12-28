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

    // Resolved once, for the loop: `-o json` paints nothing.
    let styler = verb.stdout_styler();

    let mut stdout = io::stdout().lock();
    // Kept from one line to the next, so a line rendered allocates nothing once the longest has been.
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

/// Write `line` to `out`, and flush: as `-o human` has it, rendered into `buf`, which is the caller's
/// to keep; or, under `-o json`, written again, which gives the daemon's bytes back but for a key
/// this build does not know (`a_line_round_trips_via_serde`).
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
