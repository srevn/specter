//! `specter tail` client handler.
//!
//! Subscribes unfiltered, optionally restricts the stream to the tags its `--filter`s name (validated
//! against [`LineBody::tags`] at handler entry), and emits each surviving event through
//! [`diagnostic`] (default `-o human`) or the wire's own JSON line (`-o json`).
//!
//! # Exit codes
//!
//! - `0` — graceful EOF (the daemon closed the per-conn socket on shutdown ⇒ the next read returns
//!   EOF) or a downstream pipe consumer closed (`BrokenPipe`).
//! - `1` — connect / subscribe / read I/O failure (a parse failure on one streamed line is logged
//!   to stderr but the loop continues).
//! - `2` — `--filter <unknown>`: the operator's flag carries a tag that is not part of the wire
//!   vocabulary. Matches clap's "argument error" exit-code shape.
//!
//! # Filter semantics
//!
//! `--filter` is OR across tags — `--filter sub_fired --filter sub_detached` admits either one. Empty
//! filter (the default) admits every line. Filter validation lives in the handler, not in clap's
//! `value_parser`, because the vocabulary is the stream's ([`LineBody::tags`]) and `specter-config`
//! should not depend on `specter-bin`'s wire shape. `run` reports an unknown tag through
//! [`Verb::emit_error`] ("specter tail: unknown filter …"), matching the other verbs' diagnostics.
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
use crate::ipc::wire::{LineBody, WireLine};

/// Run the `specter tail` stream loop.
pub(crate) fn run(args: &TailArgs) -> ExitCode {
    let verb = Verb::new(&args.client, "tail");
    if let Err(tag) = validate_filter(&args.filter) {
        verb.emit_error(format_args!("unknown filter '{tag}'"));
        let tags: Vec<&str> = LineBody::tags().collect();
        verb.emit_hint(format_args!("Known filters: {}", tags.join(", ")));
        return ExitCode::from(2);
    }

    let mut subscription = match subscribe::open(verb) {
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
                if !should_emit(line.body(), &args.filter) {
                    continue;
                }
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

/// Validate every `--filter <tag>` against [`LineBody::tags`]. Pure — returns the first tag outside
/// the vocabulary as `Err`, or `Ok(())` when every tag is valid (or the list is empty). The caller
/// reports the rejection and owns the exit code (`2`, matching clap's argument-error shape), so the
/// rule pins as a unit test independent of the surrounding I/O.
fn validate_filter(filter: &[String]) -> Result<(), &str> {
    match filter.iter().find(|f| !LineBody::tags().any(|tag| tag == f.as_str())) {
        Some(tag) => Err(tag.as_str()),
        None => Ok(()),
    }
}

/// Filter predicate — `true` iff a line saying `body` should reach stdout.
///
/// Empty filter ⇒ admit every line. Non-empty filter ⇒ admit only when `body.tag()` matches one of
/// the entries (OR across the list). Pure function so the filter rule pins as a unit test independent
/// of the surrounding I/O.
fn should_emit(body: &LineBody<'_>, filter: &[String]) -> bool {
    filter.is_empty() || filter.iter().any(|f| f == body.tag())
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

#[cfg(test)]
mod tests {
    use super::{should_emit, validate_filter};
    use crate::ipc::wire::LineBody;
    use specter_core::testkit::key;
    use specter_core::{Diagnostic, SubRef};
    use std::borrow::Cow;
    use std::num::NonZeroU32;

    fn sub_fired() -> LineBody<'static> {
        let sub = SubRef { id: key(1), name: "build".into(), minted_by: None };
        let fired =
            Diagnostic::SubFired { sub, profile: key(2), count: NonZeroU32::MIN, forced: None };
        LineBody::Diagnostic(Cow::Owned(fired))
    }

    fn missed() -> LineBody<'static> {
        LineBody::Missed { count: 3 }
    }

    /// Empty filter admits every variant — the default `tail` behaviour.
    #[test]
    fn should_emit_empty_filter_admits_everything() {
        let filter: Vec<String> = vec![];
        assert!(should_emit(&sub_fired(), &filter));
        assert!(should_emit(&missed(), &filter));
    }

    /// Filter matching the variant's tag admits the event.
    #[test]
    fn should_emit_matching_filter_admits_the_variant() {
        let filter = vec!["sub_fired".to_string()];
        assert!(should_emit(&sub_fired(), &filter));
    }

    /// Filter naming a different variant rejects this one. Mirrors the operator's `--filter
    /// sub_detached` against an incoming `SubFired` line.
    #[test]
    fn should_emit_non_matching_filter_rejects() {
        let filter = vec!["sub_detached".to_string()];
        assert!(!should_emit(&sub_fired(), &filter));
    }

    /// Multiple `--filter` entries are OR — either matches admits the event. Catches a future bug
    /// that re-interpreted the list as AND.
    #[test]
    fn should_emit_or_across_multiple_filters() {
        let filter = vec!["sub_fired".to_string(), "sub_detached".to_string()];
        assert!(should_emit(&sub_fired(), &filter));
        assert!(!should_emit(&missed(), &filter));
    }

    /// The back-pressure marker uses the `_missed` tag — operators filtering for it use the
    /// underscore-prefixed name (the only `#[serde(rename)]` override on the enum).
    #[test]
    fn should_emit_missed_marker_matches_underscore_tag() {
        let filter = vec!["_missed".to_string()];
        assert!(should_emit(&missed(), &filter));
        assert!(!should_emit(&sub_fired(), &filter));
    }

    /// `validate_filter` accepts an empty list and any list of valid wire-vocabulary tags. Catches
    /// a future regression that rejected the empty default.
    #[test]
    fn validate_filter_accepts_known_tags() {
        assert!(validate_filter(&[]).is_ok());
        assert!(validate_filter(&["sub_fired".to_string()]).is_ok());
        assert!(
            validate_filter(&["sub_fired".to_string(), "_missed".to_string()]).is_ok(),
            "the underscore-prefixed back-pressure marker is in the vocabulary",
        );
    }

    /// `validate_filter` rejects on the first unknown tag, surfacing it for the caller to report.
    /// The exit-code policy (`2`, clap's argument-error shape) lives in `run` and is pinned
    /// end-to-end by the `tail_unknown_filter_exits_two` integration test.
    #[test]
    fn validate_filter_rejects_unknown_tag() {
        let filter = vec!["NotAVariant".to_string()];
        assert_eq!(
            validate_filter(&filter),
            Err("NotAVariant"),
            "validation surfaces the offending tag",
        );
    }
}
