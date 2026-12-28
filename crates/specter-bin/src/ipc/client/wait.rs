//! `specter wait <name>` client handler.
//!
//! Subscribes to the watch's stream by name, under the tags its `--kind` returns at ([`tags`]): the
//! daemon looks the name up as the connection subscribes, and an unknown name fails the Subscribe
//! at once with `WireErrorCode::UnknownWatch`. It then reads streamed lines until one's diagnostic
//! matches the requested `--kind` (or the deadline fires, or the stream ends without a match). The
//! stream goes by the name, so a wait goes on across an edit that replaces the watch.
//!
//! # Exit codes
//!
//! - `0` — matched the requested kind. The matching event renders to stdout for the operator's
//!   confirmation (one human line).
//! - `1` — connect / subscribe failure (including the daemon's structured
//!   `WireErrorCode::UnknownWatch` error response), or the stream ended without a match (daemon
//!   shutdown closed the conn, peer terminated mid-stream, etc.).
//! - `2` — precondition violated mid-wait: `--kind fire` observed the watch's own
//!   [`Diagnostic::WatchDetached`] before the requested fire, and not as replaced. The watch is gone;
//!   no fire is coming, an indefinite wait would hang for an event that will never arrive.
//! - `124` — deadline elapsed (POSIX `timeout(1)` convention).
//!
//! # Deadline mechanics
//!
//! `--timeout` is the *total* budget from handler entry to match. The deadline is captured once
//! before subscribing (so the budget covers the connect / ack handshake too) and re-applied as the
//! remaining time before every read. The connect-time 5s ack deadline is intentionally kept for the
//! ack itself: if `--timeout < 5s` and the daemon hangs the ack, the user sees a "receive failed:
//! …" message (a daemon problem) instead of the `124` "didn't fire in time" exit code — the two
//! failure modes stay distinguishable.
//!
//! `Duration::ZERO` on `set_read_timeout` is implementation-defined on Linux (older glibc returned
//! `EINVAL`; newer kernels treat it as non-blocking). The handler explicitly maps a zero / past-due
//! remaining to exit `124` *before* the syscall, so the syscall never sees a zero argument.
//!
//! # Per-recv approximation
//!
//! `set_read_timeout(Some(remaining))` writes `SO_RCVTIMEO`, which the kernel applies per `recv(2)`
//! syscall — every recv that returns `Ok(n > 0)` resets the per-syscall timer. A daemon trickling
//! diagnostic bytes one-at-a-time could in principle exceed the loop's cumulative `remaining` budget
//! by many seconds inside a single `read_line` (which may issue multiple `recv`s to fill the line).
//!
//! In practice the daemon writes whole lines, a tick's in one write, and part of one only where this
//! reader is behind by all its socket holds, the rest as it reads: the per-syscall and cumulative
//! budgets agree to within scheduler jitter. A cumulative-deadline implementation (mio on the client
//! side) is heavyweight for a single-stream client; the per-syscall approximation is the right shape
//! for the operator's typical use.

use compact_str::CompactString;
use specter_config::{WaitArgs, WaitKind};
use specter_core::{DetachReason, Diagnostic, DiagnosticTag};
use std::io::{self, Write};
use std::process::ExitCode;
use std::time::Instant;

use crate::ipc::client::connect::Verb;
use crate::ipc::client::subscribe;
use crate::ipc::render::diagnostic;
use crate::ipc::wire::WireLine;

/// Run the `specter wait` stream loop.
pub(crate) fn run(args: &WaitArgs) -> ExitCode {
    let verb = Verb::new(&args.client, "wait");
    let deadline = args.timeout.map(|d| Instant::now() + d);

    let name = CompactString::from(args.name.as_str());
    let mut subscription = match subscribe::open(verb, Some(name), tags(args.kind).to_vec()) {
        Ok(s) => s,
        Err(code) => return code,
    };

    // Indefinite wait: clear the connect-time 5s deadline once. Re-clearing on every iteration would
    // waste a syscall per event with no observable effect.
    if deadline.is_none()
        && let Err(error) = subscription.set_read_timeout(None)
    {
        return verb.fail(format_args!("clear read deadline failed: {error}"));
    }

    loop {
        // Per-iteration deadline application: read horizon shrinks with each iteration. The
        // pre-syscall zero check converts `now >= deadline` into a clean `124` exit instead of a
        // platform-dependent `set_read_timeout(0)` call.
        if let Some(until) = deadline {
            let Some(remaining) = until.checked_duration_since(Instant::now()) else {
                return ExitCode::from(124);
            };
            if remaining.is_zero() {
                return ExitCode::from(124);
            }
            if let Err(error) = subscription.set_read_timeout(Some(remaining)) {
                return verb.fail(format_args!("set deadline failed: {error}"));
            }
        }

        match subscription.read_next() {
            Ok(Some(line)) => match classify(args.kind, line.body().diagnostic(), &args.name) {
                Match::Matched => return emit_matched(verb, &line),
                Match::DetachBeforeFire(reason) => {
                    let name = &args.name;
                    verb.emit_error(format_args!("{name} detached before it fired ({reason})"));
                    return ExitCode::from(2);
                }
                Match::Skip => {}
            },
            Ok(None) => return verb.fail(format_args!("daemon disconnected before match")),
            Err(error)
                if matches!(error.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock) =>
            {
                return ExitCode::from(124);
            }
            Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                verb.emit_error(format_args!("malformed diagnostic line: {error}"));
            }
            Err(error) => return verb.fail(format_args!("read failed: {error}")),
        }
    }
}

/// Classification outcome for one streamed event against the requested `--kind`.
#[derive(Debug, Eq, PartialEq)]
enum Match {
    /// The event is the one the operator was waiting for. Render + exit `0`.
    Matched,
    /// `--kind fire` observed the watch's own [`Diagnostic::WatchDetached`], for this reason. The
    /// watch is gone; no fire is coming. Exit `2`.
    DetachBeforeFire(DetachReason),
    /// Not an event this wait decides on — keep reading: a match's own detach, a replaced watch's
    /// under a wait for a fire, the stream's marker.
    Skip,
}

/// The tags of the lines a wait of `kind` returns at, which its subscription names: the stream
/// carries no other line about the watch.
const fn tags(kind: WaitKind) -> &'static [DiagnosticTag] {
    match kind {
        WaitKind::Fire => &[DiagnosticTag::WatchFired, DiagnosticTag::WatchDetached],
        WaitKind::Detach => &[DiagnosticTag::WatchDetached],
    }
}

/// Classify a line's diagnostic, where it says one, against the wait kind. `target` is the name of
/// the watch waited on: any fire on the stream is that watch's, its own or a match's, but only the
/// target's own detach decides — on a dynamic watch's stream a match's reap is not the watch leaving.
///
/// The stream carries the lines under the kind's [`tags`], and the marker, which is skipped as any
/// other line is.
fn classify(kind: WaitKind, diagnostic: Option<&Diagnostic>, target: &str) -> Match {
    match (kind, diagnostic) {
        (WaitKind::Fire, Some(Diagnostic::WatchFired { .. })) => Match::Matched,
        (WaitKind::Detach, Some(Diagnostic::WatchDetached { watch, .. }))
            if watch.name == *target =>
        {
            Match::Matched
        }
        // One replaced leaves its name to another, whose fire is waited for: a declared watch's in
        // the same step, a match's once its new dynamic watch lists it, if it does.
        (WaitKind::Fire, Some(Diagnostic::WatchDetached { watch, reason, .. }))
            if watch.name == *target && *reason != DetachReason::Replaced =>
        {
            Match::DetachBeforeFire(*reason)
        }
        _ => Match::Skip,
    }
}

/// Render the matching event to stdout (one human line) and return `ExitCode::SUCCESS`. A stdout
/// write failure fails the verb — the match succeeded but the operator won't see the confirmation
/// line, which is itself a signal worth preserving in the exit code.
///
/// One-shot — `wait` exits after the first match — so the render buffer is allocated locally rather
/// than threaded from `run`. The 256-byte initial capacity mirrors `tail`'s reused buffer so a
/// long-field event (e.g. a match's [`Diagnostic::WatchDetached`], whose name holds a deep path)
/// does not grow on the first hit.
fn emit_matched(verb: Verb<'_>, line: &WireLine<'_>) -> ExitCode {
    let mut stdout = io::stdout().lock();
    let mut buf = String::with_capacity(256);
    diagnostic::render(&mut buf, line, verb.stdout_styler());
    if let Err(error) = stdout.write_all(buf.as_bytes()).and_then(|()| stdout.flush()) {
        // A BrokenPipe on the confirmation line still represents a matched wait — operators piping
        // `wait` into something that closes early want the same `0` they'd get from a non-piped run.
        // Everything else is a write failure.
        if error.kind() == io::ErrorKind::BrokenPipe {
            return ExitCode::SUCCESS;
        }
        return verb.fail(format_args!("write failed: {error}"));
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::{Match, classify, tags};
    use specter_config::WaitKind;
    use specter_core::testkit::{key, watch_name};
    use specter_core::{DetachReason, Diagnostic, WatchRef};
    use std::num::NonZeroU32;

    /// The watch waited on, a dynamic one, and a match of it, whose lines its stream carries too.
    const TARGET: &str = "logs";
    const MATCH: &str = "logs@/srv/a";

    /// The watch `name`, as a line about it says it.
    fn about(name: &str) -> WatchRef {
        WatchRef { id: key(1), name: watch_name(name), minted_by: None }
    }

    #[test]
    fn a_wait_for_a_fire_ends_at_one_of_the_watch_or_of_a_match_of_it() {
        for name in [TARGET, MATCH] {
            let fired =
                Diagnostic::WatchFired { watch: about(name), count: NonZeroU32::MIN, forced: None };
            assert!(tags(WaitKind::Fire).contains(&fired.tag()), "the stream carries it");
            assert_eq!(classify(WaitKind::Fire, Some(&fired), TARGET), Match::Matched, "{name}");
        }
        assert_eq!(classify(WaitKind::Fire, None, TARGET), Match::Skip, "the stream's marker");
    }

    /// The watch's own detach ends a wait for one, whatever the reason, and a wait for a fire, which
    /// is then not to come, but where another watch is to have its name. A match's, on the same
    /// stream, ends neither.
    #[test]
    fn the_watchs_own_detach_ends_a_wait_but_as_replaced_under_a_wait_for_a_fire() {
        let detached =
            |name, reason| Diagnostic::WatchDetached { watch: about(name), reason, running: None };
        for reason in DetachReason::ALL {
            let before_a_fire = match reason {
                DetachReason::Removed | DetachReason::MatchVanished => {
                    Match::DetachBeforeFire(reason)
                }
                DetachReason::Replaced => Match::Skip,
            };
            for (kind, own) in [(WaitKind::Fire, before_a_fire), (WaitKind::Detach, Match::Matched)]
            {
                let lines = [TARGET, MATCH].map(|name| detached(name, reason));
                assert!(tags(kind).contains(&lines[0].tag()), "the stream carries it");
                let ends = lines.map(|line| classify(kind, Some(&line), TARGET));
                assert_eq!(ends, [own, Match::Skip], "--kind {kind:?}, {reason}");
            }
        }
    }
}
