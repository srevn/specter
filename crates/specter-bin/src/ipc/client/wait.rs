//! `specter wait <name>` client handler.
//!
//! Subscribes to the watch's stream by name, under the tags of the lines that may end it ([`tags`]),
//! and reads until it returns at one, its deadline falls, or the stream ends. A name nothing has,
//! or whose block is off, is refused as it subscribes (`ErrorCode::{UnknownWatch, Disabled}`), for
//! it would stand in silence. The stream goes by the name, so a wait goes on across an edit that
//! replaces the watch.
//!
//! # Exit codes
//!
//! - `0` — it returned, and printed the line it returned at.
//! - `1` — the connect, the subscribe, a read or the print failed, the daemon's refusal of the name
//!   among them, or the stream ended first.
//! - `2` — `--kind fire`, and the watch's own [`Diagnostic::WatchDetached`] came first, not as
//!   replaced: no fire is to come, and to wait on would be to wait for good.
//! - `124` — the deadline fell (POSIX `timeout(1)`).
//!
//! # The deadline
//!
//! `--timeout` bounds the whole wait, from the handler's entry: before each read, what is left of
//! it is what the read may take. The answer to the subscribe alone is read under the connect's own
//! deadline, so that a daemon that does not answer is told as one ("receive failed: …") and not as
//! a watch that did not fire.
//!
//! The kernel counts that timeout for each `recv(2)`, so a line that came in pieces could hold one
//! read past the deadline. The daemon writes a tick's lines in one write, and part of one only where
//! this reader is behind by all its socket holds: the two bounds agree to within a scheduler's
//! jitter.

use specter_config::{OutputFormat, WaitArgs, WaitKind};
use specter_core::{DetachReason, Diagnostic, DiagnosticTag, Line};
use std::io;
use std::process::ExitCode;
use std::time::Instant;

use crate::ipc::client::connect::Verb;
use crate::ipc::client::subscribe;
use crate::ipc::render::diagnostic;

/// Run the `specter wait` stream loop.
pub(crate) fn run(args: &WaitArgs) -> ExitCode {
    let verb = Verb::new(&args.client, "wait");
    let deadline = args.timeout.map(|d| Instant::now() + d);
    let name = args.name.as_str();

    let mut subscription = match subscribe::open(verb, Some(name.into()), tags(args.kind).into()) {
        Ok(s) => s,
        Err(code) => return code,
    };

    // The connect's own deadline is cleared once, where no other is to take its place.
    if deadline.is_none()
        && let Err(error) = subscription.set_read_timeout(None)
    {
        return verb.fail(format_args!("clear read deadline failed: {error}"));
    }

    loop {
        if let Some(until) = deadline {
            let remaining = until.saturating_duration_since(Instant::now());
            // Told before the read, for std refuses a timeout of zero.
            if remaining.is_zero() {
                return ExitCode::from(124);
            }
            if let Err(error) = subscription.set_read_timeout(Some(remaining)) {
                return verb.fail(format_args!("set deadline failed: {error}"));
            }
        }

        match subscription.read_next() {
            Ok(Some(line)) => match classify(args.kind, line.body().line(), name) {
                WaitVerdict::Returned => {
                    return verb.render_response(OutputFormat::Human, &line, diagnostic::render);
                }
                WaitVerdict::Detached(reason) => {
                    verb.emit_error(format_args!("{name} detached before it fired ({reason})"));
                    return ExitCode::from(2);
                }
                WaitVerdict::ReadOn => {}
            },
            Ok(None) => {
                return verb.fail(format_args!("daemon disconnected while waiting for {name}"));
            }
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

/// What a line of the stream comes to under a wait's `--kind`.
#[derive(Debug, Eq, PartialEq)]
enum WaitVerdict {
    /// The line it returns at: printed, exit `0`.
    Returned,
    /// Under `--kind fire`, the watch's own detach, and why: no fire is to come. Exit `2`.
    Detached(DetachReason),
    /// No line that ends it: a match's own detach, a replaced watch's under a wait for a fire, the
    /// stream's marker.
    ReadOn,
}

/// The tags of the lines that may end a wait of `kind`, which its subscription names: the stream
/// carries no other line about the watch.
const fn tags(kind: WaitKind) -> &'static [DiagnosticTag] {
    match kind {
        WaitKind::Fire => &[DiagnosticTag::WatchFired, DiagnosticTag::WatchDetached],
        WaitKind::Detach => &[DiagnosticTag::WatchDetached],
    }
}

/// What `line`, `None` for the stream's marker, comes to in a wait of `kind` on the watch `target`.
/// Any fire on the stream is that watch's, its own or a match's; of the detaches its own alone
/// decides, for a match's is not the watch leaving.
fn classify(kind: WaitKind, line: Option<&Line>, target: &str) -> WaitVerdict {
    let Some(Line { watch: Some(watch), diagnostic }) = line else {
        return WaitVerdict::ReadOn;
    };
    match (kind, diagnostic) {
        (WaitKind::Fire, Diagnostic::WatchFired { .. }) => WaitVerdict::Returned,
        (WaitKind::Detach, Diagnostic::WatchDetached { .. }) if *watch == *target => {
            WaitVerdict::Returned
        }
        // One replaced leaves its name to another, whose fire is waited for: a declared watch's in
        // the same step, a match's once its new dynamic watch lists it, if it does.
        (WaitKind::Fire, Diagnostic::WatchDetached { reason, .. })
            if *watch == *target && *reason != DetachReason::Replaced =>
        {
            WaitVerdict::Detached(*reason)
        }
        _ => WaitVerdict::ReadOn,
    }
}

#[cfg(test)]
mod tests {
    use super::{WaitVerdict, classify, tags};
    use specter_config::WaitKind;
    use specter_core::testkit::line;
    use specter_core::{DetachReason, Diagnostic};
    use std::num::NonZeroU32;

    /// The watch waited on, a dynamic one, and a match of it, whose lines its stream carries too.
    const TARGET: &str = "logs";
    const MATCH: &str = "logs@/srv/a";

    #[test]
    fn a_wait_for_a_fire_ends_at_one_of_the_watch_or_of_a_match_of_it() {
        for name in [TARGET, MATCH] {
            let fired = line(name, Diagnostic::WatchFired { count: NonZeroU32::MIN, forced: None });
            assert!(
                tags(WaitKind::Fire).contains(&fired.diagnostic.tag()),
                "the stream carries it"
            );
            assert_eq!(
                classify(WaitKind::Fire, Some(&fired), TARGET),
                WaitVerdict::Returned,
                "{name}"
            );
        }
        assert_eq!(
            classify(WaitKind::Fire, None, TARGET),
            WaitVerdict::ReadOn,
            "the stream's marker"
        );
    }

    /// The watch's own detach ends a wait for one, whatever the reason, and a wait for a fire, which
    /// is then not to come, but where another watch is to have its name. A match's, on the same
    /// stream, ends neither.
    #[test]
    fn the_watchs_own_detach_ends_a_wait_but_as_replaced_under_a_wait_for_a_fire() {
        let detached =
            |name, reason| line(name, Diagnostic::WatchDetached { reason, running: None });
        for reason in DetachReason::ALL {
            let before_a_fire = match reason {
                DetachReason::Removed | DetachReason::MatchVanished => {
                    WaitVerdict::Detached(reason)
                }
                DetachReason::Replaced => WaitVerdict::ReadOn,
            };
            for (kind, own) in
                [(WaitKind::Fire, before_a_fire), (WaitKind::Detach, WaitVerdict::Returned)]
            {
                let lines = [TARGET, MATCH].map(|name| detached(name, reason));
                assert!(tags(kind).contains(&lines[0].diagnostic.tag()), "the stream carries it");
                let ends = lines.map(|line| classify(kind, Some(&line), TARGET));
                assert_eq!(ends, [own, WaitVerdict::ReadOn], "--kind {kind:?}, {reason}");
            }
        }
    }
}
