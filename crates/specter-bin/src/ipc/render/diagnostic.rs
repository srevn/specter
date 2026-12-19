//! A line's human form, written once for the daemon's log and for `specter tail` and `specter wait`.
//!
//! The log prints a diagnostic's [`message`] after its own time and level; `tail` prints the whole
//! [`WireLine`], one event per line:
//!
//! ```text
//! <wall-clock>  <level>  <tag>  key=value  key=value  ...
//! ```
//!
//! - `<wall-clock>` is the RFC 3339 timestamp the daemon captured at `forward()` fanout
//!   ([`crate::ipc::wire::WireTime`], monospaced).
//! - `<level>` is how loud the daemon judged the line ([`WireLine::level`]), padded to the longest
//!   level word so every line's tag starts in one column.
//! - `<tag>` is the same tag `tail --filter` accepts ([`LineBody::tag`]). Operators copy a tag from
//!   a tail line directly into the next invocation's `--filter`.
//! - Field pairs are space-separated `key=value`, a value's control characters written as their
//!   escapes ([`field`]); operators wanting structured data use `-o json`.
//!
//! Layout discipline: timestamp first, level second, tag third, fields after. Same row shape on every
//! line so a column-aligning eye can scan quickly without `column -t`.
//!
//! Pure writer: `(&mut String, &WireLine, Styler)`. No I/O. The leading timestamp paints
//! [`style::SECONDARY`], the level word and the tag the level's hue ([`style::level`]) but for a
//! fire's tag ([`style::FIRED`]), and each field's key/`=` paint [`style::LABEL`] /
//! [`style::DELIMITER`] (values stay unstyled). Under `Styler::Plain` the line is byte-identical to
//! the pre-color form, and the painted path stays allocation-free — the caller owns the buffer's
//! lifetime so the per-event work amortizes across stream-loop iterations
//! ([`crate::ipc::client::tail::run`] reuses one buffer for the lifetime of the subscription).

use specter_core::{
    Diagnostic, EffectOutcome, Failures, ForcedWindow, ProbeFailure, SubRef, Termination,
    WatchFailure,
};
use std::fmt::{self, Display, Write as _};

use crate::ipc::render::style::{self, PadRight, Styler};
use crate::ipc::wire::{LineBody, WireLine};

/// The level column's width, its longest word's.
const LEVEL_WIDTH: usize = 5;

/// Render `line` into the caller's buffer, newline-terminated.
///
/// Writer-shape so the call site amortizes the line buffer across iterations — `specter tail` reuses
/// one [`String`] for the lifetime of the stream loop, symmetric with
/// [`crate::ipc::client::subscribe::Subscription`]'s reused inbound `line_buf`. A 1000-evt/s tail
/// carries no per-event allocation through the human path; a compound field's token
/// ([`probe_failure_token`] and its siblings) writes through the same formatter, so it carries none
/// either.
pub(crate) fn render(out: &mut String, line: &WireLine<'_>, styler: Styler) {
    let (level, body) = (line.level(), line.body());
    let hue = style::level(level);
    let tag_hue = match body.diagnostic() {
        Some(Diagnostic::SubFired { .. }) => style::FIRED,
        _ => hue,
    };
    let _ = write!(
        out,
        "{}  {}  {}",
        styler.paint(style::SECONDARY, line.at()),
        styler.paint(hue, PadRight(level.as_str(), LEVEL_WIDTH)),
        styler.paint(tag_hue, body.tag()),
    );
    let _ = match body {
        LineBody::Missed { count } => field(out, styler, "count", count),
        LineBody::Diagnostic(diagnostic) => write_fields(out, diagnostic, styler),
    };
    out.push('\n');
}

/// A diagnostic's tag and its fields, unpainted: the daemon's log message for it, and what [`render`]
/// prints after a line's time and level.
#[must_use]
pub(crate) fn message(diagnostic: &Diagnostic) -> impl Display + '_ {
    fmt::from_fn(move |f| {
        f.write_str(diagnostic.tag())?;
        write_fields(f, diagnostic, Styler::Plain)
    })
}

/// Append one ` key=value` field — `key` painted [`style::LABEL`], the `=` painted
/// [`style::DELIMITER`], the value unstyled and written through an [`EscapeWriter`]: a name read
/// off a watched tree acts on no terminal and starts no line. A backslash is written as it is, so
/// the escape is no encoding a reader inverts: `-o json` is the form read back. The two leading
/// spaces are the inter-field separator every line uses, so a run of `field` calls reproduces the
/// pre-color `  k=v  k2=v2` shape byte-for-byte under `Styler::Plain`.
fn field(out: &mut impl fmt::Write, styler: Styler, key: &str, value: impl Display) -> fmt::Result {
    // The key and the `=` are written apart from the value: painted, they carry the styler's own
    // escapes, which the value's writer would spell out.
    write!(out, "  {}{}", styler.paint(style::LABEL, key), styler.paint(style::DELIMITER, "="))?;
    write!(EscapeWriter(out), "{value}")
}

/// [`field`] where `value` is present, nothing where it is not: a line omits a field that does not
/// apply to it.
fn optional_field(
    out: &mut impl fmt::Write, styler: Styler, key: &str, value: Option<impl Display>,
) -> fmt::Result {
    value.map_or(Ok(()), |value| field(out, styler, key, value))
}

/// A value's writer into its line, each control character written as its escape: a C0 control and
/// DEL as `\x1b`, a C1 control as `\u{9b}`, as the log writes the ones it escapes in a message, so
/// an escaped ESC reads alike in both. Every other character passes.
struct EscapeWriter<'a, W>(&'a mut W);

impl<W: fmt::Write> fmt::Write for EscapeWriter<'_, W> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        s.chars().try_for_each(|character| match character {
            '\0'..='\x1f' | '\x7f' => write!(self.0, "\\x{:02x}", u32::from(character)),
            '\u{80}'..='\u{9f}' => write!(self.0, "\\u{{{:x}}}", u32::from(character)),
            _ => self.0.write_char(character),
        })
    }
}

/// Append every field as ` key=value` pairs via [`field`], into a `tail` line or the log's formatter
/// alike. Exhaustive: a new variant is a compile error here until its fields are written.
///
/// Field order mirrors the variant's declaration order so the human form and the JSON form present
/// fields in the same sequence, but for a line about a watch: it leads with the watch's name, as
/// `watch=`, and prints the watch's number and its template's on `sub_attached` alone, the line that
/// pairs them with the name.
///
/// A value core carries as one word or number prints through its `Display`, as the wire carries it;
/// a value the wire carries as an object prints as its token ([`probe_failure_token`] and its
/// siblings).
fn write_fields(out: &mut impl fmt::Write, diagnostic: &Diagnostic, styler: Styler) -> fmt::Result {
    match diagnostic {
        Diagnostic::StaleProbeResponse { owner, correlation } => {
            field(out, styler, "owner", owner)?;
            field(out, styler, "correlation", correlation)
        }
        Diagnostic::StaleTimer { id } => field(out, styler, "id", id),
        Diagnostic::EffectCompleteUnawaited {
            sub: SubRef { name, .. },
            profile: watch,
            correlation,
            outcome,
        } => {
            field(out, styler, "watch", name)?;
            field(out, styler, "profile", watch)?;
            field(out, styler, "correlation", correlation)?;
            field(out, styler, "outcome", outcome_token(*outcome))
        }
        Diagnostic::EffectCompleteForUnknownSub { sub, correlation, outcome } => {
            field(out, styler, "sub", sub)?;
            field(out, styler, "correlation", correlation)?;
            field(out, styler, "outcome", outcome_token(*outcome))
        }
        Diagnostic::ProbeVanished { profile: watch } => field(out, styler, "profile", watch),
        Diagnostic::ProbeFailed { profile: watch, failure } => {
            field(out, styler, "profile", watch)?;
            field(out, styler, "failure", probe_failure_token(*failure))
        }
        Diagnostic::EventClassDropped { resource, event, profile: watch }
        | Diagnostic::EventOutsideProofObject { resource, event, profile: watch } => {
            field(out, styler, "resource", resource)?;
            field(out, styler, "event", event)?;
            field(out, styler, "profile", watch)
        }
        Diagnostic::EventOnUnwatchedResource { resource }
        | Diagnostic::EventNoConsumer { resource } => field(out, styler, "resource", resource),
        Diagnostic::WatchOpRejected { resource, failure } => {
            field(out, styler, "resource", resource)?;
            field(out, styler, "failure", watch_failure_token(*failure))
        }
        Diagnostic::BoundNotAsRead { profile: watch, resource } => {
            field(out, styler, "profile", watch)?;
            field(out, styler, "resource", resource)
        }
        Diagnostic::PendingPathLookFailed { profile: watch, prefix, failure } => {
            field(out, styler, "profile", watch)?;
            field(out, styler, "prefix", prefix)?;
            field(out, styler, "failure", probe_failure_token(*failure))
        }
        Diagnostic::PendingPathAwaitingSegment { profile: watch, prefix, segment } => {
            field(out, styler, "profile", watch)?;
            field(out, styler, "prefix", prefix)?;
            field(out, styler, "segment", segment)
        }
        Diagnostic::PendingPathUnwatchable { profile: watch, prefix, segment, kind } => {
            field(out, styler, "profile", watch)?;
            field(out, styler, "prefix", prefix)?;
            field(out, styler, "segment", segment)?;
            field(out, styler, "kind", kind)
        }
        Diagnostic::PendingPathMaterialized { profile: watch, anchor, prior, witness } => {
            field(out, styler, "profile", watch)?;
            field(out, styler, "anchor", anchor)?;
            field(out, styler, "prior", prior)?;
            field(out, styler, "witness", witness)
        }
        Diagnostic::QuiescenceAbsorbed { profile: watch } => field(out, styler, "profile", watch),
        Diagnostic::AbsorbArmed { profile: watch, mode } => {
            field(out, styler, "profile", watch)?;
            field(out, styler, "mode", mode)
        }
        Diagnostic::ProfileReaped { profile: watch, via } => {
            field(out, styler, "profile", watch)?;
            field(out, styler, "via", via)
        }
        Diagnostic::ProfileParked { profile: watch, recovery } => {
            field(out, styler, "profile", watch)?;
            optional_field(out, styler, "recovery", *recovery)
        }
        Diagnostic::ProfileClaimPurged { profile: watch, claim, resource, failure } => {
            field(out, styler, "profile", watch)?;
            field(out, styler, "claim", claim)?;
            field(out, styler, "resource", resource)?;
            field(out, styler, "failure", watch_failure_token(*failure))
        }
        Diagnostic::AnchorKindMismatch { profile: watch, prior_kind, response_kind } => {
            field(out, styler, "profile", watch)?;
            field(out, styler, "prior_kind", prior_kind)?;
            field(out, styler, "response_kind", response_kind)
        }
        Diagnostic::SpliceCrossedUncovered { profile: watch, target } => {
            field(out, styler, "profile", watch)?;
            field(out, styler, "target", target)
        }
        Diagnostic::EventAbsorbedByRun { profile: watch, resource, event } => {
            field(out, styler, "profile", watch)?;
            field(out, styler, "resource", resource)?;
            field(out, styler, "event", event)
        }
        Diagnostic::QuiescenceCeilingUnreadable { profile: watch, first_unread } => {
            field(out, styler, "profile", watch)?;
            field(out, styler, "first_unread", first_unread)
        }
        Diagnostic::QuiescenceUnreadable { profile: watch, unread } => {
            field(out, styler, "profile", watch)?;
            field(out, styler, "unread", unread)
        }
        Diagnostic::SensorOverflow => Ok(()),
        Diagnostic::SubAttached { sub: SubRef { id, name, minted_by }, profile: watch } => {
            field(out, styler, "watch", name)?;
            field(out, styler, "sub", id)?;
            field(out, styler, "profile", watch)?;
            optional_field(out, styler, "minted_by", *minted_by)
        }
        Diagnostic::SubFired { sub: SubRef { name, .. }, profile: watch, count, forced } => {
            field(out, styler, "watch", name)?;
            field(out, styler, "profile", watch)?;
            field(out, styler, "count", count)?;
            optional_field(out, styler, "forced", forced.as_ref().map(forced_window_token))
        }
        Diagnostic::RunFailed {
            sub: SubRef { name, .. },
            profile: watch,
            commands,
            failures: Failures { count, last },
        } => {
            field(out, styler, "watch", name)?;
            field(out, styler, "profile", watch)?;
            field(out, styler, "commands", commands)?;
            field(out, styler, "failed", count)?;
            field(out, styler, "last", termination_token(*last))
        }
        Diagnostic::SubDetached { sub: SubRef { name, .. }, profile: watch, reason } => {
            field(out, styler, "watch", name)?;
            field(out, styler, "profile", watch)?;
            field(out, styler, "reason", reason)
        }
        Diagnostic::SubRebound { sub: SubRef { name, .. } } => field(out, styler, "watch", name),
        Diagnostic::DiscoveryMinted { template, path, kind, entry } => {
            field(out, styler, "template", template)?;
            field(out, styler, "path", path)?;
            field(out, styler, "kind", kind)?;
            field(out, styler, "entry", entry)
        }
        Diagnostic::DiscoveryUnsupportedAnchorKind { template, path, kind } => {
            field(out, styler, "template", template)?;
            field(out, styler, "path", path)?;
            field(out, styler, "kind", kind)
        }
        Diagnostic::DiscoveryFanoutThreshold { template, count } => {
            field(out, styler, "template", template)?;
            field(out, styler, "count", count)
        }
        Diagnostic::DiscoverySubReaped { template, sub, path } => {
            field(out, styler, "template", template)?;
            field(out, styler, "sub", sub)?;
            field(out, styler, "path", path)
        }
        Diagnostic::DiscoveryDenied { template, path } => {
            field(out, styler, "template", template)?;
            field(out, styler, "path", path)
        }
        Diagnostic::InvalidBurstTransition { profile: watch, helper, observed } => {
            field(out, styler, "profile", watch)?;
            field(out, styler, "helper", helper)?;
            field(out, styler, "observed", observed)
        }
    }
}

/// One token, as a line's field takes it: `denied(errno=13)`, `pressure(errno=24)`.
fn probe_failure_token(failure: ProbeFailure) -> impl Display {
    fmt::from_fn(move |f| match failure {
        ProbeFailure::Denied { errno } => write!(f, "denied(errno={errno})"),
        ProbeFailure::Pressure { errno } => write!(f, "pressure(errno={errno})"),
    })
}

/// One token, as a line's field takes it: `pressure(errno=24)`, `unwatchable(errno=13)`,
/// `invariant(errno=9)`.
fn watch_failure_token(failure: WatchFailure) -> impl Display {
    fmt::from_fn(move |f| match failure {
        WatchFailure::Pressure { errno } => write!(f, "pressure(errno={errno})"),
        WatchFailure::Unwatchable { errno } => write!(f, "unwatchable(errno={errno})"),
        WatchFailure::Invariant { errno } => write!(f, "invariant(errno={errno})"),
    })
}

/// One token, as a line's field takes it: `internal`, `exit(3)`, `signal(15)`, `stopped`. `show`
/// says a last run's ending its own way (`exit 3`).
fn termination_token(ended: Termination) -> impl Display {
    fmt::from_fn(move |f| match ended {
        Termination::Internal => f.write_str("internal"),
        Termination::Exit { code } => write!(f, "exit({code})"),
        Termination::Signal { signal } => write!(f, "signal({signal})"),
        Termination::Stopped => f.write_str("stopped"),
    })
}

/// One token, as a line's field takes it: `ok`, or how the command failed, in its ending's own token.
fn outcome_token(outcome: EffectOutcome) -> impl Display {
    fmt::from_fn(move |f| match outcome {
        EffectOutcome::Ok => f.write_str("ok"),
        EffectOutcome::Failed(ended) => termination_token(ended).fmt(f),
    })
}

/// One token, as a line's field takes it: `event(/srv/a/log)`, or the word alone where no one entry
/// opened the window.
fn forced_window_token(window: &ForcedWindow) -> impl Display + '_ {
    fmt::from_fn(move |f| match &window.path {
        Some(path) => write!(f, "{}({path})", window.by),
        None => window.by.fmt(f),
    })
}

#[cfg(test)]
mod tests {
    use super::render;
    use crate::ipc::render::style::{self, Styler};
    use crate::ipc::wire::{WireLevel, WireLine, WireTime};
    use crate::testkit::{stream_lines, strip_ansi};
    use specter_core::testkit::key;
    use specter_core::{
        Diagnostic, ForcedWindow, ProbeFailure, ResourceKind, SubRef, WatchId, WindowTrigger,
    };
    use std::num::NonZeroU32;
    use std::path::Path;
    use std::time::UNIX_EPOCH;

    /// A value's control characters are written as their escapes, a C1 control's in its own spelling,
    /// and a backslash as it is: a name read off a watched tree starts no line and acts on no
    /// terminal, nor does a path inside a token.
    #[test]
    fn a_values_control_characters_are_written_as_their_escapes() {
        let watch: WatchId = key(1);
        let fired = Diagnostic::SubFired {
            sub: SubRef { id: watch, name: "logs@/\x1b[31m\nINFO forged".into(), minted_by: None },
            profile: watch,
            count: NonZeroU32::MIN,
            forced: Some(ForcedWindow {
                by: WindowTrigger::Event,
                path: Some(Path::new("/srv/a\t\u{9b}\\b").into()),
            }),
        };
        let mut rendered = String::new();
        render(&mut rendered, &WireLine::new(WireTime::from(UNIX_EPOCH), &fired), Styler::Plain);
        assert_eq!(
            rendered,
            format!(
                "1970-01-01T00:00:00Z  info   sub_fired  watch=logs@/\\x1b[31m\\x0aINFO forged  \
                 profile={watch}  count=1  forced=event(/srv/a\\x09\\u{{9b}}\\b)\n"
            ),
        );
    }

    /// Every line the stream carries renders whole as its time, its level, its tag and its fields,
    /// each field under its own key and in the form `tail` prints it.
    #[test]
    fn each_line_renders_as_its_fields() {
        for (line, fields) in stream_lines() {
            let wire: WireLine = line.to_string().parse().expect("a line of the stream parses");
            let mut rendered = String::new();
            render(&mut rendered, &wire, Styler::Plain);
            let (level, tag) = (wire.level().as_str(), wire.body().tag());
            let separator = if fields.is_empty() { "" } else { "  " };
            assert_eq!(
                rendered,
                format!("1970-01-01T00:00:00Z  {level:<5}  {tag}{separator}{fields}\n")
            );
        }
    }

    /// Under `Styler::Active` a line's level word and its tag wear its level's hue, and a fire's
    /// tag its own green; stripping every escape reproduces the `Plain` line byte-for-byte (color
    /// is purely additive).
    #[test]
    fn a_line_wears_its_levels_hue_and_strips_to_plain() {
        let at = || WireTime::from(UNIX_EPOCH);
        let fired = Diagnostic::SubFired {
            sub: SubRef { id: key(11), name: "watch".into(), minted_by: None },
            profile: key(22),
            count: NonZeroU32::new(3).expect("three"),
            forced: None,
        };
        let failed = Diagnostic::ProbeFailed {
            profile: key(1),
            failure: ProbeFailure::Denied { errno: 13 },
        };
        let breach = Diagnostic::AnchorKindMismatch {
            profile: key(1),
            prior_kind: ResourceKind::File,
            response_kind: ResourceKind::Dir,
        };
        for (diagnostic, hue, tag_hue) in [
            (fired, style::level(WireLevel::Info), style::FIRED),
            (failed, style::level(WireLevel::Warn), style::level(WireLevel::Warn)),
            (breach, style::level(WireLevel::Error), style::level(WireLevel::Error)),
        ] {
            let line = WireLine::new(at(), &diagnostic);
            let (level, tag) = (line.level().as_str(), line.body().tag());
            let mut active = String::new();
            render(&mut active, &line, Styler::Active);
            for (style, painted) in [(hue, format!("{level:<5}")), (tag_hue, tag.to_owned())] {
                let expect = Styler::Active.paint(style, painted.as_str()).to_string();
                assert!(active.contains(&expect), "{expect:?} in {active:?}");
            }
            let mut plain = String::new();
            render(&mut plain, &line, Styler::Plain);
            assert_eq!(strip_ansi(&active), plain, "stripping Active yields Plain");
        }
    }
}
