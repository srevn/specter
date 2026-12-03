//! A line's human form, written once for the daemon's log and for `specter tail` and `specter wait`.
//!
//! The log prints a line's [`WireDiagnostic`] (its `Display`: the tag, then the fields) after its
//! own time and level; `tail` prints the whole [`WireLine`], one event per line:
//!
//! ```text
//! <wall-clock>  <level>  <variant>  key=value  key=value  ...
//! ```
//!
//! - `<wall-clock>` is the RFC 3339 timestamp the daemon captured at `forward()` fanout
//!   ([`crate::ipc::wire::WireTime`], monospaced).
//! - `<level>` is how loud the daemon judged the line ([`WireLine::level`]), padded to the longest
//!   level word so every line's tag starts in one column.
//! - `<variant>` is the same tag `tail --filter` accepts (matches [`WireDiagnostic::variant_name`]).
//!   Operators copy a tag from a tail line directly into the next invocation's `--filter`.
//! - Field pairs are space-separated `key=value`. Values escape nothing (paths and names are not
//!   expected to contain whitespace; the time is a pre-formatted RFC 3339 token); operators wanting
//!   structured data use `-o json`.
//!
//! Layout discipline: timestamp first, level second, variant third, fields after. Same row shape on
//! every line so a column-aligning eye can scan quickly without `column -t`.
//!
//! Pure writer: `(&mut String, &WireLine, Styler)`. No I/O. The leading timestamp paints
//! [`style::SECONDARY`], the level word and the tag the level's hue ([`style::level`]) but for a
//! fire's tag ([`style::FIRED`]), and each field's key/`=` paint [`style::LABEL`] / [`style::DELIM`]
//! (values stay unstyled). Under `Styler::Plain` the line is byte-identical to the pre-color form,
//! and the painted path stays allocation-free — the caller owns the buffer's lifetime so the
//! per-event work amortizes across stream-loop iterations ([`crate::ipc::client::tail::run`] reuses
//! one buffer for the lifetime of the subscription).

use std::fmt::{self, Display, Write as _};

use crate::ipc::render::style::{self, PadRight, Styler};
use crate::ipc::wire::{WireDiagnostic, WireFailures, WireLine, WireSubRef};

/// The level column's width, its longest word's.
const LEVEL_WIDTH: usize = 5;

/// Render `line` into the caller's buffer, newline-terminated.
///
/// Writer-shape so the call site amortizes the line buffer across iterations — `specter tail` reuses
/// one [`String`] for the lifetime of the stream loop, symmetric with
/// [`crate::ipc::client::subscribe::Subscription`]'s reused inbound `line_buf`. A 1000-evt/s tail
/// carries no per-event allocation through the human path; the compound-enum Display impls
/// ([`crate::ipc::wire::WireOverflowScope`] / [`crate::ipc::wire::WireWatchFailure`]) write through
/// the same formatter so the compound fields likewise carry no allocation.
pub(crate) fn render(out: &mut String, line: &WireLine, sty: Styler) {
    let (level, d) = (line.level(), line.diag());
    let hue = style::level(level);
    let tag_hue = match d {
        WireDiagnostic::SubFired { .. } => style::FIRED,
        _ => hue,
    };
    let _ = write!(
        out,
        "{}  {}  {}",
        sty.paint(style::SECONDARY, line.at()),
        sty.paint(hue, PadRight(level.as_str(), LEVEL_WIDTH)),
        sty.paint(tag_hue, d.variant_name()),
    );
    let _ = write_fields(out, d, sty);
    out.push('\n');
}

/// A line's tag and its fields, unpainted: the daemon's log message for the line, and what [`render`]
/// prints after the line's time and level.
impl Display for WireDiagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.variant_name())?;
        write_fields(f, self, Styler::Plain)
    }
}

/// Append one ` key=value` field — `key` painted [`style::LABEL`], the `=` painted [`style::DELIM`],
/// the value unstyled. The two leading spaces are the inter-field separator every line uses, so a
/// run of `field` calls reproduces the pre-color `  k=v  k2=v2` shape byte-for-byte under
/// `Styler::Plain`.
fn field(out: &mut impl fmt::Write, sty: Styler, key: &str, value: impl Display) -> fmt::Result {
    write!(out, "  {}{}{value}", sty.paint(style::LABEL, key), sty.paint(style::DELIM, "="))
}

/// [`field`] where `value` is present, nothing where it is not: a line omits a field that does not
/// apply to it.
fn optional_field(
    out: &mut impl fmt::Write, sty: Styler, key: &str, value: Option<impl Display>,
) -> fmt::Result {
    value.map_or(Ok(()), |value| field(out, sty, key, value))
}

/// Append every field as ` key=value` pairs via [`field`], into a `tail` line or the log's formatter
/// alike. Exhaustive match — a new variant lands a compile error here, paired with the matching arm
/// in [`WireDiagnostic::variant_name`] and the `KNOWN_WIRE_VARIANTS` tag list.
///
/// Field order mirrors the variant's declaration order so the human form and the JSON form present
/// fields in the same sequence, but for a line about a watch: it leads with the watch's name, as
/// `watch=`, and prints the watch's number and its template's on `sub_attached` alone, the line that
/// pairs them with the name.
///
/// Snake-rename'd wire enum fields render through `Display`; see the per-enum `as_str` impls in
/// [`super::super::wire`] and [`super::super::protocol`].
fn write_fields(out: &mut impl fmt::Write, d: &WireDiagnostic, sty: Styler) -> fmt::Result {
    match d {
        WireDiagnostic::StaleProbeResponse { owner, correlation } => {
            field(out, sty, "owner", owner.0)?;
            field(out, sty, "correlation", correlation)
        }
        WireDiagnostic::StaleTimer { id } => field(out, sty, "id", id),
        WireDiagnostic::EffectCompleteUnawaited {
            sub: WireSubRef { name, .. },
            profile,
            correlation,
            outcome,
        } => {
            field(out, sty, "watch", name)?;
            field(out, sty, "profile", profile.0)?;
            field(out, sty, "correlation", correlation)?;
            field(out, sty, "outcome", outcome)
        }
        WireDiagnostic::EffectCompleteForUnknownSub { sub, correlation, outcome } => {
            field(out, sty, "sub", sub.0)?;
            field(out, sty, "correlation", correlation)?;
            field(out, sty, "outcome", outcome)
        }
        WireDiagnostic::DetachUnknownSub { sub } => field(out, sty, "sub", sub.0),
        WireDiagnostic::ConfigDiffUnknownSub { name }
        | WireDiagnostic::ConfigDiffRebindFallbackAttach { name } => field(out, sty, "name", name),
        WireDiagnostic::ProbeVanished { profile } => field(out, sty, "profile", profile.0),
        WireDiagnostic::ProbeFailed { profile, errno } => {
            field(out, sty, "profile", profile.0)?;
            field(out, sty, "errno", errno)
        }
        WireDiagnostic::EventClassDropped { resource, event, profile }
        | WireDiagnostic::EventOutsideProofObject { resource, event, profile } => {
            field(out, sty, "resource", resource.0)?;
            field(out, sty, "event", event)?;
            field(out, sty, "profile", profile.0)
        }
        WireDiagnostic::EventOnUnwatchedResource { resource }
        | WireDiagnostic::EventNoConsumer { resource }
        | WireDiagnostic::AttachResourceStale { resource } => {
            field(out, sty, "resource", resource.0)
        }
        WireDiagnostic::WatchOpRejected { resource, failure } => {
            field(out, sty, "resource", resource.0)?;
            field(out, sty, "failure", failure)
        }
        WireDiagnostic::BoundNotAsRead { profile, resource } => {
            field(out, sty, "profile", profile.0)?;
            field(out, sty, "resource", resource.0)
        }
        WireDiagnostic::PendingPathProbeVanished { profile, prefix } => {
            field(out, sty, "profile", profile.0)?;
            field(out, sty, "prefix", prefix.0)
        }
        WireDiagnostic::PendingPathProbeFailed { profile, prefix, errno } => {
            field(out, sty, "profile", profile.0)?;
            field(out, sty, "prefix", prefix.0)?;
            field(out, sty, "errno", errno)
        }
        WireDiagnostic::PendingPathAwaitingSegment { profile, prefix, segment } => {
            field(out, sty, "profile", profile.0)?;
            field(out, sty, "prefix", prefix.0)?;
            field(out, sty, "segment", segment)
        }
        WireDiagnostic::PendingPathUnwatchable { profile, prefix, segment, kind } => {
            field(out, sty, "profile", profile.0)?;
            field(out, sty, "prefix", prefix.0)?;
            field(out, sty, "segment", segment)?;
            field(out, sty, "kind", kind)
        }
        WireDiagnostic::PendingPathRetriesExhausted { profile, prefix, retries, errno } => {
            field(out, sty, "profile", profile.0)?;
            field(out, sty, "prefix", prefix.0)?;
            field(out, sty, "retries", retries)?;
            field(out, sty, "errno", errno)
        }
        WireDiagnostic::PendingPathMaterialized { profile, anchor, entry, witness } => {
            field(out, sty, "profile", profile.0)?;
            field(out, sty, "anchor", anchor.0)?;
            field(out, sty, "entry", entry)?;
            field(out, sty, "witness", witness)
        }
        WireDiagnostic::ReapPendingCancelled { profile }
        | WireDiagnostic::QuiescenceAbsorbed { profile } => field(out, sty, "profile", profile.0),
        WireDiagnostic::AbsorbArmed { profile, mode } => {
            field(out, sty, "profile", profile.0)?;
            field(out, sty, "mode", mode)
        }
        WireDiagnostic::ProfileReaped { profile, via } => {
            field(out, sty, "profile", profile.0)?;
            field(out, sty, "via", via)
        }
        WireDiagnostic::ProfileParked { profile, recovery } => {
            field(out, sty, "profile", profile.0)?;
            optional_field(out, sty, "recovery", recovery.map(|parent| parent.0))
        }
        WireDiagnostic::ProfileClaimPurged { profile, claim, resource, failure } => {
            field(out, sty, "profile", profile.0)?;
            field(out, sty, "claim", claim)?;
            field(out, sty, "resource", resource.0)?;
            field(out, sty, "failure", failure)
        }
        WireDiagnostic::AttachPathInvalid { path, hint } => {
            field(out, sty, "path", path)?;
            field(out, sty, "hint", hint)
        }
        WireDiagnostic::AnchorKindMismatch { profile, prior_kind, response_kind } => {
            field(out, sty, "profile", profile.0)?;
            field(out, sty, "prior_kind", prior_kind)?;
            field(out, sty, "response_kind", response_kind)
        }
        WireDiagnostic::SpliceCrossedUncovered { profile, target, cause } => {
            field(out, sty, "profile", profile.0)?;
            field(out, sty, "target", target.0)?;
            field(out, sty, "cause", cause)
        }
        WireDiagnostic::EventAbsorbedByFireTail { profile, resource, event } => {
            field(out, sty, "profile", profile.0)?;
            field(out, sty, "resource", resource.0)?;
            field(out, sty, "event", event)
        }
        WireDiagnostic::QuiescenceCeilingUnreadable { profile, first_unread } => {
            field(out, sty, "profile", profile.0)?;
            field(out, sty, "first_unread", first_unread)
        }
        WireDiagnostic::QuiescenceUnreadable { profile, unread } => {
            field(out, sty, "profile", profile.0)?;
            field(out, sty, "unread", unread)
        }
        WireDiagnostic::QuiescenceCeilingForcedDespiteChange { profile } => {
            field(out, sty, "profile", profile.0)
        }
        WireDiagnostic::ChangeOutsideEventMask { profile, retries } => {
            field(out, sty, "profile", profile.0)?;
            field(out, sty, "retries", retries)
        }
        WireDiagnostic::SensorOverflow { scope } => field(out, sty, "scope", scope),
        WireDiagnostic::SubAttached { sub: WireSubRef { sub, name, minted_by }, profile } => {
            field(out, sty, "watch", name)?;
            field(out, sty, "sub", sub.0)?;
            field(out, sty, "profile", profile.0)?;
            optional_field(out, sty, "minted_by", minted_by.map(|t| t.0))
        }
        WireDiagnostic::SubFired { sub: WireSubRef { name, .. }, profile, count, forced } => {
            field(out, sty, "watch", name)?;
            field(out, sty, "profile", profile.0)?;
            field(out, sty, "count", count)?;
            optional_field(out, sty, "forced", forced.as_ref())
        }
        WireDiagnostic::RunFailed {
            sub: WireSubRef { name, .. },
            profile,
            commands,
            failures: WireFailures { failed, last },
        } => {
            field(out, sty, "watch", name)?;
            field(out, sty, "profile", profile.0)?;
            field(out, sty, "commands", commands)?;
            field(out, sty, "failed", failed)?;
            field(out, sty, "last", last)
        }
        WireDiagnostic::SubDetached { sub: WireSubRef { name, .. }, profile, reason } => {
            field(out, sty, "watch", name)?;
            field(out, sty, "profile", profile.0)?;
            field(out, sty, "reason", reason)
        }
        WireDiagnostic::SubRebound { sub: WireSubRef { name, .. } } => {
            field(out, sty, "watch", name)
        }
        WireDiagnostic::RebindUnknownSub { sub } => field(out, sty, "sub", sub.0),
        WireDiagnostic::DiscoveryMinted { template, path, kind, entry } => {
            field(out, sty, "template", template.0)?;
            field(out, sty, "path", path)?;
            field(out, sty, "kind", kind)?;
            field(out, sty, "entry", entry)
        }
        WireDiagnostic::DiscoveryUnsupportedAnchorKind { template, path, kind } => {
            field(out, sty, "template", template.0)?;
            field(out, sty, "path", path)?;
            field(out, sty, "kind", kind)
        }
        WireDiagnostic::DiscoveryFanoutThreshold { template, count } => {
            field(out, sty, "template", template.0)?;
            field(out, sty, "count", count)
        }
        WireDiagnostic::DiscoverySubReaped { template, sub, path } => {
            field(out, sty, "template", template.0)?;
            field(out, sty, "sub", sub.0)?;
            field(out, sty, "path", path)
        }
        WireDiagnostic::DiscoveryDenied { template, path } => {
            field(out, sty, "template", template.0)?;
            field(out, sty, "path", path)
        }
        WireDiagnostic::InvalidBurstTransition { profile, helper, observed } => {
            field(out, sty, "profile", profile.0)?;
            field(out, sty, "helper", helper)?;
            field(out, sty, "observed", observed)
        }
        WireDiagnostic::WalkerContractViolated { owner } => field(out, sty, "owner", owner.0),
        WireDiagnostic::Missed { count } => field(out, sty, "count", count),
    }
}

#[cfg(test)]
mod tests {
    use super::render;
    use crate::ipc::protocol::WireId;
    use crate::ipc::render::style::{self, Styler};
    use crate::ipc::wire::{WireDiagnostic, WireLevel, WireLine, WireSubRef, WireTime};
    use crate::testkit::{stream_lines, strip_ansi};
    use std::num::NonZeroU32;
    use std::time::UNIX_EPOCH;

    /// Every line the stream carries renders whole as its time, its level, its tag and its fields,
    /// each field under its own key and in the form `tail` prints it.
    #[test]
    fn each_line_renders_as_its_fields() {
        for (line, fields) in stream_lines() {
            let wire: WireLine = serde_json::from_value(line).expect("a line of the stream parses");
            let mut rendered = String::new();
            render(&mut rendered, &wire, Styler::Plain);
            let (level, tag) = (wire.level().as_str(), wire.diag().variant_name());
            assert_eq!(rendered, format!("1970-01-01T00:00:00Z  {level:<5}  {tag}  {fields}\n"));
        }
    }

    /// A field with no value is left out of the line, where the table's lines each print theirs.
    #[test]
    fn a_field_with_no_value_is_left_out() {
        let mut rendered = String::new();
        let declared = WireDiagnostic::SubAttached {
            sub: WireSubRef { sub: WireId(1), name: "watch".into(), minted_by: None },
            profile: WireId(2),
        };
        render(&mut rendered, &WireLine::new(WireTime::from(UNIX_EPOCH), declared), Styler::Plain);
        assert_eq!(
            rendered,
            "1970-01-01T00:00:00Z  info   sub_attached  watch=watch  sub=1  profile=2\n"
        );
    }

    /// Under `Styler::Active` a line's level word and its tag wear its level's hue, and a fire's
    /// tag its own green; stripping every escape reproduces the `Plain` line byte-for-byte (color
    /// is purely additive).
    #[test]
    fn a_line_wears_its_levels_hue_and_strips_to_plain() {
        let at = || WireTime::from(UNIX_EPOCH);
        let fired = WireDiagnostic::SubFired {
            sub: WireSubRef { sub: WireId(11), name: "watch".into(), minted_by: None },
            profile: WireId(22),
            count: NonZeroU32::new(3).expect("three"),
            forced: None,
        };
        let failed = WireDiagnostic::ProbeFailed { profile: WireId(1), errno: 13 };
        let breach = WireDiagnostic::WalkerContractViolated { owner: WireId(1) };
        for (diag, word, tag) in [
            (fired, style::level(WireLevel::Info), style::FIRED),
            (failed, style::level(WireLevel::Warn), style::level(WireLevel::Warn)),
            (breach, style::level(WireLevel::Error), style::level(WireLevel::Error)),
        ] {
            let line = WireLine::new(at(), diag);
            let (level, name) = (line.level().as_str(), line.diag().variant_name());
            let mut active = String::new();
            render(&mut active, &line, Styler::Active);
            for (style, painted) in [(word, format!("{level:<5}")), (tag, name.to_owned())] {
                let expect = Styler::Active.paint(style, painted.as_str()).to_string();
                assert!(active.contains(&expect), "{expect:?} in {active:?}");
            }
            let mut plain = String::new();
            render(&mut plain, &line, Styler::Plain);
            assert_eq!(strip_ansi(&active), plain, "stripping Active yields Plain");
        }
    }
}
