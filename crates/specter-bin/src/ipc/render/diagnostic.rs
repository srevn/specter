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
//! fire's tag ([`style::FIRED`]), and each field's key/`=` paint [`style::LABEL`] /
//! [`style::DELIMITER`] (values stay unstyled). Under `Styler::Plain` the line is byte-identical to
//! the pre-color form, and the painted path stays allocation-free — the caller owns the buffer's
//! lifetime so the per-event work amortizes across stream-loop iterations
//! ([`crate::ipc::client::tail::run`] reuses one buffer for the lifetime of the subscription).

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
pub(crate) fn render(out: &mut String, line: &WireLine, styler: Styler) {
    let (level, diagnostic) = (line.level(), line.diagnostic());
    let hue = style::level(level);
    let tag_hue = match diagnostic {
        WireDiagnostic::SubFired { .. } => style::FIRED,
        _ => hue,
    };
    let _ = write!(
        out,
        "{}  {}  {}",
        styler.paint(style::SECONDARY, line.at()),
        styler.paint(hue, PadRight(level.as_str(), LEVEL_WIDTH)),
        styler.paint(tag_hue, diagnostic.variant_name()),
    );
    let _ = write_fields(out, diagnostic, styler);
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

/// Append one ` key=value` field — `key` painted [`style::LABEL`], the `=` painted
/// [`style::DELIMITER`], the value unstyled. The two leading spaces are the inter-field separator
/// every line uses, so a run of `field` calls reproduces the pre-color `  k=v  k2=v2` shape
/// byte-for-byte under `Styler::Plain`.
fn field(out: &mut impl fmt::Write, styler: Styler, key: &str, value: impl Display) -> fmt::Result {
    write!(
        out,
        "  {}{}{value}",
        styler.paint(style::LABEL, key),
        styler.paint(style::DELIMITER, "=")
    )
}

/// [`field`] where `value` is present, nothing where it is not: a line omits a field that does not
/// apply to it.
fn optional_field(
    out: &mut impl fmt::Write, styler: Styler, key: &str, value: Option<impl Display>,
) -> fmt::Result {
    value.map_or(Ok(()), |value| field(out, styler, key, value))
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
fn write_fields(
    out: &mut impl fmt::Write, diagnostic: &WireDiagnostic, styler: Styler,
) -> fmt::Result {
    match diagnostic {
        WireDiagnostic::StaleProbeResponse { owner, correlation } => {
            field(out, styler, "owner", owner.0)?;
            field(out, styler, "correlation", correlation)
        }
        WireDiagnostic::StaleTimer { id } => field(out, styler, "id", id),
        WireDiagnostic::EffectCompleteUnawaited {
            sub: WireSubRef { name, .. },
            profile,
            correlation,
            outcome,
        } => {
            field(out, styler, "watch", name)?;
            field(out, styler, "profile", profile.0)?;
            field(out, styler, "correlation", correlation)?;
            field(out, styler, "outcome", outcome)
        }
        WireDiagnostic::EffectCompleteForUnknownSub { sub, correlation, outcome } => {
            field(out, styler, "sub", sub.0)?;
            field(out, styler, "correlation", correlation)?;
            field(out, styler, "outcome", outcome)
        }
        WireDiagnostic::DetachUnknownSub { sub } => field(out, styler, "sub", sub.0),
        WireDiagnostic::ConfigDiffUnknownSub { name }
        | WireDiagnostic::ConfigDiffRebindFallbackAttach { name } => {
            field(out, styler, "name", name)
        }
        WireDiagnostic::ProbeVanished { profile } => field(out, styler, "profile", profile.0),
        WireDiagnostic::ProbeFailed { profile, failure } => {
            field(out, styler, "profile", profile.0)?;
            field(out, styler, "failure", failure)
        }
        WireDiagnostic::EventClassDropped { resource, event, profile }
        | WireDiagnostic::EventOutsideProofObject { resource, event, profile } => {
            field(out, styler, "resource", resource.0)?;
            field(out, styler, "event", event)?;
            field(out, styler, "profile", profile.0)
        }
        WireDiagnostic::EventOnUnwatchedResource { resource }
        | WireDiagnostic::EventNoConsumer { resource }
        | WireDiagnostic::AttachResourceStale { resource } => {
            field(out, styler, "resource", resource.0)
        }
        WireDiagnostic::WatchOpRejected { resource, failure } => {
            field(out, styler, "resource", resource.0)?;
            field(out, styler, "failure", failure)
        }
        WireDiagnostic::BoundNotAsRead { profile, resource } => {
            field(out, styler, "profile", profile.0)?;
            field(out, styler, "resource", resource.0)
        }
        WireDiagnostic::PendingPathProbeVanished { profile, prefix } => {
            field(out, styler, "profile", profile.0)?;
            field(out, styler, "prefix", prefix.0)
        }
        WireDiagnostic::PendingPathProbeFailed { profile, prefix, failure } => {
            field(out, styler, "profile", profile.0)?;
            field(out, styler, "prefix", prefix.0)?;
            field(out, styler, "failure", failure)
        }
        WireDiagnostic::PendingPathAwaitingSegment { profile, prefix, segment } => {
            field(out, styler, "profile", profile.0)?;
            field(out, styler, "prefix", prefix.0)?;
            field(out, styler, "segment", segment)
        }
        WireDiagnostic::PendingPathUnwatchable { profile, prefix, segment, kind } => {
            field(out, styler, "profile", profile.0)?;
            field(out, styler, "prefix", prefix.0)?;
            field(out, styler, "segment", segment)?;
            field(out, styler, "kind", kind)
        }
        WireDiagnostic::PendingPathRetriesExhausted { profile, prefix, retries, errno } => {
            field(out, styler, "profile", profile.0)?;
            field(out, styler, "prefix", prefix.0)?;
            field(out, styler, "retries", retries)?;
            field(out, styler, "errno", errno)
        }
        WireDiagnostic::PendingPathMaterialized { profile, anchor, entry, witness } => {
            field(out, styler, "profile", profile.0)?;
            field(out, styler, "anchor", anchor.0)?;
            field(out, styler, "entry", entry)?;
            field(out, styler, "witness", witness)
        }
        WireDiagnostic::ReapPendingCancelled { profile }
        | WireDiagnostic::QuiescenceAbsorbed { profile } => {
            field(out, styler, "profile", profile.0)
        }
        WireDiagnostic::AbsorbArmed { profile, mode } => {
            field(out, styler, "profile", profile.0)?;
            field(out, styler, "mode", mode)
        }
        WireDiagnostic::ProfileReaped { profile, via } => {
            field(out, styler, "profile", profile.0)?;
            field(out, styler, "via", via)
        }
        WireDiagnostic::ProfileParked { profile, recovery } => {
            field(out, styler, "profile", profile.0)?;
            optional_field(out, styler, "recovery", recovery.map(|parent| parent.0))
        }
        WireDiagnostic::ProfileClaimPurged { profile, claim, resource, failure } => {
            field(out, styler, "profile", profile.0)?;
            field(out, styler, "claim", claim)?;
            field(out, styler, "resource", resource.0)?;
            field(out, styler, "failure", failure)
        }
        WireDiagnostic::AttachPathInvalid { path, hint } => {
            field(out, styler, "path", path)?;
            field(out, styler, "hint", hint)
        }
        WireDiagnostic::AnchorKindMismatch { profile, prior_kind, response_kind } => {
            field(out, styler, "profile", profile.0)?;
            field(out, styler, "prior_kind", prior_kind)?;
            field(out, styler, "response_kind", response_kind)
        }
        WireDiagnostic::SpliceCrossedUncovered { profile, target, cause } => {
            field(out, styler, "profile", profile.0)?;
            field(out, styler, "target", target.0)?;
            field(out, styler, "cause", cause)
        }
        WireDiagnostic::EventAbsorbedByRun { profile, resource, event } => {
            field(out, styler, "profile", profile.0)?;
            field(out, styler, "resource", resource.0)?;
            field(out, styler, "event", event)
        }
        WireDiagnostic::QuiescenceCeilingUnreadable { profile, first_unread } => {
            field(out, styler, "profile", profile.0)?;
            field(out, styler, "first_unread", first_unread)
        }
        WireDiagnostic::QuiescenceUnreadable { profile, unread } => {
            field(out, styler, "profile", profile.0)?;
            field(out, styler, "unread", unread)
        }
        WireDiagnostic::SensorOverflow { scope } => field(out, styler, "scope", scope),
        WireDiagnostic::SubAttached { sub: WireSubRef { sub, name, minted_by }, profile } => {
            field(out, styler, "watch", name)?;
            field(out, styler, "sub", sub.0)?;
            field(out, styler, "profile", profile.0)?;
            optional_field(out, styler, "minted_by", minted_by.map(|t| t.0))
        }
        WireDiagnostic::SubFired { sub: WireSubRef { name, .. }, profile, count, forced } => {
            field(out, styler, "watch", name)?;
            field(out, styler, "profile", profile.0)?;
            field(out, styler, "count", count)?;
            optional_field(out, styler, "forced", forced.as_ref())
        }
        WireDiagnostic::RunFailed {
            sub: WireSubRef { name, .. },
            profile,
            commands,
            failures: WireFailures { failed, last },
        } => {
            field(out, styler, "watch", name)?;
            field(out, styler, "profile", profile.0)?;
            field(out, styler, "commands", commands)?;
            field(out, styler, "failed", failed)?;
            field(out, styler, "last", last)
        }
        WireDiagnostic::SubDetached { sub: WireSubRef { name, .. }, profile, reason } => {
            field(out, styler, "watch", name)?;
            field(out, styler, "profile", profile.0)?;
            field(out, styler, "reason", reason)
        }
        WireDiagnostic::SubRebound { sub: WireSubRef { name, .. } } => {
            field(out, styler, "watch", name)
        }
        WireDiagnostic::RebindUnknownSub { sub } => field(out, styler, "sub", sub.0),
        WireDiagnostic::DiscoveryMinted { template, path, kind, entry } => {
            field(out, styler, "template", template.0)?;
            field(out, styler, "path", path)?;
            field(out, styler, "kind", kind)?;
            field(out, styler, "entry", entry)
        }
        WireDiagnostic::DiscoveryUnsupportedAnchorKind { template, path, kind } => {
            field(out, styler, "template", template.0)?;
            field(out, styler, "path", path)?;
            field(out, styler, "kind", kind)
        }
        WireDiagnostic::DiscoveryFanoutThreshold { template, count } => {
            field(out, styler, "template", template.0)?;
            field(out, styler, "count", count)
        }
        WireDiagnostic::DiscoverySubReaped { template, sub, path } => {
            field(out, styler, "template", template.0)?;
            field(out, styler, "sub", sub.0)?;
            field(out, styler, "path", path)
        }
        WireDiagnostic::DiscoveryDenied { template, path } => {
            field(out, styler, "template", template.0)?;
            field(out, styler, "path", path)
        }
        WireDiagnostic::InvalidBurstTransition { profile, helper, observed } => {
            field(out, styler, "profile", profile.0)?;
            field(out, styler, "helper", helper)?;
            field(out, styler, "observed", observed)
        }
        WireDiagnostic::WalkerContractViolated { owner } => field(out, styler, "owner", owner.0),
        WireDiagnostic::Missed { count } => field(out, styler, "count", count),
    }
}

#[cfg(test)]
mod tests {
    use super::render;
    use crate::ipc::protocol::WireId;
    use crate::ipc::render::style::{self, Styler};
    use crate::ipc::wire::{
        WireDiagnostic, WireLevel, WireLine, WireProbeFailure, WireSubRef, WireTime,
    };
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
            let (level, tag) = (wire.level().as_str(), wire.diagnostic().variant_name());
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
        let failed = WireDiagnostic::ProbeFailed {
            profile: WireId(1),
            failure: WireProbeFailure::Denied { errno: 13 },
        };
        let breach = WireDiagnostic::WalkerContractViolated { owner: WireId(1) };
        for (diagnostic, word, tag) in [
            (fired, style::level(WireLevel::Info), style::FIRED),
            (failed, style::level(WireLevel::Warn), style::level(WireLevel::Warn)),
            (breach, style::level(WireLevel::Error), style::level(WireLevel::Error)),
        ] {
            let line = WireLine::new(at(), diagnostic);
            let (level, name) = (line.level().as_str(), line.diagnostic().variant_name());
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
