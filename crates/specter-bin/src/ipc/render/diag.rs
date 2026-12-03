//! `specter tail` / `specter wait` per-event human renderer.
//!
//! One event per line; format:
//!
//! ```text
//! <wall-clock>  <variant>  key=value  key=value  ...
//! ```
//!
//! - `<wall-clock>` is the RFC 3339 timestamp the daemon captured at `forward()` fanout
//!   ([`WireTime`], monospaced).
//! - `<variant>` is the same tag `tail --filter` accepts (matches [`WireDiagnostic::variant_name`]).
//!   Operators copy a tag from a tail line directly into the next invocation's `--filter`.
//! - Field pairs are space-separated `key=value`. Values escape nothing (paths and names are not
//!   expected to contain whitespace; [`WireTime`] is a pre-formatted RFC 3339 token); operators
//!   wanting structured data use `-o json`.
//!
//! Layout discipline: timestamp first, variant second, fields after. Same row shape on every line
//! so a column-aligning eye can scan quickly without `column -t`.
//!
//! Pure writer: `(&mut String, &WireDiagnostic, Styler)`. No I/O. The leading timestamp paints
//! [`style::SECONDARY`], the variant tag its [`severity`] hue, and each field's key/`=` paint
//! [`style::LABEL`] / [`style::DELIM`] (values stay unstyled). Under `Styler::Plain` the line is
//! byte-identical to the pre-color form, and the painted path stays allocation-free — the caller
//! owns the buffer's lifetime so the per-event work amortizes across stream-loop iterations
//! ([`crate::ipc::client::tail::run`] reuses one buffer for the lifetime of the subscription).

use std::fmt::{Display, Write as _};

use crate::ipc::render::style::{self, Severity, Styler};
use crate::ipc::wire::{WireDiagnostic, WireTime, WireWatchFailure};

/// Render one event as a single newline-terminated line into the caller's buffer.
///
/// Writer-shape so the call site amortizes the line buffer across iterations — `specter tail` reuses
/// one [`String`] for the lifetime of the stream loop, symmetric with
/// [`crate::ipc::client::subscribe::Subscription`]'s reused inbound `line_buf`. A 1000-evt/s tail
/// carries no per-event allocation through the human path; the compound-enum Display impls
/// ([`crate::ipc::wire::WireOverflowScope`] / [`crate::ipc::wire::WireWatchFailure`]) write through
/// the same formatter so the compound fields likewise carry no allocation.
pub(crate) fn render(out: &mut String, d: &WireDiagnostic, sty: Styler) {
    let _ = write!(
        out,
        "{}  {}",
        sty.paint(style::SECONDARY, at_field(d)),
        sty.paint(style::severity_style(severity(d)), d.variant_name()),
    );
    write_fields(out, d, sty);
    out.push('\n');
}

/// Project the variant's `at` field through the structural commitment that every [`WireDiagnostic`]
/// variant declares `at: WireTime` as its first field. Single or-pattern arm — a new variant without
/// an `at` field is a compile error here.
const fn at_field(d: &WireDiagnostic) -> &WireTime {
    match d {
        WireDiagnostic::StaleProbeResponse { at, .. }
        | WireDiagnostic::StaleTimer { at, .. }
        | WireDiagnostic::EffectCompleteOutsideAwaiting { at, .. }
        | WireDiagnostic::EffectCompleteForUnknownSub { at, .. }
        | WireDiagnostic::DetachUnknownSub { at, .. }
        | WireDiagnostic::ConfigDiffUnknownSub { at, .. }
        | WireDiagnostic::ConfigDiffRebindFallbackAttach { at, .. }
        | WireDiagnostic::ProbeVanished { at, .. }
        | WireDiagnostic::ProbeFailed { at, .. }
        | WireDiagnostic::EventClassDropped { at, .. }
        | WireDiagnostic::EventOutsideProofObject { at, .. }
        | WireDiagnostic::EventOnUnwatchedResource { at, .. }
        | WireDiagnostic::EventNoConsumer { at, .. }
        | WireDiagnostic::WatchOpRejected { at, .. }
        | WireDiagnostic::BoundNotAsRead { at, .. }
        | WireDiagnostic::PendingPathProbeVanished { at, .. }
        | WireDiagnostic::PendingPathProbeFailed { at, .. }
        | WireDiagnostic::PendingPathAwaitingSegment { at, .. }
        | WireDiagnostic::PendingPathUnwatchable { at, .. }
        | WireDiagnostic::PendingPathRetriesExhausted { at, .. }
        | WireDiagnostic::PendingPathMaterialized { at, .. }
        | WireDiagnostic::ReapPendingCancelled { at, .. }
        | WireDiagnostic::ProfileReaped { at, .. }
        | WireDiagnostic::ProfileParked { at, .. }
        | WireDiagnostic::ProfileClaimPurged { at, .. }
        | WireDiagnostic::AttachPathInvalid { at, .. }
        | WireDiagnostic::AttachResourceStale { at, .. }
        | WireDiagnostic::AnchorKindMismatch { at, .. }
        | WireDiagnostic::SpliceCrossedUncovered { at, .. }
        | WireDiagnostic::EventAbsorbedByFireTail { at, .. }
        | WireDiagnostic::QuiescenceCeilingUnreadable { at, .. }
        | WireDiagnostic::QuiescenceUnreadable { at, .. }
        | WireDiagnostic::QuiescenceCeilingForcedDespiteChange { at, .. }
        | WireDiagnostic::ChangeOutsideEventMask { at, .. }
        | WireDiagnostic::SensorOverflow { at, .. }
        | WireDiagnostic::SubAttached { at, .. }
        | WireDiagnostic::SubFired { at, .. }
        | WireDiagnostic::QuiescenceAbsorbed { at, .. }
        | WireDiagnostic::AbsorbArmed { at, .. }
        | WireDiagnostic::SubDetached { at, .. }
        | WireDiagnostic::SubRebound { at, .. }
        | WireDiagnostic::RebindUnknownSub { at, .. }
        | WireDiagnostic::DiscoveryMinted { at, .. }
        | WireDiagnostic::DiscoveryUnsupportedAnchorKind { at, .. }
        | WireDiagnostic::DiscoveryFanoutThreshold { at, .. }
        | WireDiagnostic::DiscoverySubReaped { at, .. }
        | WireDiagnostic::DiscoveryDenied { at, .. }
        | WireDiagnostic::InvalidBurstTransition { at, .. }
        | WireDiagnostic::WalkerContractViolated { at, .. }
        | WireDiagnostic::Missed { at, .. } => at,
    }
}

/// Severity tier of a diagnostic — the hue [`render`] paints its variant tag with. Exhaustive
/// or-pattern match (a new variant without a tier is a compile error here).
///
/// The tiers mirror the daemon's own per-variant tracing levels in
/// `crate::driver::forward::log_diagnostic` — the established operator-facing severity catalogue —
/// so a `tail` line's tail colour matches the level the same event carries in the daemon log:
///
/// - `error!` → [`Severity::Error`] — a violated engine invariant the daemon flags loudly (a
///   malformed attach request, an anchor-kind mismatch, a walker-contract breach, a watcher's own
///   invariant broken).
/// - `warn!` → [`Severity::Warn`] — a degraded-but-recovered edge: a failed / vanished probe (the
///   errno self-recovers), a purged claim, a forced ceiling, an overflow reseed, a routing breach
///   the helper bailed on.
/// - `info!` / `debug!` / `trace!` → [`Severity::Info`] — routine lifecycle, benign races, and class
///   / consumer drops.
///
/// A refused watch takes its tier from its failure's class, as its level does: want of a resource
/// is `debug!`, its watcher warning of it once in the daemon log.
///
/// Two deliberate departures from a literal level mirror:
///
/// - `SubFired` is `info!` in the daemon log but elevated to [`Severity::Ok`] here — a fire is the
///   headline positive event and reads green on a `tail`.
/// - `Missed` is wire-only (the slow-subscriber back-pressure marker has no `log_diagnostic` arm);
///   it is [`Severity::Warn`], the data-loss signal it shares with `SensorOverflow`.
///
/// Re-judging a variant means moving it here AND in `log_diagnostic` (its rustdoc carries the
/// reciprocal note). Tiers are an operator-triage projection, not a wire contract: re-tiering changes
/// only a line's colour, never its bytes.
const fn severity(d: &WireDiagnostic) -> Severity {
    use WireDiagnostic as W;
    match d {
        // `info!` in the log, elevated: the headline positive event.
        W::SubFired { .. } => Severity::Ok,

        // `error!` in the log — a violated engine invariant.
        W::AttachPathInvalid { .. }
        | W::AnchorKindMismatch { .. }
        | W::WalkerContractViolated { .. }
        | W::WatchOpRejected { failure: WireWatchFailure::Invariant { .. }, .. } => Severity::Error,

        // `warn!` in the log — a degraded-but-recovered edge — plus the wire-only `Missed` data-loss
        // marker.
        W::StaleTimer { .. }
        | W::EffectCompleteOutsideAwaiting { .. }
        | W::EffectCompleteForUnknownSub { .. }
        | W::DetachUnknownSub { .. }
        | W::ProbeVanished { .. }
        | W::ProbeFailed { .. }
        | W::EventOnUnwatchedResource { .. }
        | W::WatchOpRejected { failure: WireWatchFailure::Resource { .. }, .. }
        | W::PendingPathProbeVanished { .. }
        | W::PendingPathProbeFailed { .. }
        | W::PendingPathUnwatchable { .. }
        | W::PendingPathRetriesExhausted { .. }
        | W::ProfileParked { .. }
        | W::ProfileClaimPurged { .. }
        | W::AttachResourceStale { .. }
        | W::SpliceCrossedUncovered { .. }
        | W::QuiescenceCeilingUnreadable { .. }
        | W::QuiescenceUnreadable { .. }
        | W::QuiescenceCeilingForcedDespiteChange { .. }
        | W::ChangeOutsideEventMask { .. }
        | W::SensorOverflow { .. }
        | W::RebindUnknownSub { .. }
        | W::DiscoveryUnsupportedAnchorKind { .. }
        | W::DiscoveryFanoutThreshold { .. }
        | W::DiscoveryDenied { .. }
        | W::InvalidBurstTransition { .. }
        | W::Missed { .. } => Severity::Warn,

        // `info!` / `debug!` / `trace!` — routine lifecycle, benign races, class / consumer drops.
        // `StaleProbeResponse` is a benign race: the response gate fires it for designed supersedes
        // (an overflow reseed, a post-cancel arrival, a fresh mint), none operator-actionable.
        W::StaleProbeResponse { .. }
        | W::ConfigDiffUnknownSub { .. }
        | W::PendingPathAwaitingSegment { .. }
        | W::BoundNotAsRead { .. }
        | W::ConfigDiffRebindFallbackAttach { .. }
        | W::EventClassDropped { .. }
        | W::EventOutsideProofObject { .. }
        | W::EventNoConsumer { .. }
        | W::PendingPathMaterialized { .. }
        | W::ReapPendingCancelled { .. }
        | W::ProfileReaped { .. }
        | W::EventAbsorbedByFireTail { .. }
        | W::SubAttached { .. }
        | W::QuiescenceAbsorbed { .. }
        | W::AbsorbArmed { .. }
        | W::SubDetached { .. }
        | W::SubRebound { .. }
        | W::DiscoveryMinted { .. }
        | W::DiscoverySubReaped { .. }
        | W::WatchOpRejected { failure: WireWatchFailure::Pressure { .. }, .. } => Severity::Info,
    }
}

/// Append one ` key=value` field — `key` painted [`style::LABEL`], the `=` painted [`style::DELIM`],
/// the value unstyled. The two leading spaces are the inter-field separator every line uses, so a
/// run of `field` calls reproduces the pre-color `  k=v  k2=v2` shape byte-for-byte under
/// `Styler::Plain`.
fn field(out: &mut String, sty: Styler, key: &str, value: impl Display) {
    let _ =
        write!(out, "  {}{}{value}", sty.paint(style::LABEL, key), sty.paint(style::DELIM, "="));
}

/// [`field`] where `value` is present, nothing where it is not: a line omits a field that does not
/// apply to it.
fn optional_field(out: &mut String, sty: Styler, key: &str, value: Option<impl Display>) {
    if let Some(value) = value {
        field(out, sty, key, value);
    }
}

/// Append every non-`at` field as ` key=value` pairs via [`field`]. Exhaustive match — a new variant
/// lands a compile error here, paired with the matching arm in [`WireDiagnostic::variant_name`] and
/// the `KNOWN_WIRE_VARIANTS` tag list.
///
/// Field order mirrors the variant's declaration order so the human form and the JSON form present
/// fields in the same sequence.
///
/// Snake-rename'd wire enum fields render through `Display`; see the per-enum `as_str` impls in
/// [`super::super::wire`] and [`super::super::protocol`].
fn write_fields(out: &mut String, d: &WireDiagnostic, sty: Styler) {
    match d {
        WireDiagnostic::StaleProbeResponse { owner, correlation, .. } => {
            field(out, sty, "owner", owner.0);
            field(out, sty, "correlation", correlation);
        }
        WireDiagnostic::StaleTimer { id, .. } => {
            field(out, sty, "id", id);
        }
        WireDiagnostic::EffectCompleteOutsideAwaiting { sub, profile, minted_by, .. } => {
            field(out, sty, "sub", sub.0);
            field(out, sty, "profile", profile.0);
            optional_field(out, sty, "minted_by", minted_by.map(|t| t.0));
        }
        WireDiagnostic::EffectCompleteForUnknownSub { sub, .. } => {
            field(out, sty, "sub", sub.0);
        }
        WireDiagnostic::DetachUnknownSub { sub, .. } => {
            field(out, sty, "sub", sub.0);
        }
        WireDiagnostic::ConfigDiffUnknownSub { name, .. }
        | WireDiagnostic::ConfigDiffRebindFallbackAttach { name, .. } => {
            field(out, sty, "name", name);
        }
        WireDiagnostic::ProbeVanished { profile, .. } => {
            field(out, sty, "profile", profile.0);
        }
        WireDiagnostic::ProbeFailed { profile, errno, .. } => {
            field(out, sty, "profile", profile.0);
            field(out, sty, "errno", errno);
        }
        WireDiagnostic::EventClassDropped { resource, event, profile, .. }
        | WireDiagnostic::EventOutsideProofObject { resource, event, profile, .. } => {
            field(out, sty, "resource", resource.0);
            field(out, sty, "event", event);
            field(out, sty, "profile", profile.0);
        }
        WireDiagnostic::EventOnUnwatchedResource { resource, .. }
        | WireDiagnostic::EventNoConsumer { resource, .. }
        | WireDiagnostic::AttachResourceStale { resource, .. } => {
            field(out, sty, "resource", resource.0);
        }
        WireDiagnostic::WatchOpRejected { resource, failure, .. } => {
            field(out, sty, "resource", resource.0);
            field(out, sty, "failure", failure);
        }
        WireDiagnostic::BoundNotAsRead { profile, resource, .. } => {
            field(out, sty, "profile", profile.0);
            field(out, sty, "resource", resource.0);
        }
        WireDiagnostic::PendingPathProbeVanished { profile, prefix, .. } => {
            field(out, sty, "profile", profile.0);
            field(out, sty, "prefix", prefix.0);
        }
        WireDiagnostic::PendingPathProbeFailed { profile, prefix, errno, .. } => {
            field(out, sty, "profile", profile.0);
            field(out, sty, "prefix", prefix.0);
            field(out, sty, "errno", errno);
        }
        WireDiagnostic::PendingPathAwaitingSegment { profile, prefix, segment, .. } => {
            field(out, sty, "profile", profile.0);
            field(out, sty, "prefix", prefix.0);
            field(out, sty, "segment", segment);
        }
        WireDiagnostic::PendingPathUnwatchable { profile, prefix, segment, kind, .. } => {
            field(out, sty, "profile", profile.0);
            field(out, sty, "prefix", prefix.0);
            field(out, sty, "segment", segment);
            field(out, sty, "kind", kind);
        }
        WireDiagnostic::PendingPathRetriesExhausted { profile, prefix, retries, errno, .. } => {
            field(out, sty, "profile", profile.0);
            field(out, sty, "prefix", prefix.0);
            field(out, sty, "retries", retries);
            field(out, sty, "errno", errno);
        }
        WireDiagnostic::PendingPathMaterialized { profile, anchor, .. } => {
            field(out, sty, "profile", profile.0);
            field(out, sty, "anchor", anchor.0);
        }
        WireDiagnostic::ReapPendingCancelled { profile, .. }
        | WireDiagnostic::QuiescenceAbsorbed { profile, .. } => {
            field(out, sty, "profile", profile.0);
        }
        WireDiagnostic::AbsorbArmed { profile, mode, .. } => {
            field(out, sty, "profile", profile.0);
            field(out, sty, "mode", mode);
        }
        WireDiagnostic::ProfileReaped { profile, via, .. } => {
            field(out, sty, "profile", profile.0);
            field(out, sty, "via", via);
        }
        WireDiagnostic::ProfileParked { profile, recovery, .. } => {
            field(out, sty, "profile", profile.0);
            optional_field(out, sty, "recovery", recovery.map(|parent| parent.0));
        }
        WireDiagnostic::ProfileClaimPurged { profile, claim, resource, failure, .. } => {
            field(out, sty, "profile", profile.0);
            field(out, sty, "claim", claim);
            field(out, sty, "resource", resource.0);
            field(out, sty, "failure", failure);
        }
        WireDiagnostic::AttachPathInvalid { path, hint, .. } => {
            field(out, sty, "path", path);
            field(out, sty, "hint", hint);
        }
        WireDiagnostic::AnchorKindMismatch { profile, prior_kind, response_kind, .. } => {
            field(out, sty, "profile", profile.0);
            field(out, sty, "prior_kind", prior_kind);
            field(out, sty, "response_kind", response_kind);
        }
        WireDiagnostic::SpliceCrossedUncovered { profile, target, cause, .. } => {
            field(out, sty, "profile", profile.0);
            field(out, sty, "target", target.0);
            field(out, sty, "cause", cause);
        }
        WireDiagnostic::EventAbsorbedByFireTail { profile, resource, event, .. } => {
            field(out, sty, "profile", profile.0);
            field(out, sty, "resource", resource.0);
            field(out, sty, "event", event);
        }
        WireDiagnostic::QuiescenceCeilingUnreadable { profile, first_unread, .. } => {
            field(out, sty, "profile", profile.0);
            field(out, sty, "first_unread", first_unread);
        }
        WireDiagnostic::QuiescenceUnreadable { profile, unread, .. } => {
            field(out, sty, "profile", profile.0);
            field(out, sty, "unread", unread);
        }
        WireDiagnostic::QuiescenceCeilingForcedDespiteChange { profile, .. } => {
            field(out, sty, "profile", profile.0);
        }
        WireDiagnostic::ChangeOutsideEventMask { profile, retries, .. } => {
            field(out, sty, "profile", profile.0);
            field(out, sty, "retries", retries);
        }
        WireDiagnostic::SensorOverflow { scope, .. } => {
            field(out, sty, "scope", scope);
        }
        WireDiagnostic::SubAttached { sub, name, minted_by, .. } => {
            field(out, sty, "sub", sub.0);
            field(out, sty, "name", name);
            optional_field(out, sty, "minted_by", minted_by.map(|t| t.0));
        }
        WireDiagnostic::SubFired { sub, profile, count, minted_by, .. } => {
            field(out, sty, "sub", sub.0);
            field(out, sty, "profile", profile.0);
            field(out, sty, "count", count);
            optional_field(out, sty, "minted_by", minted_by.map(|t| t.0));
        }
        WireDiagnostic::SubDetached { sub, profile, reason, minted_by, .. } => {
            field(out, sty, "sub", sub.0);
            field(out, sty, "profile", profile.0);
            field(out, sty, "reason", reason);
            optional_field(out, sty, "minted_by", minted_by.map(|t| t.0));
        }
        WireDiagnostic::SubRebound { sub, minted_by, .. } => {
            field(out, sty, "sub", sub.0);
            optional_field(out, sty, "minted_by", minted_by.map(|t| t.0));
        }
        WireDiagnostic::RebindUnknownSub { sub, .. } => {
            field(out, sty, "sub", sub.0);
        }
        WireDiagnostic::DiscoveryMinted { template, path, kind, entry, .. } => {
            field(out, sty, "template", template.0);
            field(out, sty, "path", path);
            field(out, sty, "kind", kind);
            field(out, sty, "entry", entry);
        }
        WireDiagnostic::DiscoveryUnsupportedAnchorKind { template, path, kind, .. } => {
            field(out, sty, "template", template.0);
            field(out, sty, "path", path);
            field(out, sty, "kind", kind);
        }
        WireDiagnostic::DiscoveryFanoutThreshold { template, count, .. } => {
            field(out, sty, "template", template.0);
            field(out, sty, "count", count);
        }
        WireDiagnostic::DiscoverySubReaped { template, sub, path, .. } => {
            field(out, sty, "template", template.0);
            field(out, sty, "sub", sub.0);
            field(out, sty, "path", path);
        }
        WireDiagnostic::DiscoveryDenied { template, path, .. } => {
            field(out, sty, "template", template.0);
            field(out, sty, "path", path);
        }
        WireDiagnostic::InvalidBurstTransition { profile, helper, observed, .. } => {
            field(out, sty, "profile", profile.0);
            field(out, sty, "helper", helper);
            field(out, sty, "observed", observed);
        }
        WireDiagnostic::WalkerContractViolated { owner, .. } => {
            field(out, sty, "owner", owner.0);
        }
        WireDiagnostic::Missed { count, .. } => {
            field(out, sty, "count", count);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::render;
    use crate::ipc::protocol::WireId;
    use crate::ipc::render::style::Styler;
    use crate::ipc::wire::{WireDiagnostic, WireTime, WireWatchFailure};
    use crate::testkit::stream_lines;
    use std::time::UNIX_EPOCH;

    /// Every line the stream carries renders whole as its time, its tag and its fields, each field
    /// under its own key and in the form `tail` prints it.
    #[test]
    fn each_line_renders_as_its_fields() {
        for (line, fields) in stream_lines() {
            let wire: WireDiagnostic =
                serde_json::from_value(line).expect("a line of the stream parses");
            let mut rendered = String::new();
            render(&mut rendered, &wire, Styler::Plain);
            let tag = wire.variant_name();
            assert_eq!(rendered, format!("1970-01-01T00:00:00Z  {tag}  {fields}\n"));
        }
    }

    /// A field with no value is left out of the line, where the table's lines each print theirs.
    #[test]
    fn a_field_with_no_value_is_left_out() {
        let mut rendered = String::new();
        let declared = WireDiagnostic::SubAttached {
            at: WireTime::from(UNIX_EPOCH),
            sub: WireId(1),
            name: "watch".into(),
            minted_by: None,
        };
        render(&mut rendered, &declared, Styler::Plain);
        assert_eq!(rendered, "1970-01-01T00:00:00Z  sub_attached  sub=1  name=watch\n");
    }

    #[test]
    fn severity_classifies_one_representative_per_tier() {
        use super::severity;
        use crate::ipc::render::style::Severity;

        // Ok — the headline positive event.
        assert_eq!(
            severity(&WireDiagnostic::SubFired {
                at: WireTime::from(UNIX_EPOCH),
                sub: WireId(1),
                profile: WireId(2),
                count: 1,
                minted_by: None,
            }),
            Severity::Ok,
        );
        // Error — a violated engine invariant (the daemon's `error!`).
        assert_eq!(
            severity(&WireDiagnostic::WalkerContractViolated {
                at: WireTime::from(UNIX_EPOCH),
                owner: WireId(1),
            }),
            Severity::Error,
        );
        // Warn — a probe failure carries an errno but self-recovers, so it mirrors the daemon's
        // `warn!`, NOT `error!`. Pinned here so the variant stays at Warn and does not drift to
        // Error.
        assert_eq!(
            severity(&WireDiagnostic::ProbeFailed {
                at: WireTime::from(UNIX_EPOCH),
                profile: WireId(1),
                errno: 13,
            }),
            Severity::Warn,
        );
        // Info — routine lifecycle narration.
        assert_eq!(
            severity(&WireDiagnostic::SubAttached {
                at: WireTime::from(UNIX_EPOCH),
                sub: WireId(1),
                name: "w".into(),
                minted_by: None,
            }),
            Severity::Info,
        );
    }

    /// A refused watch takes its failure's tier: want of a resource is unstyled, its watcher warning
    /// of it once in the daemon log; a name no watch is put on is a warn, and a watcher's own
    /// invariant broken an error.
    #[test]
    fn a_refused_watch_takes_its_failures_tier() {
        use super::severity;
        use crate::ipc::render::style::Severity;

        let refused = |failure| WireDiagnostic::WatchOpRejected {
            at: WireTime::from(UNIX_EPOCH),
            resource: WireId(1),
            failure,
        };
        assert_eq!(severity(&refused(WireWatchFailure::Pressure { errno: 24 })), Severity::Info);
        assert_eq!(severity(&refused(WireWatchFailure::Resource { errno: 13 })), Severity::Warn);
        assert_eq!(severity(&refused(WireWatchFailure::Invariant { errno: 9 })), Severity::Error);
    }

    /// Under `Styler::Active` the variant tag wears its severity hue (`Ok`→green for `sub_fired`,
    /// `Error`→red for `probe_failed`) and the field keys gain SGR; stripping every escape reproduces
    /// the `Plain` line byte-for-byte (color is purely additive).
    #[test]
    fn active_colors_tag_by_severity_and_strips_to_plain() {
        use crate::ipc::render::style::{Severity, severity_style};
        use crate::testkit::strip_ansi;

        let fired = WireDiagnostic::SubFired {
            at: WireTime::from(UNIX_EPOCH),
            sub: WireId(11),
            profile: WireId(22),
            count: 3,
            minted_by: None,
        };
        let mut active = String::new();
        render(&mut active, &fired, Styler::Active);
        let green = severity_style(Severity::Ok).render().to_string();
        assert!(
            active.contains(&format!("{green}sub_fired")),
            "Ok tag wears the green severity hue: {active:?}",
        );
        let mut plain = String::new();
        render(&mut plain, &fired, Styler::Plain);
        assert_eq!(strip_ansi(&active), plain, "stripping Active yields Plain");

        // A probe failure is the daemon's `warn!` — yellow, not red — even though an errno rides
        // the line (the cause self-recovers).
        let failed = WireDiagnostic::ProbeFailed {
            at: WireTime::from(UNIX_EPOCH),
            profile: WireId(1),
            errno: 13,
        };
        let mut active = String::new();
        render(&mut active, &failed, Styler::Active);
        let yellow = severity_style(Severity::Warn).render().to_string();
        assert!(
            active.contains(&format!("{yellow}probe_failed")),
            "Warn tag wears the yellow severity hue: {active:?}",
        );

        // Red is reserved for a violated invariant.
        let breach = WireDiagnostic::WalkerContractViolated {
            at: WireTime::from(UNIX_EPOCH),
            owner: WireId(1),
        };
        let mut active = String::new();
        render(&mut active, &breach, Styler::Active);
        let red = severity_style(Severity::Error).render().to_string();
        assert!(
            active.contains(&format!("{red}walker_contract_violated")),
            "Error tag wears the red severity hue: {active:?}",
        );
    }
}
