//! Engine input variants and the `FsEvent` a watch's notes make.

use serde::de::{self, Unexpected, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::time::Duration;

use crate::burst::TimerKind;
use crate::effect::EffectCompletion;
use crate::ids::{ProfileId, ResourceId, SubId, TimerId};
use crate::op::{ProbeResponse, WatchResponse};
use crate::sub::{ClassSet, SubAttachRequest, SubRegistryDiff};

/// What a slot's watch said of the object it is on: the classes it changed in, or that it left its
/// name.
///
/// It never names a child: a directory's change says its listing moved, and the read it opens says
/// which entries.
///
/// It is told as one token: each class it changed in, by its word and `_changed`, joined by `+` in
/// [`ClassSet::WORDS`]' order (`content_changed+metadata_changed`), or its departure's word; and it
/// is read back from that token alone.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum FsEvent {
    /// The object changed in these classes, never none ([`FsEvent::changed`]); the next read says
    /// how.
    Changed(ClassSet),
    /// The object left its name.
    Gone(Departure),
}

impl FsEvent {
    /// The event of a change in `classes`, where they hold any.
    #[must_use]
    pub const fn changed(classes: ClassSet) -> Option<Self> {
        if classes.is_empty() { None } else { Some(Self::Changed(classes)) }
    }
}

/// Fails only where `f` does: [`Serialize`] collects it, and `serde_json` panics where a `Display`
/// fails and its writer did not (`ser.rs` `collect_str`).
impl std::fmt::Display for FsEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Changed(classes) => {
                let mut joiner = "";
                for word in classes.words() {
                    write!(f, "{joiner}{word}_changed")?;
                    joiner = "+";
                }
                Ok(())
            }
            Self::Gone(departure) => f.write_str(departure.as_str()),
        }
    }
}

impl Serialize for FsEvent {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for FsEvent {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct FsEventVisitor;

        impl Visitor<'_> for FsEventVisitor {
            type Value = FsEvent;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str(
                    "a departure's word, or each changed class's, once and in their order",
                )
            }

            fn visit_str<E: de::Error>(self, token: &str) -> Result<FsEvent, E> {
                if let Some(departure) = Departure::named(token) {
                    return Ok(FsEvent::Gone(departure));
                }
                // Read against the classes that remain in `WORDS`' order: a repeat, a class out of
                // its order, a word of none and an empty token each find nothing.
                let mut remaining = ClassSet::WORDS.iter();
                token
                    .split('+')
                    .try_fold(ClassSet::EMPTY, |classes, part| {
                        let word = part.strip_suffix("_changed")?;
                        let &(class, _) = remaining.find(|(_, known)| *known == word)?;
                        Some(classes | class)
                    })
                    .map(FsEvent::Changed)
                    .ok_or_else(|| E::invalid_value(Unexpected::Str(token), &self))
            }
        }

        deserializer.deserialize_str(FsEventVisitor)
    }
}

/// How a watched object left its name.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum Departure {
    /// The name was unlinked, or another object took it.
    Removed,
    /// The object was renamed away from it.
    Renamed,
    /// Its volume went: an unmount, or a revoke.
    Revoked,
}

crate::words!(Departure { Removed: "removed", Renamed: "renamed", Revoked: "revoked" });

#[derive(Debug, Clone)]
pub enum Input {
    FsEvent {
        resource: ResourceId,
        event: FsEvent,
    },
    ProbeResponse(ProbeResponse),
    /// Engine timer fired. `profile` and `kind` are stamped at schedule time and routed back
    /// unchanged; `id` is the lazy-invalidation epoch that disambiguates a live timer from a
    /// superseded one for the same `(profile, kind)` slot.
    TimerExpired {
        profile: ProfileId,
        kind: TimerKind,
        id: TimerId,
    },
    /// One Effect's completion, lifted into this variant by the bin's wake-bearing adapter.
    /// Tuple-variant shape mirrors [`Input::ProbeResponse`] — both are envelope-bearing inbound
    /// facts, both destructure once at [`crate::Input`]'s engine-side dispatcher.
    EffectComplete(EffectCompletion),
    /// A watch op's answer, stepped in the forward that applied the op: every op's, kept, placed,
    /// vanished or failed.
    WatchResponse(WatchResponse),
    /// Hot-reload diff payload. **Name-keyed**: the loader carries operator names, never engine ids.
    /// The engine's `on_config_diff` resolves each name to its live id through the registry's
    /// `by_name` index, then applies the buckets atomically in one step — removals → modifications
    /// → additions — all merging into a single sorted [`crate::StepOutput`].
    ConfigDiff(SubRegistryDiff),
    /// The sensor dropped notes — a change, or a watch's departure, the kernel had queued — so no
    /// view and no watch is vouched for across them.
    SensorOverflow,
    /// Attach a Sub. The engine resolves the request's anchor (path or resource), mints a fresh
    /// Profile if `(anchor, config_hash)` doesn't already index one, registers the Sub, and starts
    /// the Seed burst (immediate path) or descent (pending path).
    ///
    /// The minted [`SubId`] is owned by the engine's registry and resolved by name through its
    /// `by_name` index. A successful attach narrates [`crate::Diagnostic::SubAttached`]; a path
    /// rejection (`Tree::parse_attach_path` failure) narrates
    /// [`crate::Diagnostic::AttachPathInvalid`] with no Sub registered.
    AttachSub(SubAttachRequest),
    /// Detach a Sub. The engine drops the Sub from the registry and either reaps the Profile
    /// (Idle/Pending: immediate, once no Subs remain) or marks it for deferred-reap (Active:
    /// [`crate::BurstFinish::Reap`]). Stale [`SubId`] yields a
    /// [`crate::Diagnostic::DetachUnknownSub`].
    DetachSub(SubId),
    /// Arm the operator `absorb` window on each Profile `sub`'s watch fires on
    /// ([`crate::SubRegistry::firing_profiles`]): its next fireable burst, or the one in flight,
    /// advances the baseline silently instead of firing — an expected replication folded into the
    /// settled reference, not echoed ([`crate::Diagnostic::AbsorbArmed`] per window,
    /// [`crate::Diagnostic::QuiescenceAbsorbed`] per fold). A window is per Profile: every Sub on
    /// it folds together. A stale `sub` arms nothing.
    ///
    /// `duration` is the window length: `None` ⇒ one `settle` interval of the Profile it arms,
    /// consume-on-first (a one-shot cover for a single replication); `Some(d)` ⇒ a window persisting
    /// `d` (a run of them). The engine derives each `(expiry, mode)`, so the wire carries only the
    /// raw duration.
    ArmAbsorb {
        sub: SubId,
        duration: Option<Duration>,
    },
}

#[cfg(test)]
mod tests {
    use super::{Departure, FsEvent};
    use crate::sub::ClassSet;
    use serde::Deserialize;
    use serde::de::IntoDeserializer;
    use serde::de::value::Error;

    /// An event reads back from the token it writes, and a token no event writes is refused: the
    /// classes out of their order, one twice, none, a word of no class, a departure joined to a
    /// class.
    #[test]
    fn a_fs_event_off_its_canonical_form_is_refused() {
        let read = |token: &str| -> Result<FsEvent, Error> {
            FsEvent::deserialize(token.into_deserializer())
        };
        for event in [
            FsEvent::Gone(Departure::Renamed),
            FsEvent::Changed(ClassSet::STRUCTURE | ClassSet::CONTENT | ClassSet::METADATA),
        ] {
            assert_eq!(read(&event.to_string()), Ok(event));
        }
        for token in [
            "metadata_changed+content_changed",
            "content_changed+content_changed",
            "",
            "content",
            "renamed+content_changed",
        ] {
            assert!(read(token).is_err(), "{token:?} admitted");
        }
    }
}
