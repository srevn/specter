//! What a watcher is asked and what it says: a slot's watch put on a name or let go, what it found
//! there, and what a watch says of its object.

use crate::ids::ResourceId;
use crate::snapshot::EntryStat;
use crate::sub::ClassSet;
use serde::de::{self, Unexpected, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::path::Path;
use std::sync::Arc;

/// What the engine is lent to place and let go of kernel watches.
pub trait Watcher {
    /// Put `resource`'s watch on what `path` names, registered for `events` — the slot's class union;
    /// `ClassSet::EMPTY` registers the identity floor alone — and answer what it found there.
    fn watch(&mut self, resource: ResourceId, path: &Arc<Path>, events: ClassSet) -> WatchOutcome;

    /// Let go of `resource`'s watch, where it holds one: the watch tells nothing after, whatever it
    /// had raised.
    fn unwatch(&mut self, resource: ResourceId);
}

/// What a watcher found when it put a slot's watch on a name ([`Watcher::watch`]).
///
/// A kept or placed watch's stat is taken once its registration stands: a change to its object after
/// it is the kernel's to report, and one before it shows in the stat.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum WatchOutcome {
    /// The slot's watch already stood on the name's object.
    Kept(EntryStat),
    /// A watch was registered on the name's object, which the name still held once the registration
    /// stood: the slot held none, or one on an object the name no longer holds, which was let go
    /// for it.
    Placed(EntryStat),
    /// The name does not hold the object the bind found there: nothing is at it, or another object
    /// took it before the bind's registration stood. The slot keeps whatever it held.
    Vanished,
    /// The watch could not be put on the name. The slot keeps whatever it held.
    Failed(WatchFailure),
}

/// What a watch's install met, as [`ProbeFailure`](crate::ProbeFailure) says what a read met.
///
/// Absence is no failure: it answers [`WatchOutcome::Vanished`]. The engine routes every class alike;
/// the class and its `errno` are the operator's.
///
/// The `From<io::Error>` translation lives in `specter-sensor` (`WatchFailureExt::from_io`):
/// errno-name matching needs `libc`, which `deny.toml` keeps out of `core`.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WatchFailure {
    /// The daemon lacked a descriptor or a watch: kqueue's `EMFILE` / `ENFILE`, inotify's `ENOSPC`
    /// at `max_user_watches`, `ENOMEM` on both. Nothing is said of the path.
    Pressure { errno: i32 },
    /// The name holds what a watch cannot be put on: a symlink, a special file, an entry the daemon
    /// may not open; on inotify, a second link to an inode another slot watches.
    Unwatchable { errno: i32 },
    /// The watcher's own invariant broke: a path with an embedded NUL, `EBADF` against its own
    /// descriptor.
    Invariant { errno: i32 },
}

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
