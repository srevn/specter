//! What a watcher is asked and what it says: a slot's watch put on a name for the classes of change
//! it hears or let go, a name looked at, what each found there, and what it hands over as it is
//! drained, a watch's word of its object among it.

use crate::ids::ResourceId;
use crate::prober::ProbeFailure;
use crate::snapshot::{EntryKind, EntryStat};
use serde::de::{self, Error as _, SeqAccess, Unexpected, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::path::Path;
use std::sync::Arc;

/// What the engine is lent to place and let go of kernel watches, and to look at a name.
pub trait Watcher {
    /// Put `resource`'s watch on what `path` names, registered for `events` — the slot's class union;
    /// `ClassSet::EMPTY` registers the identity floor alone — and answer what it found there.
    fn watch(&mut self, resource: ResourceId, path: &Arc<Path>, events: ClassSet) -> WatchOutcome;

    /// Let go of `resource`'s watch, where it holds one: the watch tells nothing after, whatever it
    /// had raised.
    fn unwatch(&mut self, resource: ResourceId);

    /// What `path` names, looked at without following or opening it: nothing is registered.
    #[must_use]
    fn look(&mut self, path: &Path) -> LookOutcome;
}

/// What a watcher found at a name it looked at ([`Watcher::look`]).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum LookOutcome {
    /// The name holds an entry of this kind.
    Found(EntryKind),
    /// Nothing is at the name, by the absence every read draws (`ProbeFailureExt::from_io`).
    Vanished,
    /// The path refused the lookup, or the daemon lacked a resource for it.
    Failed(ProbeFailure),
}

/// What a watcher found when it put a slot's watch on a name ([`Watcher::watch`]).
///
/// A kept or placed watch's stat is taken once its registration stands: a change to its object after
/// it is the kernel's to report, and one before it shows in the stat.
///
/// An answer that places no watch takes none away: one the slot held goes on saying what its object
/// does, though the name holds another by now. That object's departure is told by the event it is,
/// which no answer stands for; and until a read finds the name one was renamed to, no other watch
/// hears it.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum WatchOutcome {
    /// The slot's watch already stood on the name's object.
    Kept(EntryStat),
    /// A watch was registered on the name's object, which the name still held once the registration
    /// stood: the slot held none, or one on an object the name no longer holds, which was let go
    /// for it.
    Placed(EntryStat),
    /// The name does not hold the object the bind found there: nothing is at it, or another object
    /// took it before the bind's registration stood.
    Vanished,
    /// The watch could not be put on the name.
    Failed(WatchFailure),
}

/// What a watch's install met, as [`ProbeFailure`] says what a read met.
///
/// Absence is no failure: it answers [`WatchOutcome::Vanished`]. The engine routes every class alike;
/// the class and its `errno` are the operator's.
///
/// The sensor classifies the errno: `core` may not name `libc`.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WatchFailure {
    /// The daemon lacked a descriptor (`EMFILE`, `ENFILE`), a watch (inotify's `ENOSPC` at
    /// `max_user_watches`) or memory (`ENOMEM`). Nothing is said of the path.
    Pressure { errno: i32 },
    /// The name holds what a watch cannot be put on — a symlink, a special file, an entry the daemon
    /// may not open — or the path refused to say what it holds (`EIO`, …).
    Unwatchable { errno: i32 },
    /// The watcher's own invariant broke: `EBADF` against its own descriptor.
    Invariant { errno: i32 },
}

/// What a watcher hands over as it is drained: what a slot's watch said of its object, or that the
/// kernel dropped notes.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum WatcherEvent {
    /// `resource`'s watch said `event`.
    Fs { resource: ResourceId, event: FsEvent },
    /// The kernel dropped notes, of which slots it does not say: a change may be among them, or a
    /// watch's departure, so no view and no watch is vouched for across them. inotify says so
    /// (`IN_Q_OVERFLOW`); kqueue, whose note gathers what fires while it waits, drops none.
    Overflow,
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

    /// Whether it is the last its watch says: a watcher lets a watch go as it tells that the object
    /// was removed, or that its volume went. A removed file is written on by whoever holds it open;
    /// told of still, it would run the command that removed it once more.
    ///
    /// An object renamed away is told of still, until its slot is let go of or its watch placed on
    /// another: no other watch hears it before a read finds its new name. One removed that has
    /// another name is heard there from the read that finds it, as an entry just made is.
    #[must_use]
    pub const fn ends_watch(self) -> bool {
        matches!(self, Self::Gone(Departure::Removed | Departure::Revoked))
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

/// User-facing event-class set on a watch — the surface of the event filtering primitive.
///
/// A class set names *what kinds of change* a watch cares about, in backend-agnostic vocabulary.
/// The kqueue translator (sensor side) is the only place that maps the set onto `NOTE_*` fflags;
/// inotify gets a sibling translator. Engine and core never see backend bits.
///
/// Three classes:
/// - **STRUCTURE** — directory entries added / removed / renamed (Dir-only).
/// - **CONTENT**   — a file's bytes written or truncated, or its modification time set by hand,
///   *or* file identity changed (delete / rename / revoke). File-only.
/// - **METADATA**  — a file's attributes changed: permissions, owner, extended attributes, link
///   count. File-only: a directory's own attributes fold into no proof object, so no directory watch
///   registers them.
///
/// A mask is told as its classes' words, in [`Self::WORDS`]' order (`["structure", "content"]`),
/// and is read back from that list alone: each class once, in that order.
#[derive(Copy, Clone, Default, Eq, PartialEq, Ord, PartialOrd)]
pub struct ClassSet(u8);

impl ClassSet {
    pub const EMPTY: Self = Self(0);
    pub const STRUCTURE: Self = Self(1 << 0);
    pub const CONTENT: Self = Self(1 << 1);
    pub const METADATA: Self = Self(1 << 2);

    /// Each class beside the word it is told by, in the order a set of several lists them.
    pub const WORDS: [(Self, &'static str); 3] =
        [(Self::STRUCTURE, "structure"), (Self::CONTENT, "content"), (Self::METADATA, "metadata")];

    /// Default for [`crate::EffectScope::SubtreeRoot`]: `content` puts a watch on each file, so an
    /// in-place write is heard rather than left for the next read.
    pub const DEFAULT_SUBTREE_ROOT: Self = Self(Self::STRUCTURE.0 | Self::CONTENT.0);

    /// Default for [`crate::EffectScope::PerStableFile`]: a file's attributes are part of its state,
    /// and its directory's STRUCTURE is what hears it arrive.
    pub const DEFAULT_PER_FILE: Self = Self(Self::DEFAULT_SUBTREE_ROOT.0 | Self::METADATA.0);

    /// The classes a subtree's proof object holds: its entries' coming and going (`structure`) and
    /// their files' bytes (`content`) — what a closing read must hear announced to stand on a watch,
    /// for the shape whose proof is a content hash (`ScanConfig::Subtree`). What a mask lacks of
    /// them it leaves unannounced.
    ///
    /// A change is announced only where the kernel raises an event for it. What a kernel changes
    /// with none — a store through a shared mapping, on some volumes — is found by the next read
    /// that covers it, as a change nothing announced.
    ///
    /// **A read compares lstat identity, not bytes**: a walk's
    /// [`leaf_hash`](crate::LeafEntry::leaf_hash) folds `(kind, size, mtime, fs_id)`, so a same-size
    /// in-place write landing inside one mtime-granularity window is invisible to any walk — an
    /// inherent platform limit, not a mask choice.
    pub const SUBTREE_CHANGES: Self = Self(Self::STRUCTURE.0 | Self::CONTENT.0);

    /// The classes a match set's proof object holds: its members' coming and going at chain positions
    /// (`structure`), for the shape whose proof is a match set (`ScanConfig::MatchChain`). A matched
    /// file's bytes are no part of it.
    pub const MEMBERSHIP_CHANGES: Self = Self::STRUCTURE;

    /// True iff every bit in `other` is set in `self` AND `other` is non-empty.
    ///
    /// The `other.0 != 0` clause sidesteps the `bitflags`-crate footgun where `contains(EMPTY) ==
    /// true` for every set: at every call site the question being asked is "do we hold this
    /// *specific*, non-empty class?", and reporting "yes" for `EMPTY` would silently green-light a
    /// no-class translator branch.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0 && other.0 != 0
    }

    /// True iff `self` and `other` share at least one bit. `EMPTY` intersects nothing (including
    /// itself).
    #[must_use]
    pub const fn intersects(self, other: Self) -> bool {
        (self.0 & other.0) != 0
    }

    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Its classes, each a set of its own, in [`Self::WORDS`]' order.
    pub fn classes(self) -> impl Iterator<Item = Self> {
        Self::WORDS.into_iter().map(|(class, _)| class).filter(move |&class| self.contains(class))
    }

    /// The words of its classes, in [`Self::WORDS`]' order.
    pub fn words(self) -> impl Iterator<Item = &'static str> {
        Self::WORDS
            .into_iter()
            .filter(move |&(class, _)| self.contains(class))
            .map(|(_, word)| word)
    }

    /// The class `word` names.
    #[must_use]
    pub fn named(word: &str) -> Option<Self> {
        Self::WORDS.into_iter().find(|&(_, known)| known == word).map(|(class, _)| class)
    }
}

impl std::fmt::Debug for ClassSet {
    /// The classes by name, `ClassSet(STRUCTURE | CONTENT)`, or `ClassSet(EMPTY)`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut names = [
            (Self::STRUCTURE, "STRUCTURE"),
            (Self::CONTENT, "CONTENT"),
            (Self::METADATA, "METADATA"),
        ]
        .into_iter()
        .filter(|&(class, _)| self.contains(class))
        .map(|(_, name)| name);
        f.write_str("ClassSet(")?;
        f.write_str(names.next().unwrap_or("EMPTY"))?;
        for name in names {
            write!(f, " | {name}")?;
        }
        f.write_str(")")
    }
}

impl Serialize for ClassSet {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.words())
    }
}

impl<'de> Deserialize<'de> for ClassSet {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ClassSetVisitor;

        impl<'de> Visitor<'de> for ClassSetVisitor {
            type Value = ClassSet;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("event classes, each once and in their order")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut list: A) -> Result<ClassSet, A::Error> {
                // Read against the classes that remain in `WORDS`' order: a repeat, a class out of
                // its order and a word of none each find nothing. A word is read owned: what holds
                // a mask is read back buffered, its strings owned already.
                let mut remaining = ClassSet::WORDS.iter();
                let mut classes = ClassSet::EMPTY;
                while let Some(word) = list.next_element::<String>()? {
                    let &(class, _) = remaining
                        .find(|(_, known)| *known == word)
                        .ok_or_else(|| A::Error::invalid_value(Unexpected::Str(&word), &self))?;
                    classes |= class;
                }
                Ok(classes)
            }
        }

        deserializer.deserialize_seq(ClassSetVisitor)
    }
}

impl std::ops::BitOr for ClassSet {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

impl std::ops::BitOrAssign for ClassSet {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl std::ops::BitAnd for ClassSet {
    type Output = Self;
    fn bitand(self, rhs: Self) -> Self {
        Self(self.0 & rhs.0)
    }
}

impl std::ops::BitAndAssign for ClassSet {
    fn bitand_assign(&mut self, rhs: Self) {
        self.0 &= rhs.0;
    }
}

impl std::ops::Sub for ClassSet {
    type Output = Self;
    /// The classes `self` holds and `rhs` does not.
    fn sub(self, rhs: Self) -> Self {
        Self(self.0 & !rhs.0)
    }
}

#[cfg(test)]
mod tests {
    use super::{ClassSet, Departure, FsEvent};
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

    /// A watch ends as its object is told removed, and as its volume is told gone; one renamed away,
    /// or changed, is told of still.
    #[test]
    fn a_watch_ends_where_nothing_is_left_to_hear() {
        for departure in [Departure::Removed, Departure::Revoked] {
            assert!(FsEvent::Gone(departure).ends_watch(), "{departure:?}");
        }
        assert!(!FsEvent::Gone(Departure::Renamed).ends_watch());
        assert!(!FsEvent::Changed(ClassSet::CONTENT).ends_watch());
    }

    mod class_set {
        use super::super::ClassSet;
        use serde::Deserialize;
        use serde::de::value::{Error, SeqDeserializer};

        #[test]
        fn empty_is_default() {
            assert_eq!(ClassSet::default(), ClassSet::EMPTY);
            assert!(ClassSet::EMPTY.is_empty());
        }

        #[test]
        fn distinct_bit_positions() {
            // All four named values pairwise distinct: each occupies its own bit position (verifies
            // the constants haven't drifted).
            let all = [ClassSet::EMPTY, ClassSet::STRUCTURE, ClassSet::CONTENT, ClassSet::METADATA];
            for (first_index, first) in all.iter().enumerate() {
                for (second_index, second) in all.iter().enumerate() {
                    if first_index != second_index {
                        assert_ne!(first, second, "bit constants must be pairwise distinct");
                    }
                }
            }
        }

        #[test]
        fn or_combines_bits() {
            let set = ClassSet::STRUCTURE | ClassSet::CONTENT;
            assert!(set.intersects(ClassSet::STRUCTURE));
            assert!(set.intersects(ClassSet::CONTENT));
            assert!(!set.intersects(ClassSet::METADATA));
        }

        #[test]
        fn or_assign_combines_in_place() {
            let mut set = ClassSet::STRUCTURE;
            set |= ClassSet::CONTENT;
            assert_eq!(set, ClassSet::STRUCTURE | ClassSet::CONTENT);
        }

        #[test]
        fn and_intersects_bits() {
            let set = ClassSet::STRUCTURE | ClassSet::CONTENT;
            assert_eq!(set & ClassSet::STRUCTURE, ClassSet::STRUCTURE);
            assert_eq!(set & ClassSet::METADATA, ClassSet::EMPTY);
        }

        #[test]
        fn and_assign_intersects_in_place() {
            let mut set = ClassSet::STRUCTURE | ClassSet::CONTENT;
            set &= ClassSet::CONTENT | ClassSet::METADATA;
            assert_eq!(set, ClassSet::CONTENT);
        }

        #[test]
        fn contains_requires_full_membership() {
            let set = ClassSet::STRUCTURE | ClassSet::CONTENT;
            assert!(set.contains(ClassSet::STRUCTURE));
            assert!(set.contains(ClassSet::CONTENT));
            assert!(set.contains(ClassSet::STRUCTURE | ClassSet::CONTENT));
            assert!(!set.contains(ClassSet::METADATA));
            assert!(!set.contains(ClassSet::CONTENT | ClassSet::METADATA));
        }

        /// `contains(EMPTY)` returns `false` — guards against the bitflags footgun where
        /// `contains(EMPTY) == true` for every set.
        #[test]
        fn contains_empty_is_false() {
            assert!(!ClassSet::EMPTY.contains(ClassSet::EMPTY));
            assert!(!ClassSet::STRUCTURE.contains(ClassSet::EMPTY));
            let full = ClassSet::STRUCTURE | ClassSet::CONTENT | ClassSet::METADATA;
            assert!(!full.contains(ClassSet::EMPTY));
        }

        #[test]
        fn intersects_empty_is_false() {
            assert!(!ClassSet::EMPTY.intersects(ClassSet::EMPTY));
            assert!(!ClassSet::EMPTY.intersects(ClassSet::STRUCTURE));
            assert!(!ClassSet::STRUCTURE.intersects(ClassSet::EMPTY));
        }

        #[test]
        fn intersects_overlap_is_true() {
            let set = ClassSet::STRUCTURE | ClassSet::CONTENT;
            assert!(set.intersects(ClassSet::STRUCTURE));
            assert!(set.intersects(ClassSet::STRUCTURE | ClassSet::METADATA));
            assert!(!set.intersects(ClassSet::METADATA));
        }

        /// A set debugs as the names of its classes, the way a log line shows an event's.
        #[test]
        fn a_set_debugs_as_its_classes_by_name() {
            assert_eq!(format!("{:?}", ClassSet::EMPTY), "ClassSet(EMPTY)");
            assert_eq!(format!("{:?}", ClassSet::CONTENT), "ClassSet(CONTENT)");
            let all = ClassSet::STRUCTURE | ClassSet::CONTENT | ClassSet::METADATA;
            assert_eq!(format!("{all:?}"), "ClassSet(STRUCTURE | CONTENT | METADATA)");
        }

        /// A mask reads back from the words it writes, and a list it never writes is refused: the
        /// classes out of their order, one twice, a word of no class, a change's word.
        #[test]
        fn a_mask_off_its_canonical_form_is_refused() {
            let read = |words: &[&str]| -> Result<ClassSet, Error> {
                ClassSet::deserialize(SeqDeserializer::new(words.iter().copied()))
            };
            let all = ClassSet::STRUCTURE | ClassSet::CONTENT | ClassSet::METADATA;
            assert_eq!(read(&all.words().collect::<Vec<_>>()), Ok(all));
            for words in [
                ["content", "structure"].as_slice(),
                &["content", "content"],
                &["contents"],
                &["content_changed"],
            ] {
                assert!(read(words).is_err(), "{words:?} admitted");
            }
        }

        /// Pinned defaults — drift here is a user-facing semantic change.
        #[test]
        fn defaults_pin_expected_classes() {
            assert_eq!(
                ClassSet::DEFAULT_SUBTREE_ROOT,
                ClassSet::STRUCTURE | ClassSet::CONTENT,
                "subtree-root default must include STRUCTURE+CONTENT \
                 (CONTENT drives the per-file FDs that surface in-place edits)"
            );
            assert_eq!(
                ClassSet::DEFAULT_PER_FILE,
                ClassSet::STRUCTURE | ClassSet::CONTENT | ClassSet::METADATA,
                "per-stable-file default must include STRUCTURE+CONTENT+METADATA \
                 (STRUCTURE hears a file arrive)"
            );
        }
    }
}
