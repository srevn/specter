//! What a watcher is asked and what it says: a slot's watch put on a name for the classes of change
//! it hears or let go, what it found there, and what a watch says of its object.

use crate::ids::ResourceId;
use crate::snapshot::EntryStat;
use serde::de::{self, Error as _, SeqAccess, Unexpected, Visitor};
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
/// The set is backed by a `u8` bitmask — `bits()` is the canonical representation a Profile's
/// identity folds (two watches differing only on classes fork separate Profiles).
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

    /// Default for [`crate::EffectScope::SubtreeRoot`] — STRUCTURE | CONTENT. CONTENT implies
    /// per-file FDs, so in-place edits surface as events instead of going unseen until the next
    /// probe.
    pub const DEFAULT_SUBTREE_ROOT: Self = Self(0b011);

    /// Default for [`crate::EffectScope::PerStableFile`]: a file's attributes are part of its state,
    /// and its directory's STRUCTURE is what hears it arrive.
    pub const DEFAULT_PER_FILE: Self = Self(Self::DEFAULT_SUBTREE_ROOT.0 | Self::METADATA.0);

    /// The classes a subtree's proof object holds: its entries' coming and going (`structure`) and
    /// their files' bytes (`content`) — what a closing read must hear announced to stand on a watch,
    /// for the shape whose proof is a content hash (`ScanConfig::Subtree`). What a mask lacks of
    /// them it leaves unannounced.
    ///
    /// **Kernel-event-vocabulary assumption.** An in-place write is announced only where the kernel
    /// surfaces it as a `content` event (`NOTE_WRITE` / `NOTE_EXTEND` on kqueue, `IN_MODIFY` /
    /// `IN_CLOSE_WRITE` on inotify). A store through a shared mapping raises none of its own. On
    /// kqueue it is told when its pages are written back — at `msync`, or by the pager — which is
    /// also when the file's stamps move (`bsd/vfs/kpi_vfs.c VNOP_PAGEOUT`). On inotify the stamps
    /// move at the store's write fault (`mm/memory.c fault_dirty_shared_page`, or the file system's
    /// own `page_mkwrite`), and its one record is `IN_CLOSE_WRITE` when the file's last reference
    /// goes (`fs/file_table.c __fput`), which the mapping holds: at the close, at the `munmap` where
    /// the descriptor closed first, at the writer's exit, or when a process it left behind lets go
    /// — so a command's own such write in a file a process it left holds past its exit is told after
    /// the run, and run on. Async-I/O completions and `splice(2)` zero-copy paths may not satisfy
    /// this on every supported platform; what such a writer moves is still found by a read, as a
    /// change nothing announced.
    ///
    /// **A read compares lstat identity, not bytes**: a walk's `leaf_hash` folds `(kind, size, mtime,
    /// fs_id)`, so a same-size in-place write landing inside one mtime-granularity window is
    /// invisible to any walk — an inherent platform limit, not a mask choice.
    pub const SUBTREE_CHANGES: Self = Self(0b011);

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

    /// Canonical bit representation — folded into `config_hash`.
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }

    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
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

    mod class_set {
        use super::super::ClassSet;
        use serde::Deserialize;
        use serde::de::value::{Error, SeqDeserializer};

        #[test]
        fn empty_is_default() {
            assert_eq!(ClassSet::default(), ClassSet::EMPTY);
            assert_eq!(ClassSet::EMPTY.bits(), 0);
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

        #[test]
        fn bits_round_trip_through_or() {
            // Each case pairs a `ClassSet` with an *independently spelled* bitmask. Asserting the
            // exact `u8` (not popcount) catches a bit-position swap in the constants or `BitOr` —
            // an equal-popcount pair such as 0b011 / 0b101 would hide it.
            let cases: [(ClassSet, u8); 8] = [
                (ClassSet::EMPTY, 0b000),
                (ClassSet::STRUCTURE, 0b001),
                (ClassSet::CONTENT, 0b010),
                (ClassSet::METADATA, 0b100),
                (ClassSet::STRUCTURE | ClassSet::CONTENT, 0b011),
                (ClassSet::CONTENT | ClassSet::METADATA, 0b110),
                (ClassSet::STRUCTURE | ClassSet::METADATA, 0b101),
                (ClassSet::STRUCTURE | ClassSet::CONTENT | ClassSet::METADATA, 0b111),
            ];
            for (set, expected) in cases {
                assert_eq!(set.bits(), expected, "{set:?} must encode as {expected:#05b}");
            }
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
