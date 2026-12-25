//! What a slot's watch holds of its object, and what a drain makes of the notes it raised: each
//! backend reads its kernel's flags, and both judge them here.

use crate::bind::{self, WatchKind};
use slotmap::SecondaryMap;
use specter_core::{ClassSet, EntryStat, FsIdentity, ResourceId, Stamp};
use std::fs::Metadata;
use std::io;
use std::mem;
use std::ops::{BitOr, BitOrAssign};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::Arc;

/// What a slot's watch holds of the object it is on. A file's stat is written where the watch is
/// placed and by a drain's judgement, never by a re-ask: a note queued before the re-ask is judged
/// against what was seen before it.
#[derive(Debug)]
pub(crate) struct WatchedObject {
    /// The name the watch was put on.
    path: Arc<Path>,
    id: FsIdentity,
    /// The classes the slot's watch is registered for: the only ones its notes are reported as.
    events: ClassSet,
    kind: ObjectKind,
}

/// What a watch is on: a regular file, as the drains last saw it, or a directory.
#[derive(Debug)]
enum ObjectKind {
    File(FileStat),
    Dir,
}

impl WatchedObject {
    /// What a watch put on `path`, registered for `events`, holds of the object `stat` describes,
    /// read from `metadata`.
    pub(crate) fn new(
        path: Arc<Path>, stat: EntryStat, metadata: &Metadata, events: ClassSet,
    ) -> Self {
        let kind = match stat {
            EntryStat::File { .. } => ObjectKind::File(FileStat::from_metadata(metadata)),
            EntryStat::Dir(_) => ObjectKind::Dir,
        };
        Self { path, id: stat.fs_id(), events, kind }
    }

    pub(crate) const fn id(&self) -> FsIdentity {
        self.id
    }

    pub(crate) const fn watch_kind(&self) -> WatchKind {
        match self.kind {
            ObjectKind::File(_) => WatchKind::File,
            ObjectKind::Dir => WatchKind::Dir,
        }
    }

    /// Asked by kqueue's bind alone: what an inotify descriptor hears is its own to say, whatever a
    /// slot is registered for.
    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    pub(crate) const fn events(&self) -> ClassSet {
        self.events
    }

    /// The slot's watch is registered for `events` from now.
    pub(crate) const fn set_events(&mut self, events: ClassSet) {
        self.events = events;
    }

    /// The stat of the watch's name where it still holds the watched object: one look. None, too,
    /// where it holds a file whose last link went since it was last seen, and the name is going:
    /// Linux raises an unlink's record before the name goes (`fs/namei.c vfs_unlink`), so a look
    /// can fall between the two. A file that has another link reads as at its name there, and its
    /// going is the next read's to find.
    pub(crate) fn named(&self) -> io::Result<Option<Metadata>> {
        let metadata = bind::named(&self.path, self.id)?;
        Ok(metadata.filter(|metadata| match &self.kind {
            ObjectKind::File(seen) => !seen.is_unlinked(metadata.nlink()),
            ObjectKind::Dir => true,
        }))
    }

    /// The classes `notes`, a drain's notes for this watch, stand for — of those its slot is
    /// registered for.
    ///
    /// A directory's are its listing's. A file's are judged against `look`, the drain's one stat of
    /// it, which becomes the held one: a write is content and a link metadata; a moved size or mtime
    /// is content whatever note took the stat, so a truncation that lands before a link note's stat
    /// is told by that note, and its own note then finds nothing moved; an attribute note is metadata
    /// where anything moved, and a write, which moves the status change time, is not. A file the
    /// drain could not stat is judged as though everything moved, and its held stat stands.
    pub(crate) fn classes(
        &mut self, notes: NoteSet, look: impl FnOnce() -> Option<Metadata>,
    ) -> ClassSet {
        self.judge(notes, || look().map(|metadata| FileStat::from_metadata(&metadata)))
    }

    fn judge(&mut self, notes: NoteSet, look: impl FnOnce() -> Option<FileStat>) -> ClassSet {
        let classes = match &mut self.kind {
            ObjectKind::Dir if notes.intersects(NoteSet::WRITE | NoteSet::LINK) => {
                ClassSet::STRUCTURE
            }
            ObjectKind::Dir => ClassSet::EMPTY,
            ObjectKind::File(seen) => {
                let moved = look().map_or(StatChange::Content, |new| seen.renew(new));
                let mut classes = ClassSet::EMPTY;
                if notes.intersects(NoteSet::WRITE) || moved == StatChange::Content {
                    classes |= ClassSet::CONTENT;
                }
                if notes.intersects(NoteSet::LINK)
                    || (notes.intersects(NoteSet::ATTRIBUTE) && moved != StatChange::Nothing)
                {
                    classes |= ClassSet::METADATA;
                }
                classes
            }
        };
        classes & self.events
    }
}

/// What one stat says of a regular file but its access time. Its mode, owner and link count are held
/// beside the status change time, which a coarse clock can leave unmoved by a chmod.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
struct FileStat {
    stamp: Stamp,
    ctime: (i64, i64),
    mode: u32,
    owner: (u32, u32),
    links: u64,
}

/// What moved between two stats of a file.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum StatChange {
    Nothing,
    /// Something, the size and the mtime unmoved.
    Attributes,
    /// The size or the mtime: what a change to the file's bytes moves.
    Content,
}

impl FileStat {
    fn from_metadata(metadata: &Metadata) -> Self {
        Self {
            stamp: Stamp::from_metadata(metadata),
            ctime: (metadata.ctime(), metadata.ctime_nsec()),
            mode: metadata.mode(),
            owner: (metadata.uid(), metadata.gid()),
            links: metadata.nlink(),
        }
    }

    /// Whether a file so seen has no link left, `links` being its count now: a volume that counts
    /// none counts none of a file that stands.
    const fn is_unlinked(&self, links: u64) -> bool {
        self.links != 0 && links == 0
    }

    /// What moved since `self`, which becomes `new`.
    fn renew(&mut self, new: Self) -> StatChange {
        let old = mem::replace(self, new);
        if old.stamp != new.stamp {
            StatChange::Content
        } else if old != new {
            StatChange::Attributes
        } else {
            StatChange::Nothing
        }
    }
}

/// What a drain's notes for one watch said outright, each backend's flags read into it: the object's
/// data written — a file's bytes, a directory's listing —, an attribute of it changed, a link to it
/// made or let go.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct NoteSet(u8);

impl NoteSet {
    pub(crate) const WRITE: Self = Self(1);
    pub(crate) const ATTRIBUTE: Self = Self(1 << 1);
    pub(crate) const LINK: Self = Self(1 << 2);

    const fn intersects(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }
}

impl BitOr for NoteSet {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for NoteSet {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

/// Each slot's notes since a drain last took them, gathered into one set of flags a slot, the slots
/// in the order they were first named: a drain judges a slot's notes whole, so a watch is judged
/// once, against one stat, however many notes it raised.
#[derive(Debug, Default)]
pub(crate) struct Notes {
    gathered: Vec<(ResourceId, u32)>,
    /// Where each slot stands in `gathered`. An index is read only where `gathered` holds its slot
    /// there, so one left from an earlier drain needs no clearing.
    at: SecondaryMap<ResourceId, usize>,
}

impl Notes {
    /// `id`'s watch raised a note carrying `flags`.
    pub(crate) fn gather(&mut self, id: ResourceId, flags: u32) {
        if let Some(gathered) = self.flags_mut(id) {
            *gathered |= flags;
        } else {
            self.at.insert(id, self.gathered.len());
            self.gathered.push((id, flags));
        }
    }

    /// `id`'s notes so far say nothing: the watch that raised them went. The slot keeps its place,
    /// for a note its next watch raises. Asked by inotify alone: a kqueue note is judged by the drain
    /// that read it, before any watch can go.
    #[cfg(target_os = "linux")]
    pub(crate) fn forget(&mut self, id: ResourceId) {
        if let Some(gathered) = self.flags_mut(id) {
            *gathered = 0;
        }
    }

    /// Each slot's flags, in the order the slots were first named, but a slot's whose notes say
    /// nothing. They are handed out whole, nothing left gathered, so a slot can be let go of as its
    /// notes are judged.
    pub(crate) fn take(&mut self) -> impl Iterator<Item = (ResourceId, u32)> + use<> {
        mem::take(&mut self.gathered).into_iter().filter(|&(_, flags)| flags != 0)
    }

    /// The flags gathered for `id`, where `gathered` holds it.
    fn flags_mut(&mut self, id: ResourceId) -> Option<&mut u32> {
        let &index = self.at.get(id)?;
        match self.gathered.get_mut(index)? {
            (owner, flags) if *owner == id => Some(flags),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{FileStat, NoteSet, Notes, ObjectKind, WatchedObject};
    use specter_core::testkit::key;
    use specter_core::{ClassSet, FsIdentity, Stamp};
    use std::path::Path;
    use std::sync::Arc;
    use std::time::{Duration, SystemTime};

    const CONTENT: ClassSet = ClassSet::CONTENT;
    const METADATA: ClassSet = ClassSet::METADATA;

    fn seen() -> FileStat {
        let stamp = Stamp::synthetic(4, SystemTime::UNIX_EPOCH + Duration::from_secs(10));
        FileStat { stamp, ctime: (10, 0), mode: 0o100_644, owner: (501, 20), links: 1 }
    }

    fn held(events: ClassSet, kind: ObjectKind) -> WatchedObject {
        WatchedObject {
            path: Arc::from(Path::new("/w")),
            id: FsIdentity::synthetic(1, 1),
            events,
            kind,
        }
    }

    fn file(events: ClassSet) -> WatchedObject {
        held(events, ObjectKind::File(seen()))
    }

    /// What a drain's notes for a file stand for, by what they said and what the drain's stat shows
    /// moved: a write is content whatever moved, and its status change time is no metadata; an
    /// attribute note is content where the size or the mtime moved, metadata where anything did,
    /// and nothing where nothing did; a link is metadata.
    #[test]
    fn a_files_notes_are_judged_by_what_they_said_and_what_moved() {
        let held = seen();
        let ctime = FileStat { ctime: (11, 0), ..held };
        let size = FileStat { stamp: Stamp::synthetic(0, held.stamp.mtime()), ..ctime };
        let mtime = FileStat {
            stamp: Stamp::synthetic(held.stamp.size(), SystemTime::UNIX_EPOCH),
            ..ctime
        };
        let mode = FileStat { mode: 0o100_600, ..ctime };
        let owner = FileStat { owner: (0, 0), ..ctime };
        let links = FileStat { links: 2, ..ctime };
        let rows = [
            (NoteSet::WRITE, held, CONTENT),
            (NoteSet::WRITE, ctime, CONTENT),
            (NoteSet::WRITE | NoteSet::ATTRIBUTE, size, CONTENT | METADATA),
            (NoteSet::ATTRIBUTE, size, CONTENT | METADATA),
            (NoteSet::ATTRIBUTE, mtime, CONTENT | METADATA),
            (NoteSet::ATTRIBUTE, mode, METADATA),
            (NoteSet::ATTRIBUTE, owner, METADATA),
            (NoteSet::ATTRIBUTE, ctime, METADATA),
            (NoteSet::ATTRIBUTE, links, METADATA),
            (NoteSet::ATTRIBUTE, held, ClassSet::EMPTY),
            (NoteSet::LINK, links, METADATA),
            (NoteSet::LINK, held, METADATA),
        ];
        for (index, (notes, now, classes)) in rows.into_iter().enumerate() {
            let judged = file(CONTENT | METADATA).judge(notes, || Some(now));
            assert_eq!(judged, classes, "row {index}: {notes:?}");
        }
    }

    /// A moved size is content whatever note took the stat: a truncation that lands before a link
    /// note's stat is told by that note, and its own note, judged against that stat, finds nothing.
    #[test]
    fn a_truncation_before_a_link_notes_stat_is_told_by_that_note() {
        let mut held = file(CONTENT);
        let truncated =
            FileStat { stamp: Stamp::synthetic(0, seen().stamp.mtime()), links: 2, ..seen() };
        assert_eq!(held.judge(NoteSet::LINK, || Some(truncated)), CONTENT);
        assert_eq!(held.judge(NoteSet::ATTRIBUTE, || Some(truncated)), ClassSet::EMPTY);
    }

    /// A slot reports only the classes it is registered for: a chmod is nothing to a content watch,
    /// a write nothing to a metadata one.
    #[test]
    fn a_slot_reports_only_what_it_is_registered_for() {
        let chmod = FileStat { mode: 0o100_600, ctime: (11, 0), ..seen() };
        assert_eq!(file(CONTENT).judge(NoteSet::ATTRIBUTE, || Some(chmod)), ClassSet::EMPTY);
        assert_eq!(file(METADATA).judge(NoteSet::WRITE, || Some(seen())), ClassSet::EMPTY);
    }

    /// A file the drain could not stat is judged as though everything moved, and its held stat
    /// stands: the stat the next drain takes is judged against the one before the failure.
    #[test]
    fn a_file_the_drain_could_not_stat_is_judged_as_though_everything_moved() {
        let mut held = file(CONTENT | METADATA);
        assert_eq!(held.judge(NoteSet::ATTRIBUTE, || None), CONTENT | METADATA);
        assert_eq!(held.judge(NoteSet::WRITE, || None), CONTENT);
        assert_eq!(
            held.judge(NoteSet::ATTRIBUTE, || Some(seen())),
            ClassSet::EMPTY,
            "held stat stood"
        );
    }

    /// A file seen with a link and counted none has lost its last, and one with a link left has not;
    /// nor has one on a volume that counted none from the first.
    #[test]
    fn a_file_is_unlinked_as_its_count_falls_to_none() {
        let seen = |links| FileStat { links, ..seen() };
        assert!(seen(1).is_unlinked(0));
        assert!(!seen(2).is_unlinked(1));
        assert!(!seen(0).is_unlinked(0));
    }

    /// A directory's notes are its listing's, and it is never stat'ed: a write or a link is
    /// structure, and an attribute note nothing.
    #[test]
    fn a_directorys_notes_are_its_listings() {
        let mut held = held(ClassSet::STRUCTURE, ObjectKind::Dir);
        let unread = || -> Option<FileStat> { panic!("a directory is stat'ed") };
        assert_eq!(held.judge(NoteSet::WRITE, unread), ClassSet::STRUCTURE);
        assert_eq!(held.judge(NoteSet::LINK, unread), ClassSet::STRUCTURE);
        assert_eq!(held.judge(NoteSet::ATTRIBUTE, unread), ClassSet::EMPTY);
    }

    /// A drain's notes are gathered one set of flags a slot, the slots in the order they were first
    /// named; a slot named again in the next drain is gathered afresh.
    #[test]
    fn notes_are_gathered_a_slot_at_a_time_in_the_order_first_named() {
        let [a, b] = [key(1), key(2)];
        let mut notes = Notes::default();
        notes.gather(b, 1);
        notes.gather(a, 2);
        notes.gather(b, 4);
        assert_eq!(notes.take().collect::<Vec<_>>(), [(b, 5), (a, 2)]);
        notes.gather(a, 8);
        assert_eq!(notes.take().collect::<Vec<_>>(), [(a, 8)]);
    }
}
