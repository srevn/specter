//! What a slot's watch holds of its object, and what a drain makes of the notes it raised: each
//! backend reads its kernel's flags, and both judge them here.

use crate::bind::{self, Kind};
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
pub(crate) struct Held {
    /// The name the watch was put on.
    path: Arc<Path>,
    id: FsIdentity,
    /// The classes the slot's watch is registered for: the only ones its notes are reported as.
    events: ClassSet,
    on: On,
}

/// What a watch is on: a regular file, as the drains last saw it, or a directory.
#[derive(Debug)]
enum On {
    File(Seen),
    Dir,
}

impl Held {
    /// What a watch put on `path`, registered for `events`, holds of the object `stat` describes,
    /// read from `meta`.
    pub(crate) fn new(path: Arc<Path>, stat: EntryStat, meta: &Metadata, events: ClassSet) -> Self {
        let on = match stat {
            EntryStat::File { .. } => On::File(Seen::of(meta)),
            EntryStat::Dir(_) => On::Dir,
        };
        Self { path, id: stat.fs_id(), events, on }
    }

    /// Asked by kqueue's bind alone: inotify's kernel tells a bind whose watch an inode holds.
    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    pub(crate) const fn id(&self) -> FsIdentity {
        self.id
    }

    pub(crate) const fn kind(&self) -> Kind {
        match self.on {
            On::File(_) => Kind::File,
            On::Dir => Kind::Dir,
        }
    }

    pub(crate) const fn events(&self) -> ClassSet {
        self.events
    }

    /// The slot's watch is registered for `events` from now.
    pub(crate) const fn set_events(&mut self, events: ClassSet) {
        self.events = events;
    }

    /// The stat of the watch's name where it still holds the watched object: one look.
    pub(crate) fn named(&self) -> io::Result<Option<Metadata>> {
        bind::named(&self.path, self.id)
    }

    /// The classes a drain's notes for this watch, saying `said`, stand for — of those its slot is
    /// registered for.
    ///
    /// A directory's are its listing's. A file's are judged against `look`, the drain's one stat of
    /// it, which becomes the held one: a write is content and a link metadata; a moved size or mtime
    /// is content whatever note took the stat, so a truncation that lands before a link note's stat
    /// is told by that note, and its own note then finds nothing moved; an attribute note is metadata
    /// where anything moved, and a write, which moves the status change time, is not. A file the
    /// drain could not stat is judged as though everything moved, and its held stat stands.
    pub(crate) fn classes(
        &mut self, said: Said, look: impl FnOnce() -> Option<Metadata>,
    ) -> ClassSet {
        self.judge(said, || look().map(|meta| Seen::of(&meta)))
    }

    fn judge(&mut self, said: Said, look: impl FnOnce() -> Option<Seen>) -> ClassSet {
        let classes = match &mut self.on {
            On::Dir if said.intersects(Said::WRITE | Said::LINK) => ClassSet::STRUCTURE,
            On::Dir => ClassSet::EMPTY,
            On::File(seen) => {
                let moved = look().map_or(Moved::Content, |now| seen.renew(now));
                let mut classes = ClassSet::EMPTY;
                if said.intersects(Said::WRITE) || moved == Moved::Content {
                    classes |= ClassSet::CONTENT;
                }
                if said.intersects(Said::LINK)
                    || (said.intersects(Said::ATTRIBUTE) && moved != Moved::Nothing)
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
struct Seen {
    stamp: Stamp,
    ctime: (i64, i64),
    mode: u32,
    owner: (u32, u32),
    links: u64,
}

/// What moved between two stats of a file.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum Moved {
    Nothing,
    /// Something, the size and the mtime unmoved.
    Attributes,
    /// The size or the mtime: what a change to the file's bytes moves.
    Content,
}

impl Seen {
    fn of(meta: &Metadata) -> Self {
        Self {
            stamp: Stamp::from_metadata(meta),
            ctime: (meta.ctime(), meta.ctime_nsec()),
            mode: meta.mode(),
            owner: (meta.uid(), meta.gid()),
            links: meta.nlink(),
        }
    }

    /// What moved since `self`, which becomes `now`.
    fn renew(&mut self, now: Self) -> Moved {
        let was = mem::replace(self, now);
        if was.stamp != now.stamp {
            Moved::Content
        } else if was != now {
            Moved::Attributes
        } else {
            Moved::Nothing
        }
    }
}

/// What a drain's notes for one watch said outright, each backend's flags read into it: the object's
/// data written — a file's bytes, a directory's listing —, an attribute of it changed, a link to it
/// made or let go.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct Said(u8);

impl Said {
    pub(crate) const WRITE: Self = Self(1);
    pub(crate) const ATTRIBUTE: Self = Self(1 << 1);
    pub(crate) const LINK: Self = Self(1 << 2);

    const fn intersects(self, words: Self) -> bool {
        self.0 & words.0 != 0
    }
}

impl BitOr for Said {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for Said {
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
    /// `r`'s watch raised a note carrying `flags`.
    pub(crate) fn gather(&mut self, r: ResourceId, flags: u32) {
        if let Some(gathered) = self.flags_mut(r) {
            *gathered |= flags;
        } else {
            self.at.insert(r, self.gathered.len());
            self.gathered.push((r, flags));
        }
    }

    /// `r`'s notes so far say nothing: the watch that raised them went. The slot keeps its place,
    /// for a note its next watch raises. Asked by inotify alone: a kqueue note is judged by the drain
    /// that read it, before any watch can go.
    #[cfg(target_os = "linux")]
    pub(crate) fn forget(&mut self, r: ResourceId) {
        if let Some(gathered) = self.flags_mut(r) {
            *gathered = 0;
        }
    }

    /// Each slot's flags, in the order the slots were first named, but a slot's whose notes say
    /// nothing; nothing is left gathered.
    pub(crate) fn take(&mut self) -> impl Iterator<Item = (ResourceId, u32)> + '_ {
        self.gathered.drain(..).filter(|&(_, flags)| flags != 0)
    }

    /// The flags gathered for `r`, where `gathered` holds it.
    fn flags_mut(&mut self, r: ResourceId) -> Option<&mut u32> {
        let &i = self.at.get(r)?;
        match self.gathered.get_mut(i)? {
            (slot, flags) if *slot == r => Some(flags),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Held, Notes, On, Said, Seen};
    use slotmap::SlotMap;
    use specter_core::{ClassSet, FsIdentity, ResourceId, Stamp};
    use std::path::Path;
    use std::sync::Arc;
    use std::time::{Duration, SystemTime};

    const CONTENT: ClassSet = ClassSet::CONTENT;
    const METADATA: ClassSet = ClassSet::METADATA;

    fn seen() -> Seen {
        let stamp = Stamp::synthetic(4, SystemTime::UNIX_EPOCH + Duration::from_secs(10));
        Seen { stamp, ctime: (10, 0), mode: 0o100_644, owner: (501, 20), links: 1 }
    }

    fn held(events: ClassSet, on: On) -> Held {
        Held { path: Arc::from(Path::new("/w")), id: FsIdentity::synthetic(1, 1), events, on }
    }

    fn file(events: ClassSet) -> Held {
        held(events, On::File(seen()))
    }

    /// What a drain's notes for a file stand for, by what they said and what the drain's stat shows
    /// moved: a write is content whatever moved, and its status change time is no metadata; an
    /// attribute note is content where the size or the mtime moved, metadata where anything did,
    /// and nothing where nothing did; a link is metadata.
    #[test]
    fn a_files_notes_are_judged_by_what_they_said_and_what_moved() {
        let held = seen();
        let ctime = Seen { ctime: (11, 0), ..held };
        let size = Seen { stamp: Stamp::synthetic(0, held.stamp.mtime()), ..ctime };
        let mtime =
            Seen { stamp: Stamp::synthetic(held.stamp.size(), SystemTime::UNIX_EPOCH), ..ctime };
        let mode = Seen { mode: 0o100_600, ..ctime };
        let owner = Seen { owner: (0, 0), ..ctime };
        let links = Seen { links: 2, ..ctime };
        let rows = [
            (Said::WRITE, held, CONTENT),
            (Said::WRITE, ctime, CONTENT),
            (Said::WRITE | Said::ATTRIBUTE, size, CONTENT | METADATA),
            (Said::ATTRIBUTE, size, CONTENT | METADATA),
            (Said::ATTRIBUTE, mtime, CONTENT | METADATA),
            (Said::ATTRIBUTE, mode, METADATA),
            (Said::ATTRIBUTE, owner, METADATA),
            (Said::ATTRIBUTE, ctime, METADATA),
            (Said::ATTRIBUTE, links, METADATA),
            (Said::ATTRIBUTE, held, ClassSet::EMPTY),
            (Said::LINK, links, METADATA),
            (Said::LINK, held, METADATA),
        ];
        for (i, (said, now, classes)) in rows.into_iter().enumerate() {
            let judged = file(CONTENT | METADATA).judge(said, || Some(now));
            assert_eq!(judged, classes, "row {i}: {said:?}");
        }
    }

    /// A moved size is content whatever note took the stat: a truncation that lands before a link
    /// note's stat is told by that note, and its own note, judged against that stat, finds nothing.
    #[test]
    fn a_truncation_before_a_link_notes_stat_is_told_by_that_note() {
        let mut held = file(CONTENT);
        let truncated =
            Seen { stamp: Stamp::synthetic(0, seen().stamp.mtime()), links: 2, ..seen() };
        assert_eq!(held.judge(Said::LINK, || Some(truncated)), CONTENT);
        assert_eq!(held.judge(Said::ATTRIBUTE, || Some(truncated)), ClassSet::EMPTY);
    }

    /// A slot reports only the classes it is registered for: a chmod is nothing to a content watch,
    /// a write nothing to a metadata one.
    #[test]
    fn a_slot_reports_only_what_it_is_registered_for() {
        let chmod = Seen { mode: 0o100_600, ctime: (11, 0), ..seen() };
        assert_eq!(file(CONTENT).judge(Said::ATTRIBUTE, || Some(chmod)), ClassSet::EMPTY);
        assert_eq!(file(METADATA).judge(Said::WRITE, || Some(seen())), ClassSet::EMPTY);
    }

    /// A file the drain could not stat is judged as though everything moved, and its held stat
    /// stands: the stat the next drain takes is judged against the one before the failure.
    #[test]
    fn a_file_the_drain_could_not_stat_is_judged_as_though_everything_moved() {
        let mut held = file(CONTENT | METADATA);
        assert_eq!(held.judge(Said::ATTRIBUTE, || None), CONTENT | METADATA);
        assert_eq!(held.judge(Said::WRITE, || None), CONTENT);
        assert_eq!(
            held.judge(Said::ATTRIBUTE, || Some(seen())),
            ClassSet::EMPTY,
            "held stat stood"
        );
    }

    /// A directory's notes are its listing's, and it is never stat'ed: a write or a link is
    /// structure, and an attribute note nothing.
    #[test]
    fn a_directorys_notes_are_its_listings() {
        let mut held = held(ClassSet::STRUCTURE, On::Dir);
        let unread = || -> Option<Seen> { panic!("a directory is stat'ed") };
        assert_eq!(held.judge(Said::WRITE, unread), ClassSet::STRUCTURE);
        assert_eq!(held.judge(Said::LINK, unread), ClassSet::STRUCTURE);
        assert_eq!(held.judge(Said::ATTRIBUTE, unread), ClassSet::EMPTY);
    }

    /// A drain's notes are gathered one set of flags a slot, the slots in the order they were first
    /// named; a slot named again in the next drain is gathered afresh.
    #[test]
    fn notes_are_gathered_a_slot_at_a_time_in_the_order_first_named() {
        let mut slots = SlotMap::<ResourceId, ()>::with_key();
        let [a, b] = [slots.insert(()), slots.insert(())];
        let mut notes = Notes::default();
        notes.gather(b, 1);
        notes.gather(a, 2);
        notes.gather(b, 4);
        assert_eq!(notes.take().collect::<Vec<_>>(), [(b, 5), (a, 2)]);
        notes.gather(a, 8);
        assert_eq!(notes.take().collect::<Vec<_>>(), [(a, 8)]);
    }
}
