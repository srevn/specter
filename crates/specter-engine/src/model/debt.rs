//! What of a view is owed a read: what was said of its entries, the paths a read takes afresh, and
//! what a commit shows that nothing said.

use crate::model::burst::Reach;
use crate::model::snapshot::TreeSnapshot;
use specter_core::{
    ChildEntry, ClassSet, Diff, EntryKind, EntryPath, EntryRef, FsEvent, LeafEntry, LossyPath,
    WindowOrigin, WindowTrigger,
};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::ControlFlow;
use std::path::Path;
use std::sync::Arc;

/// What an event, or a bind's or a walk's finding, says of an entry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum EntryNote {
    /// A directory's entry list moved.
    Listing(Arc<Path>),
    /// A file changed.
    File(Arc<Path>),
    /// An entry left its name: its object was removed or renamed, a bind found another there or none,
    /// or a walk found none at its root.
    Gone(Arc<Path>),
}

impl EntryNote {
    /// What `event` at `path` says. A change that holds `structure` is a listing's, for a directory
    /// registers no other class and a file never that one; any other change is a file's.
    #[must_use]
    pub(crate) const fn new(path: Arc<Path>, event: FsEvent) -> Self {
        match event {
            FsEvent::Changed(classes) if classes.contains(ClassSet::STRUCTURE) => {
                Self::Listing(path)
            }
            FsEvent::Changed(_) => Self::File(path),
            FsEvent::Gone(_) => Self::Gone(path),
        }
    }

    /// The entry it names: the listing that moved, the file that changed, the name that was left.
    #[must_use]
    pub(crate) const fn path(&self) -> &Arc<Path> {
        match self {
            Self::Listing(path) | Self::File(path) | Self::Gone(path) => path,
        }
    }

    /// The chain a walk reads afresh for it: the listing that moved, the file that changed, the
    /// listing that held what left.
    #[must_use]
    pub(super) fn chain(&self) -> Arc<Path> {
        match self {
            Self::Listing(path) | Self::File(path) => Arc::clone(path),
            Self::Gone(path) => listing_of(path),
        }
    }
}

/// The listing that held the entry that left the name `gone`, which a walk reads for it: the name
/// itself holds nothing to read. A departure noted is never an anchor's, which is no entry of its
/// tree, so the name has a parent.
fn listing_of(gone: &Arc<Path>) -> Arc<Path> {
    gone.parent().map_or_else(|| Arc::clone(gone), Arc::from)
}

/// A set of paths in component order: chains a walk must read afresh.
///
/// `Path` orders by component (std's `impl Ord for Path` compares `components()`), so every member
/// shares whatever leading components the first and the last share.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct PathSet(BTreeSet<Arc<Path>>);

impl PathSet {
    /// An empty set. `const` for the burst constructors and the typed post-fire move.
    #[must_use]
    pub(crate) const fn new() -> Self {
        Self(BTreeSet::new())
    }

    /// Add `path`, and say whether it was new: a path named again is held once.
    pub(crate) fn insert(&mut self, path: Arc<Path>) -> bool {
        self.0.insert(path)
    }

    /// Nothing named yet.
    #[must_use]
    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether `path` is held.
    #[must_use]
    pub(crate) fn contains(&self, path: &Path) -> bool {
        self.0.contains(path)
    }

    /// Add every path `other` holds, the two merged in order ([`BTreeSet::append`]): a path added
    /// alone is a search by its components, and ten thousand of them hold an engine step for
    /// milliseconds where a merge walks the two once.
    pub(super) fn union(&mut self, mut other: Self) {
        self.0.append(&mut other.0);
    }

    /// Every path, in component order.
    pub(crate) fn iter(&self) -> impl Iterator<Item = &Arc<Path>> + '_ {
        self.0.iter()
    }
}

impl IntoIterator for PathSet {
    type Item = Arc<Path>;
    type IntoIter = std::collections::btree_set::IntoIter<Arc<Path>>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

impl FromIterator<Arc<Path>> for PathSet {
    fn from_iter<I: IntoIterator<Item = Arc<Path>>>(paths: I) -> Self {
        Self(paths.into_iter().collect())
    }
}

impl From<PathSet> for BTreeSet<Arc<Path>> {
    fn from(set: PathSet) -> Self {
        set.0
    }
}

/// What events and findings said since the last walk was sent, by what was said.
///
/// The three ask for different reads and announce different things ([`reopens`]): a listing that
/// moved and an entry that left its name leave the view short of entries until they are read; a file
/// that changed is known, and its last state is read once, by the closing read.
#[derive(Debug, Default)]
pub(crate) struct EntryNotes {
    /// The directories whose entry list moved.
    pub(crate) listings: PathSet,
    /// The files that changed.
    pub(crate) files: PathSet,
    /// The entries that left their names.
    pub(crate) gone: PathSet,
}

impl EntryNotes {
    /// Note what `note` says, beside what was said before.
    pub(crate) fn note(&mut self, note: EntryNote) {
        match note {
            EntryNote::Listing(path) => self.listings.insert(path),
            EntryNote::File(path) => self.files.insert(path),
            EntryNote::Gone(path) => self.gone.insert(path),
        };
    }

    /// Note all `other` says as well.
    pub(crate) fn union(&mut self, other: Self) {
        self.listings.union(other.listings);
        self.files.union(other.files);
        self.gone.union(other.gone);
    }

    /// Nothing said.
    #[must_use]
    pub(crate) fn is_empty(&self) -> bool {
        self.listings.is_empty() && self.files.is_empty() && self.gone.is_empty()
    }

    /// Whether a look is owed: a listing moved, or an entry left its name.
    #[must_use]
    pub(super) fn owes_look(&self) -> bool {
        !self.listings.is_empty() || !self.gone.is_empty()
    }

    /// What a walk of `reach` covers, taken: a look the listings that moved and the entries that
    /// left, a file's last state being the closing read's; a closing read all that was said.
    #[must_use]
    pub(crate) fn take(&mut self, reach: Reach) -> Self {
        match reach {
            Reach::Look => Self {
                listings: std::mem::take(&mut self.listings),
                files: PathSet::new(),
                gone: std::mem::take(&mut self.gone),
            },
            Reach::Close => std::mem::take(self),
        }
    }

    /// The chain a walk reads afresh for each thing said: the listing that moved, the file that
    /// changed, the listing that held what left — its own name holds nothing to read.
    #[must_use]
    pub(crate) fn chains(&self) -> PathSet {
        self.look_chains().chain(self.files.iter().map(Arc::clone)).collect()
    }

    /// The chains of what a look takes ([`Self::take`]): the listings that moved, and those that
    /// held what left.
    pub(super) fn look_chains(&self) -> impl Iterator<Item = Arc<Path>> + '_ {
        self.listings.iter().map(Arc::clone).chain(self.gone.iter().map(listing_of))
    }
}

/// Some paths of a subtree, or the whole of it.
///
/// A burst owes them a read by every closing read, beyond what [`EntryNotes`] holds, each path's
/// chain read afresh; a run that failed them owes them a run, the baseline keeping their state
/// ([`crate::model::PostFireBurst::failed`]), and one that absorbed them owes them a fold, its rebase
/// reading them ([`crate::model::PostFireBurst::absorbed`]).
#[derive(Clone, Debug)]
pub(crate) enum PathScope {
    Paths(PathSet),
    Whole,
}

impl Default for PathScope {
    fn default() -> Self {
        Self::Paths(PathSet::new())
    }
}

impl PathScope {
    /// Add `paths`; the whole subtree holds them already.
    pub(crate) fn extend(&mut self, paths: PathSet) {
        if let Self::Paths(held) = self {
            held.union(paths);
        }
    }

    /// Add all `other` holds.
    pub(super) fn union(&mut self, other: Self) {
        match other {
            Self::Paths(paths) => self.extend(paths),
            Self::Whole => *self = Self::Whole,
        }
    }

    /// Nothing held.
    #[must_use]
    pub(crate) fn is_empty(&self) -> bool {
        matches!(self, Self::Paths(paths) if paths.is_empty())
    }
}

/// How a commit reopens a burst's window, at which entry, and what it leaves owed a read at the
/// close.
#[derive(Debug, Eq, PartialEq)]
pub(crate) struct WindowReopening {
    /// By a surprise where any difference went unannounced; by an event where every one was, and an
    /// entry was seen for the first time. At the first difference of that kind, a renamed entry's
    /// at its new name; at the anchor where the commit was made over no view.
    pub(crate) origin: WindowOrigin,
    /// What the answer showed that no event announced, each owed a read by every later close.
    pub(crate) owed: PathSet,
}

/// What a commit shows that a burst's window reopens for, against what the burst was told and owes.
///
/// `diff` is the commit's, its entries read at `base`, between `prior`, the view there before the
/// commit, and `answer`; `heard` is what the walk was sent for and what was noted while it ran. What
/// was noted while one walk ran is heard by the next walk too, whose answer may already hold what
/// it said: a note is read only against a difference the answer shows, never where nothing differs.
/// `owed` is what the burst owes every later closing read: where it is the whole subtree, the answer
/// leaves nothing more owed, and the sort ends at its first surprise, which nothing after it can
/// move. `None` where every difference is a change an event announced at an entry the view held.
/// `proof` is the classes the shape's proof object holds: a difference in a class it does not hold
/// is none.
///
/// Each difference is sorted by one test, whether something said it:
///
/// | the answer shows | announced by | announced | not |
/// |---|---|---|---|
/// | a known file's size or mtime moved | an event at the file | nothing | a surprise; the file owed |
/// | the same, at a name whose object left | that departure | reopens, by an event | — |
/// | a known entry gone | its own departure, or an event at its directory | nothing | a surprise; the directory owed |
/// | a known entry under another name | its own departure, or an event at each of its two directories | nothing | a surprise; each directory unnamed owed |
/// | a renamed file whose size or mtime moved too | an event at the file, at either name | nothing | a surprise; the file owed at its new name |
/// | an entry for the first time | an event at its directory, or a departure at its own name | reopens, by an event | reopens, by a surprise; the directory owed |
///
/// An entry seen for the first time always reopens the window: an event can say its directory's
/// listing moved, never what the entry held before it was read. An entry under a directory that is
/// itself gone, first seen, or renamed with it under its own name went, came or moved with it, and
/// is that directory's — but for a renamed file's own bytes. A rename into a directory first seen
/// is half that directory's: nothing watched where it arrived, so only its departure is sorted; a
/// rename out of a directory gone is sorted whole, that directory's watch having held until it went.
/// A directory renamed in this diff is heard under its old name, the watch the kernel reports it by
/// until a commit claims the new.
#[must_use]
pub(crate) fn reopens(
    diff: &Diff, base: &Path, prior: &TreeSnapshot, answer: &TreeSnapshot, heard: [&EntryNotes; 2],
    owed: &PathScope, proof: ClassSet,
) -> Option<WindowReopening> {
    let mut sort = Sort::new(diff, base, heard, owed);
    // A break only ends the sort early: what it tallied is the answer either way.
    let _ = sort.check(diff, prior, answer, proof);
    let (by, relative) = sort.reopening?;
    let origin = WindowOrigin { by, path: Some(LossyPath::from(&*relative.under(base))) };
    Some(WindowReopening { origin, owed: sort.owed.into_iter().collect() })
}

/// [`reopens`]' tally over one diff, its entries' relative paths read under `base`.
struct Sort<'a> {
    base: &'a Path,
    /// What was said, each path spelled as the diff's entry at it is ([`keyed`]).
    listings: BTreeSet<&'a str>,
    files: BTreeSet<&'a str>,
    gone: BTreeSet<&'a str>,
    /// The directories the diff deleted, and those it shows for the first time.
    deleted: BTreeSet<&'a str>,
    created: BTreeSet<&'a str>,
    /// The directories the diff renamed, from their new path to their old.
    moved: BTreeMap<&'a str, &'a EntryPath>,
    /// What the burst owes every later closing read.
    owes: &'a PathScope,
    /// By what the window reopens, and the entry of the first difference of that kind.
    reopening: Option<(WindowTrigger, &'a EntryPath)>,
    /// What nothing announced, as found: made a set once, where it is returned, for one path inserted
    /// at a time is a search apiece.
    owed: Vec<Arc<Path>>,
}

impl<'a> Sort<'a> {
    fn new(
        diff: &'a Diff, base: &'a Path, heard: [&'a EntryNotes; 2], owes: &'a PathScope,
    ) -> Self {
        Self {
            base,
            listings: keyed(heard, |named| &named.listings, base),
            files: keyed(heard, |named| &named.files, base),
            gone: keyed(heard, |named| &named.gone, base),
            deleted: dirs(&diff.deleted),
            created: dirs(&diff.created),
            moved: diff
                .renamed
                .iter()
                .filter(|rename| rename.to.kind == EntryKind::Dir)
                .map(|rename| (rename.to.relative.as_str(), &rename.from.relative))
                .collect(),
            owes,
            reopening: None,
            owed: Vec::new(),
        }
    }

    /// Each difference of `diff` in the classes `proof` holds, checked against what was heard, until
    /// a surprise settles the sort ([`Self::reopen_by_surprise`]).
    fn check(
        &mut self, diff: &'a Diff, prior: &TreeSnapshot, answer: &TreeSnapshot, proof: ClassSet,
    ) -> ControlFlow<()> {
        if proof.contains(ClassSet::STRUCTURE) {
            diff.deleted.iter().try_for_each(|entry| self.check_gone(&entry.relative))?;
            diff.created.iter().try_for_each(|entry| self.check_first_seen(&entry.relative))?;
            diff.renamed.iter().try_for_each(|rename| {
                self.check_renamed(&rename.from.relative, &rename.to.relative)
            })?;
        }
        if proof.contains(ClassSet::CONTENT) {
            diff.renamed
                .iter()
                .filter(|rename| {
                    leaf_differs(prior, answer, &rename.from.relative, &rename.to.relative)
                })
                .try_for_each(|rename| {
                    self.check_rewritten(&rename.from.relative, &rename.to.relative)
                })?;
            diff.modified.iter().try_for_each(|entry| self.check_modified(&entry.relative))?;
        }
        ControlFlow::Continue(())
    }

    /// A known entry gone, unless it went with its directory: its own departure, or an event at its
    /// directory, announces it.
    fn check_gone(&mut self, relative: &'a EntryPath) -> ControlFlow<()> {
        if !is_under(relative, &self.deleted)
            && !self.heard_gone(relative)
            && !self.heard_listing(relative.parent())
        {
            return self.reopen_by_surprise(relative, relative.parent_under(self.base));
        }
        ControlFlow::Continue(())
    }

    /// An entry for the first time, unless it came with its directory: an event at its directory,
    /// or a departure at its own name whose object another replaced, announces it.
    fn check_first_seen(&mut self, relative: &'a EntryPath) -> ControlFlow<()> {
        if is_under(relative, &self.created) {
            return ControlFlow::Continue(());
        }
        if self.heard_listing(relative.parent()) || self.heard_gone(relative) {
            self.reopen_by_event(relative);
            ControlFlow::Continue(())
        } else {
            self.reopen_by_surprise(relative, relative.parent_under(self.base))
        }
    }

    /// A known entry under another name, unless it moved with its directory: its own departure
    /// announces it, and otherwise an event at the directory it left and one at the directory it
    /// joined — where that came with it, nothing could have.
    fn check_renamed(&mut self, from: &EntryPath, to: &'a EntryPath) -> ControlFlow<()> {
        if self.is_carried(from, to) || self.heard_gone(from) {
            return ControlFlow::Continue(());
        }
        if !self.heard_listing(from.parent()) {
            self.reopen_by_surprise(to, from.parent_under(self.base))?;
        }
        if !is_under(to, &self.created) && !self.heard_listing(to.parent()) {
            self.reopen_by_surprise(to, to.parent_under(self.base))?;
        }
        ControlFlow::Continue(())
    }

    /// A renamed file whose bytes moved too: an event at the file, at either name, announces it.
    fn check_rewritten(&mut self, from: &EntryPath, to: &'a EntryPath) -> ControlFlow<()> {
        if !self.files.contains(from.as_str()) && !self.files.contains(to.as_str()) {
            return self.reopen_by_surprise(to, to.under(self.base));
        }
        ControlFlow::Continue(())
    }

    /// A known file whose bytes moved: an event at it announces it; a departure at its name says
    /// another object took the number, seen for the first time.
    fn check_modified(&mut self, relative: &'a EntryPath) -> ControlFlow<()> {
        if self.heard_gone(relative) {
            self.reopen_by_event(relative);
        } else if !self.files.contains(relative.as_str()) {
            return self.reopen_by_surprise(relative, relative.under(self.base));
        }
        ControlFlow::Continue(())
    }

    /// Whether the entry renamed `from` → `to` moved with a directory the diff renamed, under its
    /// own name: its new directory is a renamed one whose old path holds `from`.
    fn is_carried(&self, from: &EntryPath, to: &EntryPath) -> bool {
        let (from_parent, from_name) = from.split_name();
        let (to_parent, to_name) = to.split_name();
        from_name == to_name
            && self.moved.get(to_parent).is_some_and(|old| old.as_str() == from_parent)
    }

    /// Whether an event at the directory `dir` (empty: `base`) was heard, under its path or under
    /// its old one.
    fn heard_listing(&self, dir: &str) -> bool {
        self.listings.contains(dir)
            || self.moved.get(dir).is_some_and(|old| self.listings.contains(old.as_str()))
    }

    /// Whether the entry at `relative` was heard to leave its name, under its path or under the old
    /// path of its directory.
    fn heard_gone(&self, relative: &EntryPath) -> bool {
        let (parent, name) = relative.split_name();
        self.gone.contains(relative.as_str())
            || self
                .moved
                .get(parent)
                .is_some_and(|old| self.gone.contains(old.child(name).as_str()))
    }

    /// A difference at `relative` something announced, an entry seen for the first time: the window
    /// reopens by an event, there where nothing reopened it before.
    fn reopen_by_event(&mut self, relative: &'a EntryPath) {
        self.reopening.get_or_insert((WindowTrigger::Event, relative));
    }

    /// A difference at `relative` nothing announced: the window reopens by a surprise, there where
    /// no surprise reopened it before, and `owed` — the path of `relative`, or of the directory that
    /// held it — is owed a read. A burst that owes the whole subtree reads it anyway, so nothing is
    /// owed, and the sort is settled: no difference after a surprise can move it.
    fn reopen_by_surprise(
        &mut self, relative: &'a EntryPath, owed: Cow<'_, Path>,
    ) -> ControlFlow<()> {
        if !matches!(self.reopening, Some((WindowTrigger::Surprise, _))) {
            self.reopening = Some((WindowTrigger::Surprise, relative));
        }
        match self.owes {
            PathScope::Paths(_) => {
                self.owed.push(Arc::from(owed));
                ControlFlow::Continue(())
            }
            PathScope::Whole => ControlFlow::Break(()),
        }
    }
}

/// The paths under `base` in the `set` of each of `heard`, each spelled as a diff's entry at it is
/// ([`EntryPath::as_str`]): its path under `base`, empty at `base` itself. A path outside `base`
/// keys no entry, nor one that is not UTF-8, as every key is.
fn keyed<'a>(
    heard: [&'a EntryNotes; 2], set: fn(&EntryNotes) -> &PathSet, base: &Path,
) -> BTreeSet<&'a str> {
    heard
        .into_iter()
        .flat_map(|named| set(named).iter())
        .filter_map(|path| path.strip_prefix(base).ok()?.to_str())
        .collect()
}

/// The directories among `entries`, by relative path.
fn dirs(entries: &[EntryRef]) -> BTreeSet<&str> {
    entries
        .iter()
        .filter(|entry| entry.kind == EntryKind::Dir)
        .map(|entry| entry.relative.as_str())
        .collect()
}

/// Whether `relative` lies directly in one of `dirs`.
fn is_under(relative: &EntryPath, dirs: &BTreeSet<&str>) -> bool {
    dirs.contains(relative.parent())
}

/// Whether the leaf renamed `from` → `to` moved its size or mtime too, read in the two views.
fn leaf_differs(
    prior: &TreeSnapshot, answer: &TreeSnapshot, from: &EntryPath, to: &EntryPath,
) -> bool {
    match (leaf_at(prior, from), leaf_at(answer, to)) {
        (Some(old), Some(new)) => old.leaf_hash() != new.leaf_hash(),
        _ => false,
    }
}

/// The leaf at `relative` in `view`; a file anchor's view holds no entry beneath it.
fn leaf_at<'v>(view: &'v TreeSnapshot, relative: &EntryPath) -> Option<&'v LeafEntry> {
    match view {
        TreeSnapshot::Dir(listing) => match listing.entry_at(relative)?.1 {
            ChildEntry::Leaf(leaf) => Some(leaf),
            ChildEntry::Dir(_) => None,
        },
        TreeSnapshot::File(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{EntryNote, EntryNotes, PathSet};
    use crate::model::burst::Reach;
    use crate::testkit::held;
    use std::path::Path;
    use std::sync::Arc;

    /// A look takes the listings that moved and the entries that left, and leaves the files, whose
    /// last state is the closing read's; either alone owes it.
    #[test]
    fn a_look_takes_the_listings_and_the_departures() {
        let at = |path: &str| Arc::from(Path::new(path));
        let mut named = EntryNotes::default();
        named.note(EntryNote::Listing(at("/w/d")));
        named.note(EntryNote::File(at("/w/f")));
        let mut gone = EntryNotes::default();
        gone.note(EntryNote::Gone(at("/w/g")));
        assert!(gone.owes_look(), "a departure owes a look");
        named.union(gone);

        let looked = named.take(Reach::Look);

        assert_eq!(held(&looked.listings), [Path::new("/w/d")]);
        assert_eq!(held(&looked.gone), [Path::new("/w/g")]);
        assert!(looked.files.is_empty(), "a file stays the closing read's");
        assert_eq!(held(&named.files), [Path::new("/w/f")]);
        assert!(!named.owes_look(), "no look is owed once one took them");
    }

    /// [`super::reopens`]' table, row by row, over the diffs `diff_dir_pair` makes of two listings
    /// of `/w`.
    mod reopens {
        use super::super::{
            EntryNote, EntryNotes, PathScope, WindowOrigin, WindowReopening, WindowTrigger, reopens,
        };
        use crate::model::snapshot::TreeSnapshot;
        use compact_str::CompactString;
        use specter_core::{
            ChildEntry, ClassSet, DirChild, DirMetadata, DirSnapshot, EntryKind, FsIdentity,
            LeafEntry, diff_dir_pair,
        };
        use std::path::Path;
        use std::sync::Arc;
        use std::time::UNIX_EPOCH;

        /// A file of identity `inode`, `size` bytes long.
        fn file(inode: u64, size: u64) -> ChildEntry {
            ChildEntry::Leaf(LeafEntry::synthetic(
                EntryKind::File,
                size,
                UNIX_EPOCH,
                FsIdentity::synthetic(inode, 0),
            ))
        }

        /// A read directory of identity `inode` listing `children`.
        fn dir(inode: u64, children: &[(&str, ChildEntry)]) -> ChildEntry {
            ChildEntry::Dir(DirChild::Covered(listing(inode, children)))
        }

        fn listing(inode: u64, children: &[(&str, ChildEntry)]) -> Arc<DirSnapshot> {
            Arc::new(DirSnapshot::new(
                DirMetadata::synthetic(UNIX_EPOCH, FsIdentity::synthetic(inode, 0)),
                children
                    .iter()
                    .map(|(name, child)| (CompactString::new(name), child.clone()))
                    .collect(),
            ))
        }

        /// The path of `relative` under `/w`; the empty `relative` is `/w`.
        fn at(relative: &str) -> Arc<Path> {
            Arc::from(Path::new("/w").join(relative).as_path())
        }

        /// What `reopens` makes of `/w` read as `prior` and then as `answer`, the walk told `told`,
        /// on a shape whose proof holds `proof`, of a burst that owes `owed`.
        fn sorted_on(
            proof: ClassSet, owed: &PathScope, prior: &[(&str, ChildEntry)],
            answer: &[(&str, ChildEntry)], told: impl IntoIterator<Item = EntryNote>,
        ) -> Option<WindowReopening> {
            let (prior, answer) = (listing(1, prior), listing(1, answer));
            let diff = diff_dir_pair(&prior, &answer);
            let mut heard = EntryNotes::default();
            for note in told {
                heard.note(note);
            }
            reopens(
                &diff,
                Path::new("/w"),
                &TreeSnapshot::Dir(prior),
                &TreeSnapshot::Dir(answer),
                [&heard, &EntryNotes::default()],
                owed,
                proof,
            )
        }

        fn sorted(
            prior: &[(&str, ChildEntry)], answer: &[(&str, ChildEntry)],
            told: impl IntoIterator<Item = EntryNote>,
        ) -> Option<WindowReopening> {
            sorted_on(ClassSet::SUBTREE_CHANGES, &PathScope::default(), prior, answer, told)
        }

        /// Reopened by an event, at the entry `relative`.
        fn by_an_event(relative: &str) -> WindowReopening {
            WindowReopening {
                origin: WindowOrigin { by: WindowTrigger::Event, path: Some(at(relative).into()) },
                owed: super::PathSet::new(),
            }
        }

        /// Reopened by a surprise, at the entry `relative`, owing `owed`.
        fn by_a_surprise(relative: &str, owed: &[&str]) -> WindowReopening {
            WindowReopening {
                origin: WindowOrigin {
                    by: WindowTrigger::Surprise,
                    path: Some(at(relative).into()),
                },
                owed: owed.iter().map(|owed_relative| at(owed_relative)).collect(),
            }
        }

        /// A known file's bytes moved: an event at it announces the change; a listing's event does
        /// not, and the file is owed.
        #[test]
        fn a_modified_file_is_announced_by_its_own_event() {
            let (prior, answer) = ([("f", file(2, 1))], [("f", file(2, 2))]);
            assert_eq!(sorted(&prior, &answer, [EntryNote::File(at("f"))]), None);
            assert_eq!(
                sorted(&prior, &answer, [EntryNote::Listing(at(""))]),
                Some(by_a_surprise("f", &["f"]))
            );
        }

        /// A known file's bytes moved at a name whose object left: the kernel gave the old number
        /// to what took the name, seen for the first time.
        #[test]
        fn a_modified_file_whose_name_was_left_is_first_seen() {
            let (prior, answer) = ([("f", file(2, 1))], [("f", file(2, 2))]);
            assert_eq!(sorted(&prior, &answer, [EntryNote::Gone(at("f"))]), Some(by_an_event("f")));
        }

        /// A known entry gone: its own departure, or its directory's event, announces it; another
        /// directory's event does not, and its own directory is owed.
        #[test]
        fn a_deleted_entry_is_announced_by_its_departure_or_its_directory() {
            let (prior, answer) = ([("d", dir(3, &[("f", file(2, 1))]))], [("d", dir(3, &[]))]);
            assert_eq!(sorted(&prior, &answer, [EntryNote::Gone(at("d/f"))]), None);
            assert_eq!(sorted(&prior, &answer, [EntryNote::Listing(at("d"))]), None);
            assert_eq!(
                sorted(&prior, &answer, [EntryNote::Listing(at(""))]),
                Some(by_a_surprise("d/f", &["d"]))
            );
        }

        /// A known entry under another name: its own departure announces both halves; otherwise each
        /// directory needs its own event, and one that had none is owed.
        #[test]
        fn a_renamed_entry_is_announced_by_its_departure_or_both_directories() {
            let prior = [("a", dir(3, &[("f", file(2, 1))])), ("b", dir(4, &[]))];
            let answer = [("a", dir(3, &[])), ("b", dir(4, &[("f", file(2, 1))]))];
            assert_eq!(sorted(&prior, &answer, [EntryNote::Gone(at("a/f"))]), None);
            let both = [EntryNote::Listing(at("a")), EntryNote::Listing(at("b"))];
            assert_eq!(sorted(&prior, &answer, both), None);
            assert_eq!(
                sorted(&prior, &answer, [EntryNote::Listing(at("a"))]),
                Some(by_a_surprise("b/f", &["b"]))
            );
        }

        /// A renamed file whose bytes moved too: an event at the file, under either name, announces
        /// the bytes; its departure does not, and its new name is owed.
        #[test]
        fn a_renamed_file_that_grew_is_announced_at_either_name() {
            let (prior, answer) = ([("f.part", file(2, 1))], [("f", file(2, 5))]);
            let left = || EntryNote::Gone(at("f.part"));
            assert_eq!(sorted(&prior, &answer, [left(), EntryNote::File(at("f.part"))]), None);
            assert_eq!(sorted(&prior, &answer, [left(), EntryNote::File(at("f"))]), None);
            assert_eq!(sorted(&prior, &answer, [left()]), Some(by_a_surprise("f", &["f"])));
        }

        /// An entry seen for the first time always reopens: by an event where its directory's event,
        /// or a departure at its own name, announces it; by a surprise, its directory owed, where
        /// nothing did.
        #[test]
        fn a_first_seen_entry_always_reopens() {
            let (prior, answer) = ([("d", dir(3, &[]))], [("d", dir(3, &[("f", file(2, 1))]))]);
            assert_eq!(
                sorted(&prior, &answer, [EntryNote::Listing(at("d"))]),
                Some(by_an_event("d/f"))
            );
            assert_eq!(
                sorted(&prior, &answer, [EntryNote::Gone(at("d/f"))]),
                Some(by_an_event("d/f"))
            );
            assert_eq!(sorted(&prior, &answer, []), Some(by_a_surprise("d/f", &["d"])));
        }

        /// The window reopens at the entry of the first difference of the kind the sort settles on:
        /// the first an event announced, until a difference nothing announced takes it.
        #[test]
        fn a_reopened_window_is_at_the_first_entry_of_its_kind() {
            let prior = [("d", dir(3, &[])), ("x", file(2, 1))];
            let two_new =
                [("d", dir(3, &[("f", file(4, 1)), ("g", file(5, 1))])), ("x", file(2, 1))];
            let told = || [EntryNote::Listing(at("d"))];
            assert_eq!(sorted(&prior, &two_new, told()), Some(by_an_event("d/f")));
            let new_and_grown = [("d", dir(3, &[("f", file(4, 1))])), ("x", file(2, 2))];
            assert_eq!(sorted(&prior, &new_and_grown, told()), Some(by_a_surprise("x", &["x"])));
        }

        /// What a directory held went, came or moved with it: a directory gone, first seen or renamed
        /// is sorted as itself alone, and one renamed so where another takes its name, first seen
        /// there.
        #[test]
        fn a_directory_carries_what_it_held() {
            let held = || dir(3, &[("f", file(2, 1)), ("s", dir(4, &[("g", file(5, 1))]))]);
            assert_eq!(sorted(&[("d", held())], &[], [EntryNote::Gone(at("d"))]), None);
            assert_eq!(
                sorted(&[], &[("d", held())], [EntryNote::Listing(at(""))]),
                Some(by_an_event("d"))
            );
            assert_eq!(
                sorted(&[("d", held())], &[("e", held())], [EntryNote::Gone(at("d"))]),
                None
            );
            let swapped = [("d", dir(9, &[])), ("e", held())];
            assert_eq!(
                sorted(&[("d", held())], &swapped, [EntryNote::Gone(at("d"))]),
                Some(by_an_event("d"))
            );
        }

        /// A directory moved out of a renamed one is no longer what that one carried: it is sorted
        /// alone, by its own departure or both its directories' events.
        #[test]
        fn a_directory_moved_out_of_a_renamed_one_is_sorted_alone() {
            let prior = [("d", dir(3, &[("s", dir(4, &[("g", file(5, 1))]))])), ("x", dir(6, &[]))];
            let answer =
                [("e", dir(3, &[])), ("x", dir(6, &[("s", dir(4, &[("g", file(5, 1))]))]))];
            let renamed = || EntryNote::Gone(at("d"));
            assert_eq!(sorted(&prior, &answer, [renamed(), EntryNote::Gone(at("d/s"))]), None);
            assert_eq!(
                sorted(&prior, &answer, [renamed()]),
                Some(by_a_surprise("x/s", &["d", "x"]))
            );
        }

        /// A renamed directory's watch reports under its old name until a commit claims the new: an
        /// event heard there announces what arrived in it, and a departure heard there what left.
        #[test]
        fn a_renamed_directory_is_heard_under_its_old_name() {
            let prior = [("d", dir(3, &[("f", file(2, 1))]))];
            let added = [("e", dir(3, &[("f", file(2, 1)), ("g", file(7, 1))]))];
            let renamed = || EntryNote::Gone(at("d"));
            assert_eq!(
                sorted(&prior, &added, [renamed(), EntryNote::Listing(at("d"))]),
                Some(by_an_event("e/g"))
            );
            assert_eq!(sorted(&prior, &added, [renamed()]), Some(by_a_surprise("e/g", &["e"])));

            let replaced = [("e", dir(3, &[("f", file(9, 1))]))];
            let left = [renamed(), EntryNote::Gone(at("d/f"))];
            assert_eq!(sorted(&prior, &replaced, left), Some(by_an_event("e/f")));
        }

        /// A rename into a directory first seen is half that directory's: nothing watched where it
        /// arrived, so only its departure is sorted — at the walk's root and below it alike. Into a
        /// directory the view held, both halves are sorted.
        #[test]
        fn a_rename_into_a_first_seen_directory_sorts_its_departure_alone() {
            let (prior, answer) = ([("f", file(2, 1))], [("n", dir(3, &[("f", file(2, 1))]))]);
            assert_eq!(
                sorted(&prior, &answer, [EntryNote::Listing(at(""))]),
                Some(by_an_event("n"))
            );
            assert_eq!(sorted(&prior, &answer, []), Some(by_a_surprise("n", &[""])));

            let prior = [("d", dir(4, &[("f", file(2, 1))]))];
            let answer = [("d", dir(4, &[("n", dir(3, &[("f", file(2, 1))]))]))];
            assert_eq!(
                sorted(&prior, &answer, [EntryNote::Listing(at("d"))]),
                Some(by_an_event("d/n"))
            );

            let prior = [("f", file(2, 1)), ("n", dir(3, &[]))];
            let answer = [("n", dir(3, &[("f", file(2, 1))]))];
            assert_eq!(
                sorted(&prior, &answer, [EntryNote::Listing(at(""))]),
                Some(by_a_surprise("n/f", &["n"]))
            );
        }

        /// A rename out of a directory gone is sorted whole: that directory's watch held until it
        /// went.
        #[test]
        fn a_rename_out_of_a_gone_directory_is_sorted_whole() {
            let prior = [("d", dir(3, &[("f", file(2, 1))])), ("x", dir(4, &[]))];
            let answer = [("x", dir(4, &[("f", file(2, 1))]))];
            let (gone, joined) = (|| EntryNote::Gone(at("d")), || EntryNote::Listing(at("x")));
            assert_eq!(
                sorted(&prior, &answer, [gone(), EntryNote::Listing(at("d")), joined()]),
                None
            );
            assert_eq!(
                sorted(&prior, &answer, [gone(), joined()]),
                Some(by_a_surprise("x/f", &["d"]))
            );
        }

        /// A renamed directory carries only what kept its name under it: an entry renamed inside
        /// it, or moved into it from elsewhere, is sorted, its new directory heard under its old
        /// name.
        #[test]
        fn the_carry_holds_only_what_kept_its_name_under_the_renamed_directory() {
            let renamed = || EntryNote::Gone(at("d"));
            let prior = [("d", dir(3, &[("a", file(2, 1))]))];
            let answer = [("e", dir(3, &[("b", file(2, 1))]))];
            assert_eq!(sorted(&prior, &answer, [renamed(), EntryNote::Listing(at("d"))]), None);
            assert_eq!(
                sorted(&prior, &answer, [renamed()]),
                Some(by_a_surprise("e/b", &["d", "e"]))
            );

            let prior = [("d", dir(3, &[])), ("f", file(2, 1))];
            let answer = [("e", dir(3, &[("f", file(2, 1))]))];
            let left = || EntryNote::Listing(at(""));
            assert_eq!(
                sorted(&prior, &answer, [renamed(), left(), EntryNote::Listing(at("d"))]),
                None
            );
            assert_eq!(
                sorted(&prior, &answer, [renamed(), left()]),
                Some(by_a_surprise("e/f", &["e"]))
            );
        }

        /// A difference in a class the shape's proof does not hold is none: a matched file that grows
        /// moves nothing of a match set.
        #[test]
        fn a_match_sets_proof_holds_no_files_bytes() {
            let (prior, answer) = ([("f", file(2, 1))], [("f", file(2, 2))]);
            assert_eq!(
                sorted_on(ClassSet::MEMBERSHIP_CHANGES, &PathScope::default(), &prior, &answer, []),
                None
            );
            assert_eq!(sorted(&prior, &answer, []), Some(by_a_surprise("f", &["f"])));
        }

        /// A burst that owes the whole subtree reads every entry at each close: what nothing
        /// announced reopens its window by a surprise and is owed nothing more, where a burst owing
        /// paths owes each.
        #[test]
        fn a_burst_owing_the_whole_subtree_is_owed_no_path() {
            let prior = [("f", file(2, 1)), ("g", file(3, 1))];
            let answer = [("f", file(2, 2)), ("g", file(3, 2))];
            let owing =
                |owed: &PathScope| sorted_on(ClassSet::SUBTREE_CHANGES, owed, &prior, &answer, []);
            assert_eq!(owing(&PathScope::default()), Some(by_a_surprise("f", &["f", "g"])));
            assert_eq!(owing(&PathScope::Whole), Some(by_a_surprise("f", &[])));
        }
    }
}
