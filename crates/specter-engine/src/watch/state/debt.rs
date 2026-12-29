//! What of a view is owed a read: what was said of its entries, the paths a read takes afresh, what
//! no read could read, and what a commit shows that nothing said.

use crate::watch::state::burst::{Reach, StableReason};
use crate::watch::state::snapshot::{TreeSnapshot, ViewVerdict};
use specter_core::{
    ChildEntry, ClassSet, Diff, EntryKind, EntryPath, EntryRef, FsEvent, LeafEntry, LossyPath,
    ResourceKind, WindowOrigin, WindowTrigger,
};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::ControlFlow;
use std::path::Path;
use std::sync::Arc;

/// What an event, or a bind's or a walk's finding, says of an entry.
///
/// It names the entry by its path from `/`: its slot shares that, and the walker and every line take
/// it whole. What a listing holds is named from the listing down ([`EntryPath`]).
#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::watch) enum EntryNote {
    /// A directory's entry list moved.
    Listing(Arc<Path>),
    /// A file changed.
    File(Arc<Path>),
    /// An entry left its name: its object was removed or renamed, or a bind there, or a walk rooted
    /// there, found another or none.
    Gone(Arc<Path>),
}

impl EntryNote {
    /// What `event` at `path` says. A change that holds `structure` is a listing's, for a directory
    /// registers no other class and a file never that one; any other change is a file's.
    #[must_use]
    pub(in crate::watch) const fn new(path: Arc<Path>, event: FsEvent) -> Self {
        match event {
            FsEvent::Changed(classes) if classes.contains(ClassSet::STRUCTURE) => {
                Self::Listing(path)
            }
            FsEvent::Changed(_) => Self::File(path),
            FsEvent::Gone(_) => Self::Gone(path),
        }
    }

    /// What a bind says of the entry at `path`, which stands as `verdict` against a view's read of
    /// it: what moved, as an event there would say it, and another object under the name as the read
    /// one's departure. `None` where the bind found it as read.
    #[must_use]
    pub(in crate::watch) fn from_verdict(path: &Arc<Path>, verdict: ViewVerdict) -> Option<Self> {
        match verdict {
            ViewVerdict::AsRead => None,
            ViewVerdict::Moved(ResourceKind::Dir) => Some(Self::Listing(Arc::clone(path))),
            ViewVerdict::Moved(ResourceKind::File) => Some(Self::File(Arc::clone(path))),
            ViewVerdict::Other => Some(Self::Gone(Arc::clone(path))),
        }
    }

    /// The entry it names: the listing that moved, the file that changed, the name that was left.
    #[must_use]
    const fn path(&self) -> &Arc<Path> {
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

/// The window what a note says opens: by an event, at the entry it names. A bind's or a walk's
/// finding is no event, and opens it as one does.
impl From<&EntryNote> for WindowOrigin {
    fn from(note: &EntryNote) -> Self {
        Self { by: WindowTrigger::Event, path: Some(Arc::clone(note.path()).into()) }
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
pub(in crate::watch) struct PathSet(BTreeSet<Arc<Path>>);

impl PathSet {
    /// Add `path`, and say whether it was new: a path named again is held once.
    fn insert(&mut self, path: Arc<Path>) -> bool {
        self.0.insert(path)
    }

    /// Nothing named yet.
    #[must_use]
    pub(in crate::watch) const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether `path` is held.
    #[must_use]
    pub(super) fn contains(&self, path: &Path) -> bool {
        self.0.contains(path)
    }

    /// Whether some path of it is `path` or a directory `path` lies under.
    #[must_use]
    pub(in crate::watch) fn any_at_or_above(&self, path: &Path) -> bool {
        path.ancestors().any(|dir| self.contains(dir))
    }

    /// Add every path `other` holds, the two merged in order ([`BTreeSet::append`]): a path added
    /// alone is a search by its components, and ten thousand of them hold an engine step for
    /// milliseconds where a merge walks the two once.
    fn union(&mut self, mut other: Self) {
        self.0.append(&mut other.0);
    }

    /// Every path, in component order.
    pub(in crate::watch) fn iter(&self) -> impl Iterator<Item = &Arc<Path>> + '_ {
        self.0.iter()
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

/// What events and findings said, by what was said: paths, not slots, so an entry whose slot is
/// reaped leaves its chain.
///
/// The three ask for different reads and announce different things ([`ViewDebt::sort`]): a listing
/// that moved and an entry that left its name leave the view short of entries until they are read;
/// a file that changed is known, and its last state is read once, by the closing read.
#[derive(Debug, Default)]
struct EntryNotes {
    /// The directories whose entry list moved.
    listings: PathSet,
    /// The files that changed.
    files: PathSet,
    /// The entries that left their names.
    gone: PathSet,
}

impl EntryNotes {
    /// Note what `note` says, beside what was said before.
    fn note(&mut self, note: &EntryNote) {
        let paths = match note {
            EntryNote::Listing(_) => &mut self.listings,
            EntryNote::File(_) => &mut self.files,
            EntryNote::Gone(_) => &mut self.gone,
        };
        paths.insert(Arc::clone(note.path()));
    }

    /// Note all `other` says as well.
    fn union(&mut self, other: Self) {
        self.listings.union(other.listings);
        self.files.union(other.files);
        self.gone.union(other.gone);
    }

    /// Nothing said.
    const fn is_empty(&self) -> bool {
        self.listings.is_empty() && self.files.is_empty() && self.gone.is_empty()
    }

    /// Whether a look is owed: a listing moved, or an entry left its name.
    const fn owes_look(&self) -> bool {
        !self.listings.is_empty() || !self.gone.is_empty()
    }

    /// What a walk of `reach` covers, taken: a look the listings that moved and the entries that
    /// left, a file's last state being the closing read's; a closing read all that was said.
    fn take(&mut self, reach: Reach) -> Self {
        match reach {
            Reach::Look => Self {
                listings: std::mem::take(&mut self.listings),
                files: PathSet::default(),
                gone: std::mem::take(&mut self.gone),
            },
            Reach::Close => std::mem::take(self),
        }
    }

    /// The chain a walk reads afresh for each thing said: the listing that moved, the file that
    /// changed, the listing that held what left — its own name holds nothing to read.
    fn chains(&self) -> PathSet {
        self.look_chains().chain(self.files.iter().map(Arc::clone)).collect()
    }

    /// The chains of what a look takes ([`Self::take`]): the listings that moved, and those that
    /// held what left.
    fn look_chains(&self) -> impl Iterator<Item = Arc<Path>> + '_ {
        self.listings.iter().map(Arc::clone).chain(self.gone.iter().map(listing_of))
    }

    /// Each entry as it was said: what left, at its own name.
    fn paths(&self) -> impl Iterator<Item = &Arc<Path>> + '_ {
        self.listings.iter().chain(self.files.iter()).chain(self.gone.iter())
    }
}

/// Some paths of a subtree, or the whole of it.
///
/// What a walk is sent to read, which crosses to the walker as a
/// [`ProofObligation`](specter_core::ProofObligation), never empty; and what is owed: a read, by
/// every closing read, each path's chain read afresh ([`ViewDebt::owed`]); a run, where one failed
/// it, the baseline keeping its state ([`crate::watch::state::burst::PostFireBurst::failed`]); a
/// fold, where one absorbed it, its rebase reading it
/// ([`crate::watch::state::burst::PostFireBurst::absorbed`]).
#[derive(Clone, Debug)]
pub(in crate::watch) enum PathScope {
    Paths(PathSet),
    Whole,
}

impl Default for PathScope {
    fn default() -> Self {
        Self::Paths(PathSet::default())
    }
}

impl PathScope {
    /// Add `path`; the whole subtree holds it already.
    pub(super) fn insert(&mut self, path: Arc<Path>) {
        if let Self::Paths(held) = self {
            held.insert(path);
        }
    }

    /// Add `paths`; the whole subtree holds them already.
    fn extend(&mut self, paths: PathSet) {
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
    pub(super) const fn is_empty(&self) -> bool {
        matches!(self, Self::Paths(paths) if paths.is_empty())
    }
}

/// What a watch owes a read of its view, for as long as it holds the view.
///
/// What is owed leaves by a conclusion or with the view: a walk or a burst that ends short of one
/// takes nothing with it. When a read is taken is the burst's to say, and nothing here knows a time.
#[derive(Debug)]
pub(in crate::watch) struct ViewDebt {
    /// What was said that no walk was sent for: each note, and what a walk that could not read was
    /// sent for.
    named: EntryNotes,
    /// What was said that the walk in flight was sent for ([`Self::cover`]): its answer is sorted
    /// against it, beside what is named while it runs. A walk displaced by another leaves what it
    /// was sent for here, and the other, which reads the whole subtree, answers for it
    /// ([`crate::watch::HeldAnchor::renew_burst`]).
    covered: EntryNotes,
    /// What every closing read reads beside what was said, until a conclusion proves it
    /// ([`Self::discharge`]): all that walks covered, what a commit showed that no event announced,
    /// what a burst that gave up was told, what was said under a run that did not absorb it or whose
    /// read could not take it, and the whole subtree where the view is not to be stood on — none
    /// yet, or one in doubt since an overflow. A directory a commit shows for the first time is not
    /// owed: its walk read it whole, and it then stands as any listing of the view does, on its
    /// watches and on the read of what no watch speaks for ([`Self::closing_read`]).
    owed: PathScope,
    /// The directories walks had cause to read and could not, since a closing read last read all it
    /// was sent for: every closing read of the burst reads each again. Each is named once a burst:
    /// as it joins, by a watch that runs, and by a dynamic watch as its burst ends over it. A look
    /// leaves them: it is not sent for them.
    unread: PathSet,
}

impl ViewDebt {
    /// The debt of a view none of which is read: the whole of it. No debt is built otherwise, so
    /// none is empty but by a conclusion.
    pub(super) fn new() -> Self {
        Self {
            named: EntryNotes::default(),
            covered: EntryNotes::default(),
            owed: PathScope::Whole,
            unread: PathSet::default(),
        }
    }

    /// What every closing read reads beside what was said — see the field doc.
    #[must_use]
    pub(in crate::watch) const fn owed(&self) -> &PathScope {
        &self.owed
    }

    /// The directories no walk could read — see the field doc.
    #[must_use]
    pub(in crate::watch) const fn unread(&self) -> &PathSet {
        &self.unread
    }

    /// Nothing said that no read answered, and nothing owed.
    #[must_use]
    pub(in crate::watch) const fn is_empty(&self) -> bool {
        self.named.is_empty() && self.covered.is_empty() && self.owed.is_empty()
    }

    /// Whether a look is owed: a listing moved, or an entry left its name, and no walk was sent for
    /// it.
    pub(super) const fn owes_look(&self) -> bool {
        self.named.owes_look()
    }

    /// What a look reads: the chains of what it covers, the listings that moved and those that held
    /// what left.
    #[must_use]
    pub(super) fn look(&self) -> PathScope {
        PathScope::Paths(self.named.look_chains().collect())
    }

    /// What a closing read reads: every chain named, all that is owed, each directory no walk could
    /// read, and what the view holds that no watch speaks for — asked of `unwatched` only where less
    /// than the whole subtree is owed. A directory the view holds denied no other chain runs through:
    /// the answer that listed it took in the stamps of those above it.
    #[must_use]
    pub(super) fn closing_read(&self, unwatched: impl FnOnce() -> PathScope) -> PathScope {
        let PathScope::Paths(owed) = &self.owed else {
            return PathScope::Whole;
        };
        // Asked before a path is copied: a mask that leaves a class unannounced answers the whole
        // subtree, and what is owed is never cloned into a read that drops it.
        let PathScope::Paths(mut read) = unwatched() else {
            return PathScope::Whole;
        };
        read.union(owed.clone());
        read.union(self.named.chains());
        read.union(self.unread.clone());
        PathScope::Paths(read)
    }

    /// What the read after a run reads, after a forced run as after any: what the run `absorbed`,
    /// where it does, all that is owed, and what the view holds that no watch speaks for, asked of
    /// `unwatched` as a closing read asks it. Empty where the run left nothing to read. What is named
    /// is not read: the burst that follows reads it.
    #[must_use]
    pub(super) fn rebase(
        &self, absorbed: Option<&PathScope>, unwatched: impl FnOnce() -> PathScope,
    ) -> PathScope {
        let nothing = PathScope::default();
        let (PathScope::Paths(absorbed), PathScope::Paths(owed)) =
            (absorbed.unwrap_or(&nothing), &self.owed)
        else {
            return PathScope::Whole;
        };
        let PathScope::Paths(mut read) = unwatched() else {
            return PathScope::Whole;
        };
        read.union(absorbed.clone());
        read.union(owed.clone());
        PathScope::Paths(read)
    }

    /// `note` is said.
    pub(super) fn note(&mut self, note: &EntryNote) {
        self.named.note(note);
    }

    /// `scope` is owed.
    pub(super) fn owe(&mut self, scope: PathScope) {
        self.owed.union(scope);
    }

    /// What `note` says is owed, as the chain a walk reads for it, and announces nothing.
    pub(super) fn owe_note(&mut self, note: &EntryNote) {
        self.owed.insert(note.chain());
    }

    /// A walk of `reach` is sent, for what it covers of what was said ([`EntryNotes::take`]).
    pub(super) fn cover(&mut self, reach: Reach) {
        self.covered.union(self.named.take(reach));
    }

    /// The walk in flight read: what it covered announces no more, and is owed.
    pub(super) fn owe_covered(&mut self) {
        self.owed.extend(std::mem::take(&mut self.covered).chains());
    }

    /// The walk in flight read nothing: what it covered is named again.
    pub(super) fn name_covered(&mut self) {
        self.named.union(std::mem::take(&mut self.covered));
    }

    /// No walk is to be sent for what was said: it announces no more, and is owed.
    pub(super) fn owe_named(&mut self) {
        self.owed.extend(std::mem::take(&mut self.named).chains());
    }

    /// A walk had cause to read `dir` and could not; returns whether that is news.
    pub(super) fn note_unread(&mut self, dir: &Arc<Path>) -> bool {
        self.unread.insert(Arc::clone(dir))
    }

    /// The walk in flight had cause to read each of `dirs` and could not.
    pub(super) fn join_unread(&mut self, dirs: PathSet) {
        self.unread.union(dirs);
    }

    /// Each directory no walk can read is to be named anew.
    pub(super) fn clear_unread(&mut self) {
        self.unread = PathSet::default();
    }

    /// A conclusion by `reason` proved all that is owed, but where a read found motion no event had
    /// said ([`WindowTrigger::Surprise`]) and the deadline cut its window short: nothing will
    /// announce the next motion there, so it stays owed.
    pub(super) fn discharge(&mut self, reason: &StableReason) {
        match reason.forced() {
            Some(WindowOrigin { by: WindowTrigger::Surprise, .. }) => {}
            Some(_) | None => self.owed = PathScope::default(),
        }
    }

    /// Every path held: what is owed, and each entry as it was said, a departure its own.
    pub(super) fn paths(&self) -> PathScope {
        let mut paths = self.owed.clone();
        paths.extend(self.named.paths().map(Arc::clone).collect());
        paths
    }

    /// Sort what the commit of the walk in flight shows: what nothing announced is owed, and what
    /// reopens the burst's window is handed back. By a surprise where any difference went
    /// unannounced; by an event where every one was, and an entry was seen for the first time. At
    /// the first difference of that kind, a renamed entry's at its new name. `None` where every
    /// difference is a change an event announced at an entry the view held.
    ///
    /// `diff` is the commit's, its entries read at `base`, between `prior`, the view there before
    /// the commit, and `answer`. It is sorted against what the walk was sent for and what was named
    /// while it ran. What was named while one walk ran is heard by the next walk too, whose answer
    /// may already hold what it said: a note is read only against a difference the answer shows,
    /// never where nothing differs. Where the whole subtree is owed the answer leaves nothing more
    /// owed, and the sort ends at its first surprise, which nothing after it can move. `proof` is
    /// the classes the shape's proof object holds: a difference in a class it does not hold is none.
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
    /// listing moved, never what the entry held before it was read. Another object at the anchor is
    /// such an entry, though a diff of two directories lists what they hold and never themselves.
    /// An entry under a directory that is itself gone, first seen, or renamed with it under its own
    /// name went, came or moved with it, and is that directory's — but for a renamed file's own
    /// bytes. A rename into a directory first seen is half that directory's: nothing watched where
    /// it arrived, so only its departure is sorted; a rename out of a directory gone is sorted whole,
    /// that directory's watch having held until it went. A directory renamed in this diff is heard
    /// under its old name, the watch the kernel reports it by until a commit claims the new.
    #[must_use]
    pub(super) fn sort(
        &mut self, diff: &Diff, base: &Path, prior: &TreeSnapshot, answer: &TreeSnapshot,
        proof: ClassSet,
    ) -> Option<WindowOrigin> {
        let mut sort = Sort::new(self, diff, base);
        // A break only ends the sort early: what it tallied is the answer either way.
        let _ = sort.check(diff, prior, answer, proof);
        let Sort { reopening, surprises, .. } = sort;
        let origin = reopening.map(|(by, relative)| WindowOrigin {
            by,
            path: Some(LossyPath::from(&*relative.under(base))),
        });
        self.owed.extend(surprises.into_iter().collect());
        origin
    }
}

/// The own entry of the tree a sort reads, which no diff of two directories lists.
static ROOT: EntryPath = EntryPath::BASE;

/// [`ViewDebt::sort`]'s tally over one diff, its entries' relative paths read under `base`.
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
    /// What is owed already, whatever the diff shows.
    owed: &'a PathScope,
    /// By what the window reopens, and the entry of the first difference of that kind.
    reopening: Option<(WindowTrigger, &'a EntryPath)>,
    /// What nothing announced, as found: made a set once, where it joins what is owed, for one path
    /// inserted at a time is a search apiece.
    surprises: Vec<Arc<Path>>,
}

impl<'a> Sort<'a> {
    fn new(debt: &'a ViewDebt, diff: &'a Diff, base: &'a Path) -> Self {
        let heard = [&debt.covered, &debt.named];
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
            owed: &debt.owed,
            reopening: None,
            surprises: Vec::new(),
        }
    }

    /// Each difference of `diff` in the classes `proof` holds, checked against what was heard, until
    /// a surprise settles the sort ([`Self::reopen_by_surprise`]).
    fn check(
        &mut self, diff: &'a Diff, prior: &TreeSnapshot, answer: &TreeSnapshot, proof: ClassSet,
    ) -> ControlFlow<()> {
        if proof.contains(ClassSet::STRUCTURE) {
            if prior.fs_id() != answer.fs_id() {
                self.check_first_seen(&ROOT)?;
            }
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
    /// held it — is owed a read. Where the whole subtree is owed it is owed already, so nothing is
    /// added, and the sort is settled: no difference after a surprise can move it.
    fn reopen_by_surprise(
        &mut self, relative: &'a EntryPath, owed: Cow<'_, Path>,
    ) -> ControlFlow<()> {
        if !matches!(self.reopening, Some((WindowTrigger::Surprise, _))) {
            self.reopening = Some((WindowTrigger::Surprise, relative));
        }
        match self.owed {
            PathScope::Paths(_) => {
                self.surprises.push(Arc::from(owed));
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
    use super::{EntryNote, PathScope, ResourceKind, ViewDebt, ViewVerdict, WindowTrigger};
    use crate::watch::state::burst::Reach;
    use crate::watch::state::tests::paths;
    use crate::watch::tests::{path_scope, reason};
    use std::path::Path;
    use std::sync::Arc;

    fn at(path: &str) -> Arc<Path> {
        Arc::from(Path::new(path))
    }

    /// The debt of a view owed `owed` and told `notes`, no walk sent for them.
    fn owing(owed: PathScope, notes: &[EntryNote]) -> ViewDebt {
        let mut debt = ViewDebt { owed, ..ViewDebt::new() };
        for note in notes {
            debt.note(note);
        }
        debt
    }

    /// A bind's finding is noted as an event there would be: a listing that moved, a file that
    /// changed, and another object under the name as the read one's departure. An entry as read is
    /// not noted.
    #[test]
    fn a_binds_finding_is_noted_as_an_event_there_would_be() {
        let entry = at("/w/x");
        for (verdict, note) in [
            (ViewVerdict::AsRead, None),
            (ViewVerdict::Moved(ResourceKind::Dir), Some(EntryNote::Listing(at("/w/x")))),
            (ViewVerdict::Moved(ResourceKind::File), Some(EntryNote::File(at("/w/x")))),
            (ViewVerdict::Other, Some(EntryNote::Gone(at("/w/x")))),
        ] {
            assert_eq!(EntryNote::from_verdict(&entry, verdict), note, "{verdict:?}");
        }
    }

    /// What a walk was sent for is owed once it read, at the chain it read for each, and is named
    /// again where it read nothing: a departure as the departure it was, which is owed a look. What
    /// a walk displaced by another was sent for is the other's.
    #[test]
    fn what_a_walk_covered_is_owed_once_it_read_and_named_again_where_it_did_not() {
        let covering = || {
            let mut debt = owing(PathScope::default(), &[EntryNote::Gone(at("/w/d/x"))]);
            debt.cover(Reach::Look);
            debt.note(&EntryNote::File(at("/w/f")));
            debt.cover(Reach::Close);
            assert!(!debt.is_empty(), "said, and no read answered it");
            debt
        };

        let mut read = covering();
        read.owe_covered();
        assert_eq!(paths(read.owed()), ["/w/d", "/w/f"].map(Path::new));
        assert!(!read.owes_look(), "it announces no more");

        let mut unread = covering();
        unread.name_covered();
        assert!(unread.owed().is_empty());
        assert!(unread.owes_look(), "the departure is a departure still");
        assert_eq!(
            paths(&unread.closing_read(PathScope::default)),
            ["/w/d", "/w/f"].map(Path::new)
        );
    }

    /// The read after a run reads what the run absorbed, where it does, all that is owed and what
    /// no watch speaks for. What is named is the next burst's to read: a run that left none of the
    /// three reads nothing.
    #[test]
    fn the_rebase_reads_what_was_absorbed_what_is_owed_and_what_is_unwatched() {
        let mut debt = owing(PathScope::default(), &[EntryNote::File(at("/w/named"))]);
        assert!(debt.rebase(None, PathScope::default).is_empty(), "a name is not read");

        debt.owe(path_scope(&["/w/owed"]));
        let unwatched = || path_scope(&["/w/unwatched"]);
        let read = debt.rebase(None, unwatched);
        assert_eq!(paths(&read), ["/w/owed", "/w/unwatched"].map(Path::new));
        let read = debt.rebase(Some(&path_scope(&["/w/absorbed"])), unwatched);
        assert_eq!(paths(&read), ["/w/absorbed", "/w/owed", "/w/unwatched"].map(Path::new));
    }

    /// The read after a run reads the whole subtree where the run absorbed it, where it is owed,
    /// and where no watch speaks for it — which is asked only where neither of the first two holds.
    #[test]
    fn the_rebase_reads_the_whole_subtree_where_any_of_its_terms_is_whole() {
        let unasked = || -> PathScope { panic!("the whole subtree is read already") };
        let debt = owing(PathScope::default(), &[]);
        assert!(matches!(debt.rebase(Some(&PathScope::Whole), unasked), PathScope::Whole));
        assert!(matches!(ViewDebt::new().rebase(None, unasked), PathScope::Whole));
        assert!(matches!(debt.rebase(None, || PathScope::Whole), PathScope::Whole));
    }

    /// A conclusion proved all that is owed, but where a surprise held its window open to the
    /// deadline; what was said since its read was sent stays, whatever concluded it.
    #[test]
    fn a_conclusion_discharges_what_is_owed_but_where_a_surprise_forced_it() {
        for (open, still_owed) in [
            (None, false),
            (Some(WindowTrigger::Event), false),
            (Some(WindowTrigger::Surprise), true),
        ] {
            let mut debt = owing(path_scope(&["/w/c0"]), &[EntryNote::Listing(at("/w/c1"))]);
            debt.discharge(&reason(open));
            assert_eq!(!debt.owed().is_empty(), still_owed, "{open:?}");
            assert!(debt.owes_look(), "{open:?}");
        }
    }

    /// [`ViewDebt::sort`]'s table, row by row, over the diffs `diff_dir_pair` makes of two listings
    /// of `/w`.
    mod sort {
        use super::super::{EntryNote, PathScope, Reach, WindowOrigin, WindowTrigger};
        use super::owing;
        use crate::watch::state::snapshot::{TreeSnapshot, diff_tree};
        use compact_str::CompactString;
        use specter_core::testkit::file_leaf;
        use specter_core::{
            ChildEntry, ClassSet, DirChild, DirMetadata, DirSnapshot, EntryKind, FsIdentity,
            LeafEntry,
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

        /// What a sort hands back, and the paths it adds to what is owed.
        type Reopening = (WindowOrigin, Vec<Arc<Path>>);

        /// What the sort makes of `/w`, one directory read as holding `prior` and then `answer`, on
        /// a shape whose proof holds `proof`, of a view owed `owed` and told `told`
        /// ([`sorted_trees`]).
        fn sorted_on(
            proof: ClassSet, owed: &PathScope, prior: &[(&str, ChildEntry)],
            answer: &[(&str, ChildEntry)], told: impl IntoIterator<Item = EntryNote>,
        ) -> Option<Reopening> {
            let [prior, answer] = [prior, answer].map(|held| TreeSnapshot::Dir(listing(1, held)));
            sorted_trees(proof, owed, &prior, &answer, told)
        }

        /// What the sort makes of `/w` read as `prior` and then as `answer`: told before the walk
        /// was sent and while it ran alike.
        fn sorted_trees(
            proof: ClassSet, owed: &PathScope, prior: &TreeSnapshot, answer: &TreeSnapshot,
            told: impl IntoIterator<Item = EntryNote>,
        ) -> Option<Reopening> {
            let diff = diff_tree(prior, answer);
            let told: Vec<EntryNote> = told.into_iter().collect();
            let [before, during] = [true, false].map(|before| {
                let mut debt = owing(owed.clone(), &told);
                if before {
                    debt.cover(Reach::Close);
                }
                let origin = debt.sort(&diff, Path::new("/w"), prior, answer, proof);
                let added: Vec<_> = match debt.owed() {
                    PathScope::Paths(paths) => paths.iter().map(Arc::clone).collect(),
                    PathScope::Whole => Vec::new(),
                };
                assert!(origin.is_some() || added.is_empty(), "owed, and no surprise: {added:?}");
                origin.map(|origin| (origin, added))
            });
            assert_eq!(before, during, "told before the walk was sent, and while it ran");
            before
        }

        fn sorted(
            prior: &[(&str, ChildEntry)], answer: &[(&str, ChildEntry)],
            told: impl IntoIterator<Item = EntryNote>,
        ) -> Option<Reopening> {
            sorted_on(ClassSet::SUBTREE_CHANGES, &PathScope::default(), prior, answer, told)
        }

        /// Reopened by an event, at the entry `relative`.
        fn by_an_event(relative: &str) -> Reopening {
            let path = Some(at(relative).into());
            (WindowOrigin { by: WindowTrigger::Event, path }, Vec::new())
        }

        /// Reopened by a surprise, at the entry `relative`, which adds `owed` to what is owed.
        fn by_a_surprise(relative: &str, owed: &[&str]) -> Reopening {
            let path = Some(at(relative).into());
            let owed = owed.iter().map(|owed_relative| at(owed_relative)).collect();
            (WindowOrigin { by: WindowTrigger::Surprise, path }, owed)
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

        /// Another object at the anchor, a directory that holds what the last one did or a file, is
        /// seen for the first time: it reopens at the anchor's own entry, by a surprise, or by an
        /// event where the last one's listing was heard to move.
        #[test]
        fn another_object_at_the_anchor_is_first_seen() {
            let dir = |inode| TreeSnapshot::Dir(listing(inode, &[("f", file(2, 1))]));
            let leaf = |inode| TreeSnapshot::File(file_leaf(EntryKind::File, inode));
            let reopened = |prior: &TreeSnapshot, answer: &TreeSnapshot, told: &[EntryNote]| {
                let owed = PathScope::default();
                let told = told.iter().cloned();
                sorted_trees(ClassSet::SUBTREE_CHANGES, &owed, prior, answer, told)
            };
            for (prior, answer) in [(dir(1), dir(9)), (leaf(1), leaf(9))] {
                assert_eq!(reopened(&prior, &prior, &[]), None, "one object");
                assert_eq!(reopened(&prior, &answer, &[]), Some(by_a_surprise("", &[""])));
            }
            let told = [EntryNote::Listing(at(""))];
            assert_eq!(reopened(&dir(1), &dir(9), &told), Some(by_an_event("")));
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

        /// Where the whole subtree is owed every entry is owed already: what nothing announced
        /// reopens the window by a surprise and adds nothing, where it adds each to paths owed.
        #[test]
        fn a_view_owed_the_whole_subtree_is_owed_no_path_more() {
            let prior = [("f", file(2, 1)), ("g", file(3, 1))];
            let answer = [("f", file(2, 2)), ("g", file(3, 2))];
            let owing =
                |owed: &PathScope| sorted_on(ClassSet::SUBTREE_CHANGES, owed, &prior, &answer, []);
            assert_eq!(owing(&PathScope::default()), Some(by_a_surprise("f", &["f", "g"])));
            assert_eq!(owing(&PathScope::Whole), Some(by_a_surprise("f", &[])));
        }
    }
}
