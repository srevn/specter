//! One fire cycle of a watch: its two sides across the fire, the edges that write their phases, their
//! timers, and the verdict a walk's answer folds to.

use crate::model::probe::ProbeSlot;
use crate::model::snapshot::TreeSnapshot;
use specter_core::{
    ChildEntry, ClassSet, CorrelationId, Diff, EffectOutcome, EntryKind, EntryPath, EntryRef,
    Failures, FsEvent, LeafEntry, ProofAuthority, ProofObligation, TimerId, WindowTrigger,
};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;
use std::ops::ControlFlow;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// One fire cycle, split by the fire-transition boundary.
///
/// A burst lives `Idle → Active(ActiveBurst) → Idle`. The fire transition (`Verifying → Awaiting`)
/// is a typed move from [`PreFireBurst`] to [`PostFireBurst`]: the two sides have disjoint mutators,
/// timers, probe responses and accumulators, so a field with no post-fire reader — the window, the
/// deadline — cannot cross the boundary.
///
/// **Pre-fire** (`Batching | Verifying | Draining`): the burst waits out its window, reads, and folds
/// each answer by [`quiescence_verdict`] — the answer's certificate, the burst's [`Deadline`] and
/// the [`Window`] the answer met.
///
/// **Post-fire** (`Awaiting | Rebasing`): the run, which absorbs what is said while its command runs,
/// then, where it left anything to read, the rebase — one read of the *post-command* tree
/// ([`PostFireBurst::rebase`]), a cut that proves nothing and is not read again. What the pre-fire
/// burst left unproven crosses the fire as the [`Residual`], with no window; it grows by what is
/// said past the fire that the command cannot have written, and the burst it restarts is born from
/// it.
///
/// Each side is boxed: a burst is the one large state a watch holds, and holds only while it runs,
/// so an idle watch is the size of its other states.
#[derive(Debug)]
pub(crate) enum ActiveBurst {
    PreFire(Box<PreFireBurst>),
    PostFire(Box<PostFireBurst>),
}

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
    /// registers no other class and a file never that one; any other change is a file's. So a slot
    /// whose kind is not yet known is noted truly.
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
    fn chain(&self) -> Arc<Path> {
        match self {
            Self::Listing(path) | Self::File(path) => Arc::clone(path),
            Self::Gone(path) => listing_of(path),
        }
    }
}

/// The listing that held the entry that left the name `gone`, which a walk reads for it: the name
/// itself holds nothing to read. A departure noted is never the root's — an anchor's is its loss —
/// so the name has a parent.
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
    fn union(&mut self, mut other: Self) {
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
    fn owes_look(&self) -> bool {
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
    fn look_chains(&self) -> impl Iterator<Item = Arc<Path>> + '_ {
        self.listings.iter().map(Arc::clone).chain(self.gone.iter().map(listing_of))
    }
}

/// Some paths of a subtree, or the whole of it.
///
/// A burst owes them a read by every closing read, beyond what [`EntryNotes`] holds, each path's
/// chain read afresh; a run that failed them owes them a run, the baseline keeping their state
/// ([`PostFireBurst::failed`]), and one that absorbed them owes them a fold, its rebase reading them
/// ([`PostFireBurst::absorbed`]).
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

/// Sealed monotone fold latch — the frozen "this burst folds instead of fires" decision, owned by
/// [`PreFireBurst`] only. Born from the operator's birth consult, set (never cleared) by the
/// reverse-race retro-latch [`PreFireBurst::latch_fold`], and read at verdict time via
/// [`crate::model::WatchState::is_fold_latched`].
///
/// The newtype *is* the seal: the inner `bool`, the constructor and the mutator are private to this
/// file, so nothing but the retro-latch edge flips the latch.
#[derive(Debug, Clone, Copy)]
pub(super) struct FoldLatch(bool);

impl FoldLatch {
    /// The birth value — the operator's `absorb` window state consulted at the burst's birth instant
    /// ([`crate::model::Watch::is_absorb_window_live`]). `true` iff a window was already live, so
    /// the burst is born folding; the reverse race (operator arms *after* birth) is handled by
    /// [`Self::latch`].
    #[must_use]
    const fn born(consulted_live: bool) -> Self {
        Self(consulted_live)
    }

    /// Set the latch — monotone (set-only) and idempotent under re-arm. The sole in-life mutation,
    /// driven by the [`ActiveBurst::latch_fold`] cascade for the reverse race.
    const fn latch(&mut self) {
        self.0 = true;
    }

    /// Whether this burst folds its terminal verdict instead of firing.
    #[must_use]
    pub(super) const fn is_latched(self) -> bool {
        self.0
    }
}

/// Pre-fire lifecycle — every phase before the fire transition.
///
/// The burst rests until the read it takes next ([`Self::rest`]): a look, where a listing moved or
/// an entry left its name and its pace allows ([`Self::next_read`]), before its window closes; its
/// closing read otherwise, when the window closes a `settle` after what last asked it for quiet
/// ([`Self::opened`]). A walk takes what it covers of what was said ([`Self::named`]), and its answer
/// is judged against that and what was said while it ran ([`reopens`]); what it covered, read, is
/// owed every later closing read ([`Self::owed`]). A closing read's answer is folded by
/// [`quiescence_verdict`] over the burst's [`Self::deadline`] and the [`Window`] the walk met between
/// its send and its answer ([`Self::window`]) — once the engine has written here what the answer
/// said: a commit that reopened the window, or a directory a walk could not read. A look's answer
/// is never folded.
///
/// Every field but `phase` lives the burst's whole pre-fire life. Where it ends, what it leaves the
/// next is its [`Residual`]: its `named` and `owed`, as its conclusion discharged them
/// ([`Self::discharge`]) or a park emptied them, carried across the fire with no window, or into
/// the burst it restarts with its window.
#[derive(Debug)]
pub(crate) struct PreFireBurst {
    /// The burst's bound. Reached, the next answer of a closing read that read is the burst's last.
    pub(crate) deadline: Deadline,
    /// Which phase the burst is in: written at its birth and by its own edges ([`Self::rest_again`],
    /// [`Self::send_read`], [`Self::drain`]), none of them over a walk in flight, whose slot would
    /// drop armed ([`ProbeSlot`]).
    pub(super) phase: PreFirePhase,
    /// What events and findings said that no walk has taken ([`EntryNotes::take`]): its trigger,
    /// each later note, and what a walk that could not read gave back. Paths, not slots, so a reaped
    /// trigger leaves its chain.
    pub(crate) named: EntryNotes,
    /// What every closing read of this burst reads beyond [`Self::named`]: all its walks covered,
    /// what a commit showed that no event announced, what an earlier burst parked, and the whole
    /// subtree where its view is not to be stood on — none yet, or one in doubt from its birth or
    /// since an overflow. It only grows while the burst reads; its conclusion discharges what it
    /// proved. A directory a commit shows for the first time is not owed: its walk read it whole,
    /// and it then stands as any listing of the view does, on its watches and on the read of what
    /// no watch speaks for ([`Self::closing_read`]).
    pub(crate) owed: PathScope,
    /// The directories this burst's walks had cause to read and could not, since a closing read last
    /// read all it was sent for: each is named once, as it joins. A look leaves it: it is not sent
    /// for them.
    pub(crate) unread: PathSet,
    /// When the window last opened, by what, and at which entry: an event, or a commit that reopened
    /// it. `None` where nothing has asked the burst for quiet: its window is closed.
    pub(crate) opened: Option<WindowOpening>,
    /// The earliest instant the burst's next read may start: its birth, a look's rest, counted from
    /// the look's answer, or a `settle` after a walk that could not read.
    pub(crate) next_read: Instant,
    /// Frozen "fold instead of fire" decision — see [`FoldLatch`] for the sealed monotone-latch
    /// contract. When set, a would-be-firing verdict is overridden to a silent baseline advance
    /// ([`specter_core::Diagnostic::QuiescenceAbsorbed`]).
    ///
    /// A fold-latched burst still reads in full and changes only the *terminal consequence*.
    /// **Dropped by omission** at [`Self::into_post_fire`] — a fold replaces the fire, so a latched
    /// burst must never cross the boundary; the move debug-asserts `!latched` as the structural dual
    /// of the verdict-time override.
    pub(super) fold_latched: FoldLatch,
}

/// Pre-fire phase discriminator.
///
/// `Batching` holds the read the burst rests for and the timer it rests on, `Verifying` the walk in
/// flight — a [`ProbeSlot`] with what the walk was sent for and when. `Draining` holds nothing: its
/// exit is a fresh query over the live tree ([`crate::model::Watch::holds_ancestors`]), asked where
/// a hold can drop ([`crate::Engine::sweep_draining`]).
#[derive(Debug)]
pub(crate) enum PreFirePhase {
    /// No walk in flight: the burst rests for a read of `reach` until `timer`, its
    /// [`TimerKind::Settle`], armed at the instant [`PreFireBurst::rest`] gave as it began to rest.
    Batching { reach: Reach, timer: TimerId },
    /// A walk in flight.
    ///
    /// `reach` is which read the walk is. `slot` holds the correlation the response must echo;
    /// consuming the response disarms it exactly once — the structural consume-once guarantee. `root`
    /// is where the walk roots under its anchor and its answer is committed, and `obligation` what
    /// the walker was told to read afresh: one value, built from what the walk reads when it was
    /// sent. `covers` is what the walk took of [`PreFireBurst::named`]: its answer's announcements,
    /// beside what was noted while it ran. `sent` is when the walk was sent: an answer meets the
    /// window open where anything opened it less than a `settle` before then, or since
    /// ([`PreFireBurst::window`]).
    Verifying {
        reach: Reach,
        slot: ProbeSlot,
        root: EntryPath,
        covers: EntryNotes,
        obligation: ProofObligation,
        sent: Instant,
    },
    /// Self-stable, its run held back ([`crate::coverage::is_held`]). The stable snapshot lives on
    /// `Watch::view`, where the concluding answer was committed when it arrived, so the
    /// tree-reconcile / Watch side keeps a faithful baseline. The reconfirm read, taken once nothing
    /// holds it, folds its own answer, so the verdict does not depend on the splice-mutated snapshot.
    /// Holding a duplicate `TreeSnapshot` on the variant would only invite drift between the two
    /// references.
    Draining,
}

/// Which read a pre-fire burst rests for, or has in flight.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(crate) enum Reach {
    /// What a listing's event or a departure asked for: the listings said to have moved, and no more.
    /// Its answer is committed and sorted, and never folded: it shows new entries, so they are
    /// watched and timed, and its "no difference" proves nothing.
    Look,
    /// The read a window closes on: all that events said, all that the burst owes, all that no watch
    /// speaks for. Its answer is folded.
    Close,
}

/// Post-fire lifecycle — the run, then the rebase over the *post-command* tree.
///
/// The rebase, sent where the run left anything to read ([`Self::rebase`]), is one read: its answer
/// is a cut, not a proof, and it is not read again. What the pre-fire burst left unproven crosses
/// the boundary as the [`Residual`] — no window: a read taken before the command ran proves nothing
/// of the tree after it. The stale pre-fire deadline timer lazy-drops: a post-fire burst holds no
/// timer ([`ActiveBurst::timer_token`]).
///
/// **Single construction seam.** Every `PostFireBurst` is born fresh through [`Self::new`];
/// [`PreFireBurst::into_post_fire`] (the typed fire move) is its only production caller.
#[derive(Debug)]
pub(crate) struct PostFireBurst {
    /// Which phase the burst is in: written at its birth and by [`Self::send_rebase`].
    pub(super) phase: PostFirePhase,
    /// What of the run's input its failed Effects were handed: the file of each failed per-file
    /// Effect, or the whole subtree where a subtree Effect failed. The baseline moves over none of
    /// it ([`crate::model::Watch::rebase_baseline`]).
    pub(crate) failed: PathScope,
    /// What the run absorbed: what was said that its command may have written — an event while it
    /// ran, and what a bind another claim asked for found against the fire-time view until the rebase
    /// answered — each as the chain a walk reads for it ([`EntryNote::chain`]); the whole subtree
    /// where an overflow met the run or the anchor left its name. Owed a fold: the rebase reads it
    /// ([`Self::rebase`]), and the baseline moves over it; a rebase that could not read parks it.
    pub(crate) absorbed: PathScope,
    /// What the burst it restarts is born from: what the pre-fire burst left unproven, and what is
    /// said past the fire that the command cannot have written — what the fire's own binds found
    /// before the command spawned, and anything said once its run is over. What was said while the
    /// command ran is the run's ([`Self::absorbed`]). The rebase's answer keeps every path it holds
    /// out of the baseline.
    pub(crate) residual: Residual,
}

/// Post-fire phase discriminator: each phase holds the one thing it waits on, the run or the read.
///
/// `Awaiting`: the fire's Effects are out, and each completion of one counts its [`Run`] down; the
/// last sends the rebase, or ends the burst where the run left nothing to read. No timer bounds the
/// wait: each command is bounded by its own deadline, where it runs.
///
/// `Rebasing` holds the walk in flight as `Verifying` does — a [`ProbeSlot`] with the walk's root,
/// what it was sent for and when. An answer that read all it was sent for moves the baseline to the
/// view, but for what the run failed and what the residual holds; one that could not commits nothing
/// and parks what the run absorbed. Either ends the burst.
#[derive(Debug)]
pub(crate) enum PostFirePhase {
    Awaiting(Run),
    /// The run's one read, in flight. `slot` holds the correlation its response must echo; the single
    /// disarm at response dispatch is the consume-once guarantee. `root` is where the walk roots
    /// under its anchor and its answer is committed, `obligation` what the walker was told to read
    /// afresh, and `sent` when it was sent: the run's last completion.
    Rebasing {
        slot: ProbeSlot,
        root: EntryPath,
        obligation: ProofObligation,
        sent: Instant,
    },
}

/// What a burst leaves the burst it restarts: what was said that no walk has read, what is owed a
/// read no conclusion proved, and when its window last opened, if anything opened it.
///
/// A conclusion leaves what it did not prove ([`PreFireBurst::discharge`]): what was said since its
/// closing read was sent, and all it owes where a read found motion no event had said. A fire carries
/// that across with no window ([`PreFireBurst::into_post_fire`]), and the post-fire burst adds what
/// is said that the command cannot have written ([`PostFireBurst::residual`]). A walk that read
/// nothing leaves nothing: its park holds what it owed.
#[derive(Debug, Default)]
pub(crate) struct Residual {
    pub(crate) named: EntryNotes,
    pub(crate) owed: PathScope,
    pub(crate) opened: Option<WindowOpening>,
}

/// The Effects one fire emitted, still in flight: their consecutive correlations, the file each was
/// handed, how many are out, and how those that failed ended.
///
/// A completion counts once, toward the run that minted its correlation. The run counts down rather
/// than ticking Effects off, so a completion delivered twice while it is in flight would end it
/// early; one delivered once it has ended counts nothing.
#[derive(Debug)]
pub(crate) struct Run {
    first: CorrelationId,
    len: NonZeroU32,
    /// A per-file run's files, one an Effect, in its Effects' order. A subtree run holds none: its
    /// one Effect was handed the whole subtree.
    files: Box<[EntryPath]>,
    outstanding: u32,
    failures: Option<Failures>,
}

/// How a watch's commands of one fire ended: how many there were, and the failures among them.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct RunEnd {
    pub commands: NonZeroU32,
    pub failures: Option<Failures>,
}

impl Run {
    /// The run of a subtree fire's one Effect, minted `first` and not completed.
    #[must_use]
    pub(crate) fn new(first: CorrelationId) -> Self {
        Self { first, len: NonZeroU32::MIN, files: Box::default(), outstanding: 1, failures: None }
    }

    /// The run of a per-file fire's Effects, one a file of `files` in their order, minted from
    /// `first` on and none of them completed; `None` over no file, and over more than a `u32` counts,
    /// which no fire holds.
    #[must_use]
    pub(crate) fn with_files(first: CorrelationId, files: Box<[EntryPath]>) -> Option<Self> {
        let len = NonZeroU32::new(u32::try_from(files.len()).ok()?)?;
        Some(Self { first, len, files, outstanding: len.get(), failures: None })
    }

    /// How many Effects the fire emitted.
    #[must_use]
    pub(crate) const fn len(&self) -> NonZeroU32 {
        self.len
    }

    /// How many of its Effects have not completed: zero once its last completion is counted, its
    /// burst moving on in that step.
    #[must_use]
    pub(crate) const fn outstanding(&self) -> u32 {
        self.outstanding
    }

    /// A per-file run's files, in its Effects' order; none for a subtree run.
    #[must_use]
    pub(crate) fn files(&self) -> &[EntryPath] {
        &self.files
    }

    /// The file the Effect minted `correlation` was handed; `None` for a subtree run's, which was
    /// handed the whole subtree.
    fn file(&self, correlation: CorrelationId) -> Option<&EntryPath> {
        let offset = correlation.as_u64().checked_sub(self.first.as_u64())?;
        self.files.get(usize::try_from(offset).ok()?)
    }

    /// Counts the completion of the Effect minted `correlation`, which ended as `outcome` says:
    /// [`AwaitVerdict::Unawaited`] where the run did not mint it or has ended; its end where it was
    /// the last.
    pub(super) fn note(
        &mut self, correlation: CorrelationId, outcome: EffectOutcome,
    ) -> AwaitVerdict {
        let minted = correlation
            .as_u64()
            .checked_sub(self.first.as_u64())
            .is_some_and(|offset| offset < u64::from(self.len.get()));
        if !minted || self.outstanding == 0 {
            return AwaitVerdict::Unawaited;
        }
        if let EffectOutcome::Failed(last) = outcome {
            let count = self.failures.map_or(NonZeroU32::MIN, |f| f.count.saturating_add(1));
            self.failures = Some(Failures { count, last });
        }
        self.outstanding -= 1;
        if self.outstanding > 0 {
            AwaitVerdict::Decremented
        } else {
            AwaitVerdict::Ended(RunEnd { commands: self.len, failures: self.failures })
        }
    }
}

/// Verdict of one `EffectComplete` against the run a watch awaits, its route resolved by the call
/// that counts it.
#[derive(Debug, Eq, PartialEq)]
pub(crate) enum AwaitVerdict {
    /// Counted; the run has more in flight.
    Decremented,
    /// The run's last completion, and how its commands ended.
    Ended(RunEnd),
    /// No run awaits it: the watch is not `Active(PostFire(Awaiting))`, or the run it awaits did
    /// not mint this Effect — another run's — or has ended.
    Unawaited,
}

/// When a burst's window last opened, by what, and at which entry. The window closes a `settle` after
/// `at`.
#[derive(Debug, Clone, Eq, PartialEq)]
pub(crate) struct WindowOpening {
    pub(crate) at: Instant,
    pub(crate) by: WindowTrigger,
    /// The entry an event or a bind's finding named, or the first a commit showed of the kind that
    /// reopened the window. `None` where no one entry opened it: a burst born owing, or told several
    /// things at once, and a first read over no view.
    pub(crate) path: Option<Arc<Path>>,
}

/// The window a walk's answer met: closed where it had closed by the time the walk was sent and
/// nothing reopened it since, open otherwise, by what last opened it ([`PreFireBurst::window`]).
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(crate) enum Window {
    Closed,
    Open(WindowTrigger),
}

/// A burst's bound, its [`TimerKind::BurstDeadline`], armed at its birth `max_settle` on. Reached,
/// the next answer that read is the burst's last, whatever arrives.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(crate) enum Deadline {
    Armed(TimerId),
    Reached,
}

/// How a commit reopens a burst's window, at which entry, and what it leaves owed a read at the
/// close.
#[derive(Debug, Eq, PartialEq)]
pub(crate) struct WindowReopening {
    /// A surprise where any difference went unannounced; an event where every one was, and an entry
    /// was seen for the first time.
    pub(crate) by: WindowTrigger,
    /// What the answer showed that no event announced, each owed a read by every later close.
    pub(crate) owed: PathSet,
    /// The entry of the first difference of the kind `by` says, a renamed entry at its new name.
    pub(crate) path: Option<Arc<Path>>,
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
/// until a commit claims the new. Over no view every entry is seen for the first time and none could
/// have been announced: the window reopens as an event's, at no one entry.
#[must_use]
pub(crate) fn reopens(
    diff: &Diff, base: &Path, prior: Option<&TreeSnapshot>, answer: &TreeSnapshot,
    heard: [&EntryNotes; 2], owed: &PathScope, proof: ClassSet,
) -> Option<WindowReopening> {
    let Some(prior) = prior else {
        return (proof.contains(ClassSet::STRUCTURE) && !diff.created.is_empty()).then(|| {
            WindowReopening { by: WindowTrigger::Event, owed: PathSet::new(), path: None }
        });
    };
    let mut sort = Sort::new(diff, base, heard, owed);
    // A break only ends the sort early: what it tallied is the answer either way.
    let _ = sort.check(diff, prior, answer, proof);
    let (by, relative) = sort.reopening?;
    let path = Arc::from(relative.under(base));
    Some(WindowReopening { by, owed: sort.owed.into_iter().collect(), path: Some(path) })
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

/// Why a [`QuiescenceVerdict::Stable`] concluded: its window closed, or its deadline cut the window
/// short, by what last opened it.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(crate) enum StableReason {
    Natural,
    Forced(WindowTrigger),
}

/// Verdict of one answer, [`quiescence_verdict`]'s projection of `(certificate × deadline × window)`,
/// and built nowhere else.
///
/// - [`Self::Stable`] — the walk read all it was sent for, and its window had closed, or its deadline
///   is reached.
/// - [`Self::Retry`] — not yet: the window is open, or the walk could not read a directory it had
///   cause to, and the deadline is armed. What the burst waits for is already written on it.
/// - [`Self::Abandon`] — the deadline is reached and the walk still could not read a directory it
///   had cause to, `first_unread` the first in path order. Nothing commits: an unread region must
///   never become the dedup / Seed baseline.
#[derive(Debug, Clone, Eq, PartialEq)]
pub(crate) enum QuiescenceVerdict {
    Stable(StableReason),
    Retry,
    Abandon { first_unread: Arc<Path> },
}

/// Fold an answer into a [`QuiescenceVerdict`]: its certificate, the burst's deadline, and the window
/// it met. Total and pure.
///
/// A walk that could not read what it was sent for blocks the verdict whatever the window: the burst
/// retries until its deadline is reached, then abandons. A fully read answer that met the window
/// closed concludes; one that met it open retries, or, the deadline reached, is the burst's last,
/// forced by what kept the window open.
#[must_use]
pub(crate) fn quiescence_verdict(
    authority: &ProofAuthority, deadline: &Deadline, window: Window,
) -> QuiescenceVerdict {
    match (authority, deadline, window) {
        (ProofAuthority::Undischarged { .. }, Deadline::Armed(_), _) => QuiescenceVerdict::Retry,
        (ProofAuthority::Undischarged { denied }, Deadline::Reached, _) => {
            QuiescenceVerdict::Abandon { first_unread: Arc::clone(denied.first()) }
        }
        (ProofAuthority::Authoritative, _, Window::Closed) => {
            QuiescenceVerdict::Stable(StableReason::Natural)
        }
        (ProofAuthority::Authoritative, Deadline::Armed(_), Window::Open(_)) => {
            QuiescenceVerdict::Retry
        }
        (ProofAuthority::Authoritative, Deadline::Reached, Window::Open(by)) => {
            QuiescenceVerdict::Stable(StableReason::Forced(by))
        }
    }
}

impl PreFireBurst {
    /// The `TimerId` armed on this burst for `kind`, or `None` if the pre-fire shape doesn't carry
    /// a slot for `kind`.
    ///
    /// Pre-fire owns:
    /// - [`TimerKind::Settle`] — lives on [`PreFirePhase::Batching`] only; the field is absent in
    ///   `Verifying`/`Draining` and the arm returns `None`.
    /// - [`TimerKind::BurstDeadline`] — held by [`Deadline::Armed`]; `None` once
    ///   [`Deadline::Reached`].
    ///
    /// Consumed via the [`ActiveBurst`] / [`crate::model::WatchState`] delegation chain by the
    /// engine's stale-timer filter; each layer only enumerates the kinds its data shape can actually
    /// carry, so the type-impossible pairs fold to `None` at the leaf without a wildcard fallthrough.
    #[must_use]
    const fn timer_token(&self, kind: TimerKind) -> Option<TimerId> {
        match kind {
            TimerKind::Settle => match &self.phase {
                PreFirePhase::Batching { timer, .. } => Some(*timer),
                PreFirePhase::Verifying { .. } | PreFirePhase::Draining => None,
            },
            TimerKind::BurstDeadline => match self.deadline {
                Deadline::Armed(timer) => Some(timer),
                Deadline::Reached => None,
            },
        }
    }

    /// Construct a pre-fire burst — the single construction seam: born at `born`, its deadline armed
    /// on the `deadline` timer, told `named`, owing `owed`, its window `opened` by what asked it
    /// for quiet, if anything did. It rests for its first read by the rule every later rest takes
    /// ([`Self::rest`], under `settle`), on the timer `arm` schedules at the instant that read is
    /// due; a burst that reads at its birth sends that read over its first rest.
    ///
    /// Born fresh, always: it may read from its birth (`next_read`) and has read nothing unreadable.
    /// Those fields take no parameter precisely because *no* construction path may seed them — the
    /// no-bypass discipline applied to construction, mirroring [`PostFireBurst::new`].
    ///
    /// `fold_latched` *is* a parameter — the operator's birth consult
    /// ([`crate::model::Watch::is_absorb_window_live`] at the burst's birth instant), a computed
    /// construction value; its only in-life writer is the reverse-race retro-latch
    /// [`Self::latch_fold`].
    #[must_use]
    pub(crate) fn new(
        deadline: TimerId, named: EntryNotes, owed: PathScope, opened: Option<WindowOpening>,
        born: Instant, fold_latched: bool, settle: Duration, arm: impl FnOnce(Instant) -> TimerId,
    ) -> Self {
        let (reach, at) = rest(&named, opened.as_ref(), born, settle);
        Self {
            deadline: Deadline::Armed(deadline),
            phase: PreFirePhase::Batching { reach, timer: arm(at) },
            named,
            owed,
            unread: PathSet::new(),
            opened,
            next_read: born,
            fold_latched: FoldLatch::born(fold_latched),
        }
    }

    #[must_use]
    pub(crate) const fn phase(&self) -> &PreFirePhase {
        &self.phase
    }

    /// The read the burst rests for, and the instant it is due: a look at [`Self::next_read`], where
    /// one is owed ([`EntryNotes::owes_look`]) and comes before the window's close; the closing read
    /// at the close otherwise — a `settle` after the window last opened, and never before
    /// `next_read`; `next_read` itself where nothing has opened it. A look its pace holds past the
    /// close is the closing read's to take, which reads all that was said.
    #[must_use]
    pub(crate) fn rest(&self, settle: Duration) -> (Reach, Instant) {
        rest(&self.named, self.opened.as_ref(), self.next_read, settle)
    }

    /// The burst rests again for the read it takes next ([`Self::rest`], under `settle`), on the
    /// timer `arm` schedules at the instant that read is due: the rule it was born resting by
    /// ([`Self::new`]).
    pub(crate) fn rest_again(&mut self, settle: Duration, arm: impl FnOnce(Instant) -> TimerId) {
        let (reach, at) = self.rest(settle);
        self.phase = PreFirePhase::Batching { reach, timer: arm(at) };
    }

    /// The window an answer to the walk `sent` then meets: open, by what last opened it, where that
    /// was less than a `settle` before the walk was sent — the deadline took the walk early — or
    /// since; closed otherwise. A walk sent at its window's close whose answer reopened nothing meets
    /// it closed.
    #[must_use]
    pub(crate) fn window(&self, sent: Instant, settle: Duration) -> Window {
        match &self.opened {
            Some(WindowOpening { at, by, .. }) if *at + settle > sent => Window::Open(*by),
            Some(_) | None => Window::Closed,
        }
    }

    /// What a look sent now reads afresh: the chains of what it takes of [`Self::named`], the
    /// listings that moved and those that held what left.
    #[must_use]
    pub(crate) fn look(&self) -> PathScope {
        PathScope::Paths(self.named.look_chains().collect())
    }

    /// What a closing read sent now reads afresh: every chain [`Self::named`] holds, all the burst
    /// owes, and what the view holds that no watch speaks for — asked of `unwatched` only where the
    /// burst owes less than the whole subtree.
    #[must_use]
    pub(crate) fn closing_read(&self, unwatched: impl FnOnce() -> PathScope) -> PathScope {
        let PathScope::Paths(owed) = &self.owed else {
            return PathScope::Whole;
        };
        // Asked before a path is copied: a mask that leaves a class unannounced answers the whole
        // subtree, and what the burst holds is never cloned into a read that drops it.
        let PathScope::Paths(mut read) = unwatched() else {
            return PathScope::Whole;
        };
        read.union(owed.clone());
        read.union(self.named.chains());
        PathScope::Paths(read)
    }

    /// A read of `reach` is sent at `sent`, under `slot`: the walk rooted at `root`, to read
    /// `obligation`, which covers what it takes of what the burst was told ([`EntryNotes::take`]).
    pub(crate) fn send_read(
        &mut self, reach: Reach, slot: ProbeSlot, root: EntryPath, obligation: ProofObligation,
        sent: Instant,
    ) {
        self.phase = PreFirePhase::Verifying {
            reach,
            slot,
            root,
            covers: self.named.take(reach),
            obligation,
            sent,
        };
    }

    /// What the walk in flight covered is owed every later closing read: its answer read it. Nothing
    /// where no walk is out.
    pub(crate) fn owe_covers(&mut self) {
        if let PreFirePhase::Verifying { covers, .. } = &mut self.phase {
            self.owed.extend(std::mem::take(covers).chains());
        }
    }

    /// What the walk in flight covered is named again: it read none of it. Nothing where no walk is
    /// out.
    pub(crate) fn name_covers(&mut self) {
        if let PreFirePhase::Verifying { covers, .. } = &mut self.phase {
            self.named.union(std::mem::take(covers));
        }
    }

    /// The burst concluded on its walk's answer, and its run is held back.
    pub(crate) fn drain(&mut self) {
        // A conclusion is a walk's answer's, so the phase it leaves is `Verifying`. `Draining` holds
        // no slot whose drop would catch a write from another phase, so the assert does.
        debug_assert!(
            matches!(self.phase, PreFirePhase::Verifying { .. }),
            "drain off a phase that answered no walk: {:?}",
            self.phase,
        );
        self.phase = PreFirePhase::Draining;
    }

    /// Set the fold latch — the retro-latch leaf of the [`ActiveBurst::latch_fold`] cascade. Set-only
    /// (monotone) and idempotent: an operator arming a window over an already-running pre-fire burst
    /// flips it once and a re-arm is a no-op. The sole in-life writer of `Self::fold_latched`;
    /// construction sets the field directly from the birth consult. Total `&mut self`, no phase gate
    /// — the latch's lifetime is the burst's lifetime.
    pub(super) const fn latch_fold(&mut self) {
        self.fold_latched.latch();
    }

    /// The burst concluded by `reason`, and ends: its closing read proved all it owes, but where a
    /// read found motion no event had said ([`WindowTrigger::Surprise`]) and the deadline cut its
    /// window short — nothing will announce the next motion there, so it stays owed, for the burst
    /// it restarts.
    pub(crate) fn discharge(&mut self, reason: StableReason) {
        if reason != StableReason::Forced(WindowTrigger::Surprise) {
            self.owed = PathScope::default();
        }
    }

    /// What the burst leaves the burst it restarts, taken: what it was told and owes, as its
    /// conclusion discharged them or a park emptied them, and its window.
    fn take_residual(&mut self) -> Residual {
        Residual {
            named: std::mem::take(&mut self.named),
            owed: std::mem::take(&mut self.owed),
            opened: self.opened.take(),
        }
    }

    /// Typed move from pre-fire to post-fire — the fire transition.
    ///
    /// What the burst leaves crosses as the residual, with no window: a window measures quiet since
    /// a read, and the run stands between this burst's reads and the next. The rest is dropped, by
    /// being left out of the [`PostFireBurst::new`] construction:
    /// - `deadline` — an armed timer lazy-drops by [`ActiveBurst::timer_token`]'s post-fire arm once
    ///   it expires post-fire: the rebase is one read, bounded by its walk alone.
    /// - The pre-fire walk's root — homed on [`PreFirePhase::Verifying`]'s payload, so it dies with
    ///   the pre-fire phase.
    /// - `unread` and `next_read` — the pre-fire reads' own record and pace.
    /// - `fold_latched` — pre-fire-only. A fold *replaces* the fire, so a latched burst must never
    ///   reach this move; the entry `debug_assert` is the structural dual of the conclusion's fold,
    ///   fail-stopping a routing bug. Post-fire has no latch.
    ///
    /// `run` holds at least one Effect, so a post-fire burst is born awaiting a completion.
    ///
    /// Sole production caller: `transition_to_awaiting` in `burst.rs`.
    #[must_use]
    pub(crate) fn into_post_fire(mut self, run: Run) -> PostFireBurst {
        debug_assert!(
            !self.fold_latched.is_latched(),
            "into_post_fire: fold-latched burst must not fire — a latched \
             conclusion folds (silent baseline advance), never crosses the fire \
             boundary",
        );
        PostFireBurst::new(
            PostFirePhase::Awaiting(run),
            Residual { opened: None, ..self.take_residual() },
        )
    }
}

/// [`PreFireBurst::rest`]'s rule, over the fields it reads: one body, so a burst is born resting by
/// it before the burst exists to ask.
fn rest(
    named: &EntryNotes, opened: Option<&WindowOpening>, next_read: Instant, settle: Duration,
) -> (Reach, Instant) {
    let close = opened.map_or(next_read, |opened| (opened.at + settle).max(next_read));
    if named.owes_look() && next_read < close {
        (Reach::Look, next_read)
    } else {
        (Reach::Close, close)
    }
}

impl PostFireBurst {
    /// Construct a post-fire burst — the single construction seam.
    ///
    /// Born fresh, always: its run has failed nothing and absorbed nothing, so neither takes a
    /// parameter — the no-bypass discipline applied to construction.
    ///
    /// Sole production caller: [`PreFireBurst::into_post_fire`] (the typed fire move).
    #[must_use]
    pub(super) const fn new(phase: PostFirePhase, residual: Residual) -> Self {
        Self {
            phase,
            failed: PathScope::Paths(PathSet::new()),
            absorbed: PathScope::Paths(PathSet::new()),
            residual,
        }
    }

    #[must_use]
    pub(crate) const fn phase(&self) -> &PostFirePhase {
        &self.phase
    }

    /// The run absorbs what `note` says; the whole subtree holds it already.
    pub(crate) fn absorb(&mut self, note: &EntryNote) {
        if let PathScope::Paths(absorbed) = &mut self.absorbed {
            absorbed.insert(note.chain());
        }
    }

    /// What the rebase sent now reads afresh: what the run absorbed, all the residual owes, and what
    /// the view holds that no watch speaks for — asked of `unwatched` only where less than the whole
    /// subtree is owed already. Empty where the run left nothing to read. What the residual names
    /// is not read: the burst it restarts is told it, and reads it.
    #[must_use]
    pub(crate) fn rebase(&self, unwatched: impl FnOnce() -> PathScope) -> PathScope {
        let (PathScope::Paths(absorbed), PathScope::Paths(owed)) =
            (&self.absorbed, &self.residual.owed)
        else {
            return PathScope::Whole;
        };
        // Asked before a path is copied, as `PreFireBurst::closing_read` asks.
        let PathScope::Paths(mut read) = unwatched() else {
            return PathScope::Whole;
        };
        read.union(absorbed.clone());
        read.union(owed.clone());
        PathScope::Paths(read)
    }

    /// The run is over, and its one read is sent at `sent` under `slot`: the walk rooted at `root`,
    /// to read `obligation`. The run it awaited, counted out, drops here.
    pub(crate) fn send_rebase(
        &mut self, slot: ProbeSlot, root: EntryPath, obligation: ProofObligation, sent: Instant,
    ) {
        self.phase = PostFirePhase::Rebasing { slot, root, obligation, sent };
    }

    /// What the baseline keeps where it moves now ([`crate::model::Watch::rebase_baseline`]): at
    /// the run's last completion, what the run failed, the view being the tree the fire was decided
    /// on; at the rebase's answer, also every path the residual holds as it was said — a listing, a
    /// file, a departure, each its own entry — and all it owes: the burst it restarts reads them,
    /// and runs where they differ.
    #[must_use]
    pub(super) fn kept(&self) -> Cow<'_, PathScope> {
        match &self.phase {
            PostFirePhase::Awaiting(_) => Cow::Borrowed(&self.failed),
            PostFirePhase::Rebasing { .. } => {
                let Residual { named, owed, .. } = &self.residual;
                let mut kept = self.failed.clone();
                kept.union(owed.clone());
                kept.extend(
                    named
                        .listings
                        .iter()
                        .chain(named.files.iter())
                        .chain(named.gone.iter())
                        .cloned()
                        .collect(),
                );
                Cow::Owned(kept)
            }
        }
    }

    /// Apply the completion of the Effect minted `correlation`, which ended as `outcome` says,
    /// returning its verdict: the awaited [`Run`] counts it, and where it failed, what it was handed
    /// joins [`Self::failed`], read under `base`: its file's path, or the whole subtree for a subtree
    /// run's. `Rebasing` awaits none, and a completion no run awaits joins nothing.
    #[must_use]
    fn note_effect_completion(
        &mut self, correlation: CorrelationId, outcome: EffectOutcome, base: &Path,
    ) -> AwaitVerdict {
        let PostFirePhase::Awaiting(run) = &mut self.phase else {
            return AwaitVerdict::Unawaited;
        };
        let verdict = run.note(correlation, outcome);
        if let EffectOutcome::Failed(_) = outcome
            && !matches!(verdict, AwaitVerdict::Unawaited)
        {
            match run.file(correlation) {
                Some(file) => {
                    if let PathScope::Paths(failed) = &mut self.failed {
                        failed.insert(Arc::from(file.under(base)));
                    }
                }
                None => self.failed = PathScope::Whole,
            }
        }
        verdict
    }
}

impl Residual {
    /// Nothing said and nothing owed: no burst is restarted from it.
    #[must_use]
    pub(crate) fn is_empty(&self) -> bool {
        self.named.is_empty() && self.owed.is_empty()
    }

    /// The burst that restarts from this residual, born at `now` as every pre-fire burst is
    /// ([`PreFireBurst::new`]): its deadline armed on `deadline`, resting for its first read on the
    /// timer `arm` schedules, and the `absorb` window consulted afresh (`fold_latched`). It is told
    /// what was said, and owes what is owed and `parked` — the caller's drained standing obligation,
    /// which an unread rebase has just filled with what its run absorbed.
    ///
    /// Its window opens at `now`, by a surprise, where it owes anything: no event will announce what
    /// is owed, so its quiet counts from the read that ends here. Otherwise it opens where the
    /// residual's did — a forced conclusion's own window, or the last thing said after a run's exit
    /// — and at `now`, by an event, where neither did: no window crosses a run. A window it opens
    /// itself was opened by no one entry.
    #[must_use]
    pub(crate) fn into_pre_fire(
        self, parked: PathScope, deadline: TimerId, now: Instant, fold_latched: bool,
        settle: Duration, arm: impl FnOnce(Instant) -> TimerId,
    ) -> PreFireBurst {
        let Self { named, mut owed, opened } = self;
        owed.union(parked);
        let opened = if owed.is_empty() {
            opened.unwrap_or(WindowOpening { at: now, by: WindowTrigger::Event, path: None })
        } else {
            WindowOpening { at: now, by: WindowTrigger::Surprise, path: None }
        };
        PreFireBurst::new(deadline, named, owed, Some(opened), now, fold_latched, settle, arm)
    }
}

impl ActiveBurst {
    /// Delegate to the pre-fire burst, which holds every timer a burst arms: [`Self::PostFire`] holds
    /// none, its run bounded by each command's own deadline and its read by its walk.
    #[must_use]
    pub(super) const fn timer_token(&self, kind: TimerKind) -> Option<TimerId> {
        match self {
            Self::PreFire(burst) => burst.timer_token(kind),
            Self::PostFire(_) => None,
        }
    }

    /// Delegate to the post-fire run; [`Self::PreFire`] carries no fire, folding to
    /// [`AwaitVerdict::Unawaited`] — same shape-fold as [`Self::timer_token`], no wildcard.
    #[must_use]
    pub(super) fn note_effect_completion(
        &mut self, correlation: CorrelationId, outcome: EffectOutcome, base: &Path,
    ) -> AwaitVerdict {
        match self {
            Self::PostFire(burst) => burst.note_effect_completion(correlation, outcome, base),
            Self::PreFire(_) => AwaitVerdict::Unawaited,
        }
    }

    /// What the live burst owes a read where its walk read nothing, as one obligation — the lifecycle
    /// layer of the park cascade ([`crate::model::Watch::park_burst_evidence`]), wildcard-free as
    /// [`Self::timer_token`] is:
    ///
    /// - `PreFire ⇒` its `named`, its `owed` and what a walk in flight covers, taken: what an earlier
    ///   burst was told is not the next one's announcement.
    /// - `PostFire ⇒` what its run absorbed, taken: the rest its rebase was sent for is read again
    ///   anyway — what the residual owes by the burst it restarts, what no watch speaks for by every
    ///   closing read.
    ///
    /// Its one reader is the park edge, which ends the burst at once, so the emptied store never
    /// feeds another read.
    #[must_use]
    pub(super) fn take_evidence(&mut self) -> PathScope {
        match self {
            Self::PreFire(burst) => {
                let mut evidence = std::mem::take(&mut burst.owed);
                evidence.extend(std::mem::take(&mut burst.named).chains());
                if let PreFirePhase::Verifying { covers, .. } = &mut burst.phase {
                    evidence.extend(std::mem::take(covers).chains());
                }
                evidence
            }
            Self::PostFire(burst) => std::mem::take(&mut burst.absorbed),
        }
    }

    /// What the live burst leaves the burst it restarts, taken — the lifecycle layer of the end's
    /// cascade ([`crate::model::Watch::take_burst_residual`]), wildcard-free as
    /// [`Self::take_evidence`] is: a pre-fire burst's own `named`, `owed` and window, as its
    /// conclusion discharged them or a park emptied them; a post-fire burst's residual.
    ///
    /// Its one reader is the end, which replaces the burst at once.
    #[must_use]
    pub(super) fn take_residual(&mut self) -> Residual {
        match self {
            Self::PreFire(burst) => burst.take_residual(),
            Self::PostFire(burst) => std::mem::take(&mut burst.residual),
        }
    }

    /// Drive the fold latch onto the live pre-fire burst — the lifecycle layer of the retro-latch
    /// cascade. **Asymmetric**, the mirror image of [`Self::note_effect_completion`]: the latch lives
    /// on [`PreFireBurst`] only, so `PreFire ⇒ set` and `PostFire ⇒ no-op` (a post-fire burst has
    /// already crossed the fire boundary — there is no pre-fire consequence left to fold).
    /// Wildcard-free, so a future [`Self`] variant is a compile error, not a silent miss.
    pub(super) const fn latch_fold(&mut self) {
        match self {
            Self::PreFire(burst) => burst.latch_fold(),
            Self::PostFire(_) => {}
        }
    }
}

/// Which of a pre-fire burst's two timers a heap entry is, carried beside its [`TimerId`] onto its
/// expiry: the kind routes the expiry, and the id says whether the burst still holds the timer.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum TimerKind {
    /// The read a resting burst waits for is due.
    Settle,
    /// The burst's bound: the next answer that read is its last.
    BurstDeadline,
}

#[cfg(test)]
mod tests {
    use super::{
        ActiveBurst, AwaitVerdict, Deadline, EntryNote, EntryNotes, Failures, PathScope, PathSet,
        PostFireBurst, PreFireBurst, PreFirePhase, QuiescenceVerdict, Reach, Residual, Run, RunEnd,
        StableReason, TimerKind, Window, WindowOpening, WindowTrigger, quiescence_verdict,
    };
    use crate::model::probe::ProbeSlot;
    use crate::testkit::{batching_burst, held, path_set, rebasing, run, timer};
    use specter_core::testkit::entry_path;
    use specter_core::{
        CorrelationId, EffectOutcome, EntryPath, ProofAuthority, ProofObligation, Termination,
    };
    use std::num::NonZeroU32;
    use std::path::Path;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    const SETTLE: Duration = Duration::from_millis(100);

    fn non_zero(count: u32) -> NonZeroU32 {
        NonZeroU32::new(count).expect("a count of commands is never zero")
    }

    /// Settle on Batching returns the carried token.
    #[test]
    fn timer_token_settle_on_batching_returns_its_timer() {
        let burst = batching_burst(timer(7), timer(99));
        assert_eq!(burst.timer_token(TimerKind::Settle), Some(timer(7)));
    }

    /// `BurstDeadline` on any pre-fire phase returns the burst's deadline while it is armed, and
    /// nothing once it is reached.
    #[test]
    fn timer_token_burst_deadline_lives_on_every_pre_fire_phase_until_reached() {
        let sent = Instant::now();
        for phase in [
            PreFirePhase::Batching { reach: Reach::Close, timer: timer(1) },
            PreFirePhase::Verifying {
                reach: Reach::Close,
                slot: ProbeSlot::default(),
                root: EntryPath::BASE,
                covers: EntryNotes::default(),
                obligation: ProofObligation::WholeSubtree,
                sent,
            },
            PreFirePhase::Draining,
        ] {
            let mut burst = PreFireBurst { phase, ..batching_burst(timer(42), timer(42)) };
            assert_eq!(burst.timer_token(TimerKind::BurstDeadline), Some(timer(42)));
            burst.deadline = Deadline::Reached;
            assert_eq!(burst.timer_token(TimerKind::BurstDeadline), None);
        }
    }

    /// Settle on non-Batching pre-fire phases returns None — the field is structurally absent.
    #[test]
    fn timer_token_settle_is_none_on_verifying_or_draining() {
        for phase in [
            PreFirePhase::Verifying {
                reach: Reach::Close,
                slot: ProbeSlot::default(),
                root: EntryPath::BASE,
                covers: EntryNotes::default(),
                obligation: ProofObligation::WholeSubtree,
                sent: Instant::now(),
            },
            PreFirePhase::Draining,
        ] {
            let burst = PreFireBurst { phase, ..batching_burst(timer(42), timer(42)) };
            assert!(burst.timer_token(TimerKind::Settle).is_none());
        }
    }

    /// [`quiescence_verdict`]'s five rows: a walk that could not read retries while the deadline is
    /// armed and abandons, naming the first directory in path order, once it is reached — whatever
    /// the window; a fully read answer concludes where it met the window closed, deadline or not,
    /// retries where it met it open, and is forced by what opened it once the deadline is reached.
    #[test]
    fn quiescence_verdict_folds_five_rows() {
        let undischarged = ProofAuthority::certify(
            ["b/denied", "a/denied"].into_iter().map(|p| Arc::from(Path::new(p))).collect(),
        );
        let (armed, reached) = (Deadline::Armed(timer(1)), Deadline::Reached);
        let open = Window::Open(WindowTrigger::Surprise);
        for window in [Window::Closed, open] {
            assert_eq!(quiescence_verdict(&undischarged, &armed, window), QuiescenceVerdict::Retry);
            assert_eq!(
                quiescence_verdict(&undischarged, &reached, window),
                QuiescenceVerdict::Abandon { first_unread: Arc::from(Path::new("a/denied")) },
            );
        }
        let read = ProofAuthority::Authoritative;
        for deadline in [armed, reached] {
            assert_eq!(
                quiescence_verdict(&read, &deadline, Window::Closed),
                QuiescenceVerdict::Stable(StableReason::Natural),
            );
        }
        assert_eq!(quiescence_verdict(&read, &armed, open), QuiescenceVerdict::Retry);
        assert_eq!(
            quiescence_verdict(&read, &reached, open),
            QuiescenceVerdict::Stable(StableReason::Forced(WindowTrigger::Surprise)),
        );
    }

    /// A pre-fire burst answers for the timers it holds, and a post-fire one holds none.
    #[test]
    fn active_burst_timer_token_dispatches_by_lifecycle() {
        let batching = ActiveBurst::PreFire(Box::new(batching_burst(timer(3), timer(4))));
        assert_eq!(batching.timer_token(TimerKind::Settle), Some(timer(3)));
        assert_eq!(batching.timer_token(TimerKind::BurstDeadline), Some(timer(4)));

        let awaiting = ActiveBurst::PostFire(Box::new(
            batching_burst(timer(1), timer(1)).into_post_fire(run(1, 1)),
        ));
        assert!(awaiting.timer_token(TimerKind::Settle).is_none());
        assert!(awaiting.timer_token(TimerKind::BurstDeadline).is_none());
    }

    /// A run counts each completion of an Effect it minted down to its end, which hands over how
    /// its commands ended: how many there were, how many failed, and how the last of those ended. A
    /// completion it did not mint — before its first or past its last — counts nothing, nor does
    /// one once it has ended. A run is born with every Effect out.
    #[test]
    fn a_run_counts_to_its_end() {
        let run = run(5, 3);
        assert_eq!((run.len(), run.outstanding()), (non_zero(3), 3));
        let mut burst = batching_burst(timer(1), timer(1)).into_post_fire(run);
        let mut complete = |number, outcome| {
            burst.note_effect_completion(CorrelationId::from(number), outcome, Path::new("/w"))
        };
        assert_eq!(complete(4, EffectOutcome::Ok), AwaitVerdict::Unawaited, "before its first");
        assert_eq!(complete(8, EffectOutcome::Ok), AwaitVerdict::Unawaited, "past its last");
        let exited = EffectOutcome::Failed(Termination::Exit { code: 1 });
        assert_eq!(complete(5, exited), AwaitVerdict::Decremented);
        assert_eq!(complete(6, EffectOutcome::Ok), AwaitVerdict::Decremented);
        let failures = Failures { count: non_zero(2), last: Termination::Signal { signal: 15 } };
        let end = RunEnd { commands: non_zero(3), failures: Some(failures) };
        let signalled = EffectOutcome::Failed(Termination::Signal { signal: 15 });
        assert_eq!(complete(7, signalled), AwaitVerdict::Ended(end));
        assert_eq!(complete(7, EffectOutcome::Ok), AwaitVerdict::Unawaited, "the run has ended");
    }

    /// What a failed Effect was handed joins what the run failed where its run counts it, read under
    /// the base: a per-file Effect's file there, the base itself for its own entry, and a subtree
    /// Effect's the whole subtree. A failure no run awaits joins nothing, nor does an Effect that
    /// exited Ok.
    #[test]
    fn note_effect_completion_joins_what_failed_where_its_run_counts_it() {
        let base = Path::new("/w");
        let failed = EffectOutcome::Failed(Termination::Exit { code: 1 });
        let files = ["", "a", "d/b"].map(entry_path).into();
        let run = Run::with_files(CorrelationId::from(5), files).expect("three files");
        let mut per_file = batching_burst(timer(1), timer(1)).into_post_fire(run);
        for (number, outcome) in [(5, failed), (9, failed), (6, EffectOutcome::Ok), (7, failed)] {
            let _ = per_file.note_effect_completion(CorrelationId::from(number), outcome, base);
        }
        let PathScope::Paths(paths) = &per_file.failed else {
            panic!("a per-file run fails its files alone: {:?}", per_file.failed);
        };
        assert_eq!(held(paths), [Path::new("/w"), Path::new("/w/d/b")]);

        let run = Run::new(CorrelationId::from(1));
        let mut subtree = batching_burst(timer(1), timer(1)).into_post_fire(run);
        let _ = subtree.note_effect_completion(CorrelationId::from(1), failed, base);
        assert!(matches!(subtree.failed, PathScope::Whole));
    }

    /// `Rebasing` awaits no run, so a completion there counts nothing.
    #[test]
    fn note_effect_completion_on_rebasing_is_unawaited() {
        let mut burst = PostFireBurst::new(rebasing(), Residual::default());
        assert_eq!(
            burst.note_effect_completion(
                CorrelationId::from(1),
                EffectOutcome::Ok,
                Path::new("/w")
            ),
            AwaitVerdict::Unawaited
        );
    }

    /// A run absorbs each thing said as the chain a walk reads for it — a listing and a file at their
    /// own paths, a departure at the listing that held it — and the whole subtree holds any.
    #[test]
    fn a_run_absorbs_what_is_said_as_the_chain_a_walk_reads_for_it() {
        let at = |path: &str| Arc::from(Path::new(path));
        let mut burst = batching_burst(timer(1), timer(1)).into_post_fire(run(1, 1));
        burst.absorb(&EntryNote::Listing(at("/w/d")));
        burst.absorb(&EntryNote::File(at("/w/f")));
        burst.absorb(&EntryNote::Gone(at("/w/g/gone")));
        let chains = ["/w/d", "/w/f", "/w/g"].map(Path::new);
        assert!(matches!(&burst.absorbed, PathScope::Paths(absorbed) if held(absorbed) == chains));

        burst.absorbed = PathScope::Whole;
        burst.absorb(&EntryNote::File(at("/w/f")));
        assert!(matches!(burst.absorbed, PathScope::Whole));
    }

    /// The rebase reads what the run absorbed, all the residual owes and what no watch speaks for.
    /// What the residual names is the restart's to read: a run that left none of the three reads
    /// nothing.
    #[test]
    fn the_rebase_reads_what_was_absorbed_what_the_residual_owes_and_what_is_unwatched() {
        let mut burst = batching_burst(timer(1), timer(1)).into_post_fire(run(1, 1));
        burst.residual.named = files_said(&["named"]);
        assert!(burst.rebase(PathScope::default).is_empty(), "what the residual names is not read");

        burst.absorb(&EntryNote::File(Arc::from(Path::new("/w/absorbed"))));
        burst.residual.owed = PathScope::Paths(path_set(&["/w/owed"]));
        let read = burst.rebase(|| PathScope::Paths(path_set(&["/w/unwatched"])));
        let all = ["/w/absorbed", "/w/owed", "/w/unwatched"].map(Path::new);
        assert!(matches!(&read, PathScope::Paths(read) if held(read) == all), "{read:?}");
    }

    /// The rebase reads the whole subtree where the run absorbed it, where the residual owes it,
    /// and where no watch speaks for it — which it asks only where neither of the first two holds.
    #[test]
    fn the_rebase_reads_the_whole_subtree_where_any_of_its_terms_is_whole() {
        let unasked = || -> PathScope { panic!("the whole subtree is owed already") };
        let mut absorbed = batching_burst(timer(1), timer(1)).into_post_fire(run(1, 1));
        absorbed.absorbed = PathScope::Whole;
        assert!(matches!(absorbed.rebase(unasked), PathScope::Whole));
        let mut owed = batching_burst(timer(1), timer(1)).into_post_fire(run(1, 1));
        owed.residual.owed = PathScope::Whole;
        assert!(matches!(owed.rebase(unasked), PathScope::Whole));
        assert!(matches!(
            batching_burst(timer(1), timer(1))
                .into_post_fire(run(1, 1))
                .rebase(|| PathScope::Whole),
            PathScope::Whole
        ));
    }

    /// What was said of `/w/<file>` for each of `files`: the residual a fire's tail notes.
    fn files_said(files: &[&str]) -> EntryNotes {
        let mut named = EntryNotes::default();
        for file in files {
            named.note(EntryNote::File(Arc::from(Path::new("/w").join(file))));
        }
        named
    }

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

    /// [`PreFireBurst::rest`]'s rule, row by row: a look at the pace where one is owed and comes
    /// before the window's close, and the close otherwise, never before the pace.
    #[test]
    fn rest_takes_a_look_where_one_is_owed_before_the_close() {
        let born = Instant::now();
        let mut burst = batching_burst(timer(1), timer(2));
        burst.next_read = born;
        burst.opened = Some(WindowOpening { at: born, by: WindowTrigger::Event, path: None });
        assert_eq!(burst.rest(SETTLE), (Reach::Close, born + SETTLE), "no look owed: the close");

        burst.named.note(EntryNote::Listing(Arc::from(Path::new("/w"))));
        assert_eq!(burst.rest(SETTLE), (Reach::Look, born), "a look owed, before the close");

        burst.next_read = born + SETTLE * 2;
        assert_eq!(
            burst.rest(SETTLE),
            (Reach::Close, born + SETTLE * 2),
            "a look the pace holds past the close is the close's, at the pace",
        );
    }

    /// A burst is born resting by the rule: told a listing's event, for a look at once.
    #[test]
    fn a_burst_told_a_listing_is_born_resting_for_a_look_at_once() {
        let born = Instant::now();
        let mut named = EntryNotes::default();
        named.note(EntryNote::Listing(Arc::from(Path::new("/w"))));
        let mut armed = None;

        let burst = PreFireBurst::new(
            timer(1),
            named,
            PathScope::default(),
            Some(WindowOpening { at: born, by: WindowTrigger::Event, path: None }),
            born,
            false,
            SETTLE,
            |at| {
                armed = Some(at);
                timer(2)
            },
        );

        assert!(matches!(
            burst.phase,
            PreFirePhase::Batching { reach: Reach::Look, timer: t } if t == timer(2)
        ));
        assert_eq!(armed, Some(born));
    }

    /// A burst restarted from what was said alone is told it, is Standard, owes nothing, and opens
    /// its window at its birth by an event: no window crosses a run. Told files alone, it rests for
    /// that window's close, opened by no one entry.
    #[test]
    fn a_restart_from_what_was_said_opens_at_its_birth() {
        let now = Instant::now();
        let mut armed = None;
        let burst = Residual { named: files_said(&["c1", "c2"]), ..Residual::default() }
            .into_pre_fire(PathScope::default(), timer(7), now, false, SETTLE, |at| {
                armed = Some(at);
                timer(8)
            });
        assert_eq!(burst.deadline, Deadline::Armed(timer(7)));
        assert!(matches!(
            burst.phase,
            PreFirePhase::Batching { reach: Reach::Close, timer: t } if t == timer(8)
        ));
        assert_eq!(armed, Some(now + SETTLE), "the close, a settle after its birth");
        assert_eq!(held(&burst.named.files), [Path::new("/w/c1"), Path::new("/w/c2")]);
        assert!(burst.owed.is_empty());
        assert_eq!(
            burst.opened,
            Some(WindowOpening { at: now, by: WindowTrigger::Event, path: None })
        );
    }

    /// Where the residual's window opened — a forced conclusion's own, or the last thing said after
    /// a run's exit — the restart's opens, at the same entry, and closes a settle after.
    #[test]
    fn a_restart_opens_where_its_residuals_window_did() {
        let born = Instant::now();
        let said = WindowOpening {
            at: born,
            by: WindowTrigger::Event,
            path: Some(Arc::from(Path::new("/w/c1"))),
        };
        let now = born + SETTLE / 2;
        let mut armed = None;
        let burst = Residual {
            named: files_said(&["c1"]),
            opened: Some(said.clone()),
            ..Residual::default()
        }
        .into_pre_fire(PathScope::default(), timer(1), now, false, SETTLE, |at| {
            armed = Some(at);
            timer(2)
        });
        assert_eq!(burst.opened, Some(said));
        assert_eq!(armed, Some(born + SETTLE));
    }

    /// What is owed — the residual's own, or what was parked — no event will announce: the restart
    /// owes it, and its window opens at its birth by a surprise, at no one entry, wherever and at
    /// whichever the residual's opened.
    #[test]
    fn a_restart_that_owes_anything_opens_at_its_birth_by_a_surprise() {
        let born = Instant::now();
        let said = WindowOpening {
            at: born,
            by: WindowTrigger::Event,
            path: Some(Arc::from(Path::new("/w/c2"))),
        };
        let now = born + SETTLE / 2;
        let owing = Residual {
            owed: PathScope::Paths(path_set(&["/w/c1"])),
            opened: Some(said.clone()),
            ..Residual::default()
        }
        .into_pre_fire(PathScope::default(), timer(1), now, false, SETTLE, |_| timer(2));
        assert!(
            matches!(&owing.owed, PathScope::Paths(owed) if held(owed) == [Path::new("/w/c1")])
        );
        assert_eq!(
            owing.opened,
            Some(WindowOpening { at: now, by: WindowTrigger::Surprise, path: None })
        );

        let parked =
            Residual { named: files_said(&["c2"]), opened: Some(said), ..Residual::default() }
                .into_pre_fire(PathScope::Whole, timer(1), now, false, SETTLE, |_| timer(2));
        assert!(matches!(parked.owed, PathScope::Whole), "it owes what was parked");
        assert_eq!(
            parked.opened,
            Some(WindowOpening { at: now, by: WindowTrigger::Surprise, path: None })
        );
        assert_eq!(held(&parked.named.files), [Path::new("/w/c2")], "and is told what was said");
    }

    /// A conclusion proved all its burst owes, but where a surprise held its window open to the
    /// deadline; what was said since its read was sent stays, whatever concluded it.
    #[test]
    fn a_conclusion_discharges_what_it_owes_but_where_a_surprise_forced_it() {
        for (reason, still_owed) in [
            (StableReason::Natural, false),
            (StableReason::Forced(WindowTrigger::Event), false),
            (StableReason::Forced(WindowTrigger::Surprise), true),
        ] {
            let mut burst = batching_burst(timer(1), timer(2));
            burst.named = files_said(&["c1"]);
            burst.owed = PathScope::Paths(path_set(&["/w/c0"]));
            burst.discharge(reason);
            assert_eq!(!burst.owed.is_empty(), still_owed, "{reason:?}");
            assert_eq!(held(&burst.named.files), [Path::new("/w/c1")], "{reason:?}");
        }
    }

    /// The fire carries what the burst holds as the residual, and no window.
    #[test]
    fn the_fire_carries_what_the_burst_holds_and_no_window() {
        let mut burst = batching_burst(timer(1), timer(2));
        burst.named = files_said(&["c1"]);
        burst.owed = PathScope::Paths(path_set(&["/w/c0"]));
        burst.opened =
            Some(WindowOpening { at: Instant::now(), by: WindowTrigger::Event, path: None });
        let fired = burst.into_post_fire(run(1, 1));
        assert_eq!(held(&fired.residual.named.files), [Path::new("/w/c1")]);
        assert!(matches!(
            &fired.residual.owed,
            PathScope::Paths(owed) if held(owed) == [Path::new("/w/c0")]
        ));
        assert_eq!(fired.residual.opened, None, "no window crosses a run");
    }

    /// The baseline keeps what the run failed at its last completion, and at the rebase's answer
    /// every path the residual holds too, as it was said: a departure keeps its own entry.
    #[test]
    fn the_rebase_keeps_what_failed_and_every_path_the_residual_holds() {
        let at = |path: &str| Arc::from(Path::new(path));
        let mut burst = batching_burst(timer(1), timer(1)).into_post_fire(run(1, 1));
        burst.failed = PathScope::Paths(path_set(&["/w/failed"]));
        burst.residual.named.note(EntryNote::Listing(at("/w/d")));
        burst.residual.named.note(EntryNote::File(at("/w/f")));
        burst.residual.named.note(EntryNote::Gone(at("/w/d/gone")));
        burst.residual.owed = PathScope::Paths(path_set(&["/w/owed"]));
        assert!(
            matches!(
                &*burst.kept(),
                PathScope::Paths(kept) if held(kept) == [Path::new("/w/failed")]
            ),
            "the run's last completion keeps what failed alone",
        );
        burst.phase = rebasing();
        let at_the_rebase = ["/w/d", "/w/d/gone", "/w/f", "/w/failed", "/w/owed"].map(Path::new);
        assert!(matches!(&*burst.kept(), PathScope::Paths(kept) if held(kept) == at_the_rebase));
        burst.residual.owed = PathScope::Whole;
        assert!(
            matches!(*burst.kept(), PathScope::Whole),
            "a residual owing the whole subtree keeps it"
        );
    }

    /// A fold *replaces* the fire, so a latched pre-fire burst must never reach the fire move.
    /// `into_post_fire`'s entry `debug_assert` is the structural dual of the conclusion's fold —
    /// reaching it means a routing bug let a latched burst cross the fire boundary. Debug-only: the
    /// assert is compiled out in release.
    #[test]
    #[cfg_attr(not(debug_assertions), ignore = "debug_assert! is compiled out in release")]
    #[should_panic(expected = "fold-latched burst must not fire")]
    fn into_post_fire_panics_on_latched_burst_in_debug() {
        let mut burst = batching_burst(timer(7), timer(99));
        burst.latch_fold();
        let _ = burst.into_post_fire(run(1, 1));
    }

    /// A restart threads the `absorb` window's birth consult: a window still live folds the burst
    /// it restarts.
    #[test]
    fn a_restart_threads_the_fold_latch() {
        let burst = Residual { named: files_said(&["c1"]), ..Residual::default() }.into_pre_fire(
            PathScope::default(),
            timer(1),
            Instant::now(),
            true,
            SETTLE,
            |_| timer(2),
        );
        assert!(burst.fold_latched.is_latched());
    }

    /// [`super::reopens`]' table, row by row, over the diffs `diff_dir_pair` makes of two listings
    /// of `/w`.
    mod reopens {
        use super::super::{
            EntryNote, EntryNotes, PathScope, WindowReopening, WindowTrigger, reopens,
        };
        use crate::model::snapshot::TreeSnapshot;
        use compact_str::CompactString;
        use specter_core::{
            ChildEntry, ClassSet, Diff, DirChild, DirMetadata, DirSnapshot, EntryKind, FsIdentity,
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
                Some(&TreeSnapshot::Dir(prior)),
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
                by: WindowTrigger::Event,
                owed: super::PathSet::new(),
                path: Some(at(relative)),
            }
        }

        /// Reopened by a surprise, at the entry `relative`, owing `owed`.
        fn by_a_surprise(relative: &str, owed: &[&str]) -> WindowReopening {
            WindowReopening {
                by: WindowTrigger::Surprise,
                owed: owed.iter().map(|owed_relative| at(owed_relative)).collect(),
                path: Some(at(relative)),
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
        /// is sorted as itself alone.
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

        /// Over no view every entry is seen for the first time and none could have been announced:
        /// the window reopens as an event's, at no one entry, owing nothing; a first read that shows
        /// nothing reopens nothing.
        #[test]
        fn a_read_over_no_view_reopens_by_an_event() {
            let over_none = |answer: Arc<DirSnapshot>| {
                reopens(
                    &Diff::all_created(&answer),
                    Path::new("/w"),
                    None,
                    &TreeSnapshot::Dir(answer),
                    [&EntryNotes::default(), &EntryNotes::default()],
                    &PathScope::default(),
                    ClassSet::SUBTREE_CHANGES,
                )
            };
            assert_eq!(
                over_none(listing(1, &[("f", file(2, 1))])),
                Some(WindowReopening {
                    by: WindowTrigger::Event,
                    owed: super::PathSet::new(),
                    path: None
                })
            );
            assert_eq!(over_none(listing(1, &[])), None);
        }
    }
}
