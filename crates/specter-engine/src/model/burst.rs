//! One fire cycle of a watch: its two sides across the fire, the edges that write their phases, the
//! instants it acts at, and the verdict a walk's answer folds to.

use crate::model::debt::{EntryNote, EntryNotes, PathScope, PathSet};
use crate::model::probe::ProbeSlot;
use specter_core::{
    CorrelationId, EffectOutcome, EntryPath, Failures, ProofAuthority, ProofObligation, SettleSpec,
    WindowOrigin, WindowTrigger,
};
use std::borrow::Cow;
use std::num::NonZeroU32;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// One fire cycle, split by the fire-transition boundary.
///
/// A burst lives `Idle → Active(ActiveBurst) → Idle`. The fire transition (`Verifying → Awaiting`)
/// is a typed move from [`PreFireBurst`] to [`PostFireBurst`]: the two sides have disjoint mutators,
/// probe responses and accumulators, so a field with no post-fire reader — the window, the deadline
/// — cannot cross the boundary.
///
/// **Pre-fire** (`Batching | Verifying | Draining`): the burst waits out its window, reads, and folds
/// each answer by [`quiescence_verdict`] — the answer's certificate, the burst's [`Deadline`] and
/// the [`Window`] the answer met.
///
/// **Post-fire** (`Awaiting | Rebasing`): the run, which absorbs what is said while its command runs
/// unless the deadline forced it, then, where it left anything to read, the rebase — one read of
/// the *post-command* tree ([`PostFireBurst::rebase`]), a cut that proves nothing and is not read
/// again. What the pre-fire burst left unproven crosses the fire as the [`Residual`], with no window;
/// it grows by what is said past the fire that the run does not absorb, and the burst it restarts
/// is born from it.
///
/// Each side is boxed: a burst is the one large state a watch holds, and holds only while it runs,
/// so an idle watch is the size of its other states.
#[derive(Debug)]
pub(crate) enum ActiveBurst {
    PreFire(Box<PreFireBurst>),
    PostFire(Box<PostFireBurst>),
}

/// Pre-fire lifecycle — every phase before the fire transition.
///
/// The burst rests until the read it takes next ([`Self::rest`]): a look, where a listing moved or
/// an entry left its name and its pace allows ([`Self::next_read`]), before its window closes; its
/// closing read otherwise, when the window closes a `settle` after what last asked it for quiet
/// ([`Self::opened`]). A walk takes what it covers of what was said ([`Self::named`]), and its answer
/// is judged against that and what was said while it ran ([`crate::model::reopens`]); what it
/// covered, read, is owed every later closing read ([`Self::owed`]). A closing read's answer is
/// folded by [`quiescence_verdict`] over the burst's [`Deadline`] and the [`Window`] the walk met
/// between its send and its answer ([`Self::window`]) — once the engine has written here what the
/// answer said: a commit that reopened the window, or a directory a walk could not read. A look's
/// answer is never folded.
///
/// Every field but `phase` lives the burst's whole pre-fire life. Where it ends, what it leaves the
/// next is its [`Residual`]: its `named` and `owed`, as its conclusion discharged them
/// ([`Self::discharge`]) or a park emptied them, carried across the fire with no window, or into
/// the burst it restarts with its window.
#[derive(Debug)]
pub(crate) struct PreFireBurst {
    /// The burst's bound: written at its birth and by its own edge, [`Self::reach_deadline`].
    pub(super) deadline: Deadline,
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
    /// The earliest instant the burst's next read may start: its birth, or the last read of its tree
    /// whole, anew ([`crate::Engine::read_whole_subtree`]); a look's rest, counted from the look's
    /// answer; or a `settle` after a walk that could not read.
    pub(crate) next_read: Instant,
    /// When what woke the burst came: its birth, or, past a run, the first change that run left it
    /// ([`Residual::woken`]). The instant an `absorb` window is asked at, for whether it takes the
    /// burst in ([`crate::model::Watch::folds`]).
    pub(super) woken: Instant,
}

/// Pre-fire phase discriminator.
///
/// `Batching` holds the instant the burst rests until, `Verifying` the walk in flight — a
/// [`ProbeSlot`] with what the walk was sent for and when. `Draining` holds nothing: its exit is a
/// fresh query over the live tree ([`crate::model::Watch::holds_ancestors`]), asked where a hold
/// can drop ([`crate::Engine::sweep_draining`]).
#[derive(Debug)]
pub(crate) enum PreFirePhase {
    /// No walk in flight: the burst rests until `until`, the instant [`PreFireBurst::rest`] gave as
    /// it began to rest.
    Batching { until: Instant },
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
/// the boundary as the [`Residual`], with no window — a read taken before the command ran proves
/// nothing of the tree after it — and no deadline: a post-fire burst is due at nothing.
///
/// **What is said while its commands run** may be their own write. A run a quiet tree started absorbs
/// it ([`Self::absorbed`]), and the rebase folds it. One the deadline forced started on a tree still
/// moving, so it absorbs nothing: the burst it restarts owes what was said ([`Self::residual`]),
/// and the rebase folds nothing.
///
/// A forced run is read after all the same, for all its commands may have written, heard or not,
/// before the next burst's time begins. Were any of it first found in that burst's own time, it would
/// hold the burst's window open: where a read outlasts `max_settle` its run would be forced in turn,
/// and each after it, without end, over a tree nothing else writes.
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
    /// where an overflow met the run, or its anchor left its name or refused it. Owed a fold: the
    /// rebase reads it ([`Self::rebase`]), and the baseline moves over it; a rebase that could not
    /// read parks it. `None` where the deadline forced the run: the residual owes it.
    pub(crate) absorbed: Option<PathScope>,
    /// What the burst it restarts is born from: what the pre-fire burst left unproven, and what is
    /// said past the fire that the run does not absorb — what the fire's own binds found before the
    /// command spawned, anything said once its run is over, and, of a forced run, all
    /// [`Self::absorbed`] would hold. The rebase's answer keeps every path it holds out of the
    /// baseline.
    pub(crate) residual: Residual,
}

/// Post-fire phase discriminator: each phase holds the one thing it waits on, the run or the read.
///
/// `Awaiting`: the fire's Effects are out, and each completion of one counts its [`Run`] down; the
/// last sends the rebase, or ends the burst where the run left nothing to read. Each command bounds
/// the wait by its own deadline, where it runs.
///
/// `Rebasing` holds the walk in flight as `Verifying` does — a [`ProbeSlot`] with the walk's root,
/// what it was sent for and when. An answer that read all it was sent for moves the baseline to the
/// view, but for what the run failed and what the residual holds, and over nothing where the deadline
/// forced the run; one that could not commits nothing and parks what the run absorbed. Either ends
/// the burst.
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
/// read no conclusion proved, when its window last opened, if anything opened it, and when what wakes
/// the next burst came, where a run has left it a change.
///
/// A conclusion leaves what it did not prove ([`PreFireBurst::discharge`]): what was said since its
/// closing read was sent, and all it owes where a read found motion no event had said. A fire carries
/// that across with no window ([`PreFireBurst::into_post_fire`]), and the post-fire burst adds what
/// its run does not absorb ([`PostFireBurst::residual`]). A walk that read nothing leaves nothing:
/// its park holds what it owed.
#[derive(Debug, Default)]
pub(crate) struct Residual {
    pub(crate) named: EntryNotes,
    pub(crate) owed: PathScope,
    pub(crate) opened: Option<WindowOpening>,
    /// When the first change past a fire that its run does not absorb came, one that would have woken
    /// a watch at rest: it wakes the burst that follows, however long the run and the read after it
    /// go on. `None` where none came, that burst woken at its birth.
    pub(crate) woken: Option<Instant>,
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
    /// At the entry an event or a bind's finding named, the anchor where the watch holds it for the
    /// first time, or anew, or the first a commit showed of the kind that reopened the window; at
    /// none where no one entry opened it: a burst born owing, or told several things at once.
    pub(crate) origin: WindowOrigin,
}

/// The window a walk's answer met: closed where it had closed by the time the walk was sent and
/// nothing reopened it since, open otherwise, by what last opened it ([`PreFireBurst::window`]).
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(crate) enum Window<'a> {
    Closed,
    Open(&'a WindowOrigin),
}

/// A burst's bound: the instant it falls at, its birth `max_settle` on. Reached, the next answer of
/// a closing read that read is the burst's last, whatever arrives.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(crate) enum Deadline {
    Armed(Instant),
    Reached,
}

/// Why a [`QuiescenceVerdict::Stable`] concluded: its window closed, or its deadline cut the window
/// short, by what last opened it.
#[derive(Debug, Clone, Eq, PartialEq)]
pub(crate) enum StableReason {
    Natural,
    Forced(WindowOrigin),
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
    authority: &ProofAuthority, deadline: Deadline, window: Window<'_>,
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
        (ProofAuthority::Authoritative, Deadline::Reached, Window::Open(origin)) => {
            QuiescenceVerdict::Stable(StableReason::Forced(origin.clone()))
        }
    }
}

impl PreFireBurst {
    /// Construct a pre-fire burst — the single construction seam: born at `born`, timed by `spec`,
    /// told `named`, owing `owed`, its window `opened` by what asked it for quiet, if anything did,
    /// and woken at `woken`, by a change a run left it, or else at its birth. Its bound falls
    /// `max_settle` past its birth, and it rests for its first read by the rule every later rest
    /// takes ([`Self::rest`], under `settle`); a burst that reads at its birth sends that read over
    /// its first rest.
    ///
    /// Born fresh, always: it may read from its birth (`next_read`) and has read nothing unreadable.
    /// Those fields take no parameter precisely because *no* construction path may seed them — the
    /// no-bypass discipline applied to construction, mirroring [`PostFireBurst::new`].
    #[must_use]
    pub(crate) fn new(
        named: EntryNotes, owed: PathScope, opened: Option<WindowOpening>, woken: Option<Instant>,
        born: Instant, spec: SettleSpec,
    ) -> Self {
        let (_, until) = rest(&named, opened.as_ref(), born, spec.settle);
        Self {
            deadline: Deadline::Armed(born + spec.max_settle),
            phase: PreFirePhase::Batching { until },
            named,
            owed,
            unread: PathSet::new(),
            opened,
            next_read: born,
            woken: woken.unwrap_or(born),
        }
    }

    #[must_use]
    pub(crate) const fn phase(&self) -> &PreFirePhase {
        &self.phase
    }

    #[must_use]
    pub(crate) const fn deadline(&self) -> Deadline {
        self.deadline
    }

    /// The instant the burst next acts with nothing said to it: its bound while armed, or the instant
    /// it rests until, whichever falls first; none where its bound is reached and it rests for
    /// nothing. It reads the two fields the burst's own edges write, and nothing else: the registry
    /// files the burst by it at each of them ([`crate::model::Watches::due`]).
    #[must_use]
    pub(super) fn due(&self) -> Option<Instant> {
        let deadline = match self.deadline {
            Deadline::Armed(at) => Some(at),
            Deadline::Reached => None,
        };
        let rest = match self.phase {
            PreFirePhase::Batching { until } => Some(until),
            PreFirePhase::Verifying { .. } | PreFirePhase::Draining => None,
        };
        [deadline, rest].into_iter().flatten().min()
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

    /// The burst rests again for the read it takes next ([`Self::rest`], under `settle`), until the
    /// instant that read is due: the rule it was born resting by ([`Self::new`]).
    pub(super) fn rest_again(&mut self, settle: Duration) {
        let (_, until) = self.rest(settle);
        self.phase = PreFirePhase::Batching { until };
    }

    /// The window an answer to the walk `sent` then meets: open, by what last opened it, where that
    /// was less than a `settle` before the walk was sent — the deadline took the walk early — or
    /// since; closed otherwise. A walk sent at its window's close whose answer reopened nothing meets
    /// it closed.
    #[must_use]
    pub(crate) fn window(&self, sent: Instant, settle: Duration) -> Window<'_> {
        match &self.opened {
            Some(WindowOpening { at, origin }) if *at + settle > sent => Window::Open(origin),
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
    pub(super) fn send_read(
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

    /// The object at the anchor is gone, and what was said of it with it: what the burst was told,
    /// what its walk in flight was sent for, and the directories it could not read. What takes the
    /// name is owed whole ([`crate::Engine::read_whole_subtree`]); the burst's times stand.
    pub(super) fn forget(&mut self) {
        self.named = EntryNotes::default();
        self.unread = PathSet::new();
        if let PreFirePhase::Verifying { covers, .. } = &mut self.phase {
            *covers = EntryNotes::default();
        }
    }

    /// The burst concluded on its walk's answer, and its run is held back.
    pub(super) fn drain(&mut self) {
        // A conclusion is a walk's answer's, so the phase it leaves is `Verifying`. `Draining` holds
        // no slot whose drop would catch a write from another phase, so the assert does.
        debug_assert!(
            matches!(self.phase, PreFirePhase::Verifying { .. }),
            "drain off a phase that answered no walk: {:?}",
            self.phase,
        );
        self.phase = PreFirePhase::Draining;
    }

    /// The burst's bound is reached.
    pub(super) const fn reach_deadline(&mut self) {
        self.deadline = Deadline::Reached;
    }

    /// The burst concluded by `reason`, and ends: its closing read proved all it owes, but where a
    /// read found motion no event had said ([`WindowTrigger::Surprise`]) and the deadline cut its
    /// window short — nothing will announce the next motion there, so it stays owed, for the burst
    /// it restarts.
    pub(crate) fn discharge(&mut self, reason: &StableReason) {
        match reason {
            StableReason::Forced(WindowOrigin { by: WindowTrigger::Surprise, .. }) => {}
            StableReason::Natural | StableReason::Forced(_) => self.owed = PathScope::default(),
        }
    }

    /// What the burst leaves the burst it restarts, taken: what it was told and owes, as its
    /// conclusion discharged them or a park emptied them, and its window.
    fn take_residual(&mut self) -> Residual {
        Residual {
            named: std::mem::take(&mut self.named),
            owed: std::mem::take(&mut self.owed),
            opened: self.opened.take(),
            // What woke this burst is its own: handed on by one that ran nothing, it would have an
            // `absorb` take in a writer that never stops without end.
            woken: None,
        }
    }

    /// Typed move from pre-fire to post-fire — the fire transition, of a burst that concluded by
    /// `reason`, which says whether its run absorbs ([`PostFireBurst::absorbed`]).
    ///
    /// What the burst leaves crosses as the residual, with no window: a window measures quiet since
    /// a read, and the run stands between this burst's reads and the next. The rest is dropped, by
    /// being left out of the [`PostFireBurst::new`] construction:
    /// - `deadline` — a burst past its fire is due at nothing: the rebase is one read, bounded by
    ///   its walk alone.
    /// - The pre-fire walk's root — homed on [`PreFirePhase::Verifying`]'s payload, so it dies with
    ///   the pre-fire phase.
    /// - `unread` and `next_read` — the pre-fire reads' own record and pace.
    /// - `woken` — asked at the conclusion, which folds the burst or fires it.
    ///
    /// `run` holds at least one Effect, so a post-fire burst is born awaiting a completion.
    #[must_use]
    pub(crate) fn into_post_fire(mut self, run: Run, reason: &StableReason) -> PostFireBurst {
        PostFireBurst::new(
            PostFirePhase::Awaiting(run),
            reason,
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
    /// Construct a post-fire burst — the single construction seam — whose pre-fire burst concluded
    /// by `reason`, which says whether its run absorbs ([`Self::absorbed`]).
    ///
    /// Born fresh, always: its run has failed nothing and absorbed nothing yet, so neither set takes
    /// a parameter — the no-bypass discipline applied to construction.
    ///
    /// Sole production caller: [`PreFireBurst::into_post_fire`] (the typed fire move).
    #[must_use]
    pub(super) const fn new(
        phase: PostFirePhase, reason: &StableReason, residual: Residual,
    ) -> Self {
        Self {
            phase,
            failed: PathScope::Paths(PathSet::new()),
            absorbed: match reason {
                StableReason::Natural => Some(PathScope::Paths(PathSet::new())),
                StableReason::Forced(_) => None,
            },
            residual,
        }
    }

    #[must_use]
    pub(crate) const fn phase(&self) -> &PostFirePhase {
        &self.phase
    }

    /// What `note` says at `now`, which the commands may have written, is owed: a fold, by the
    /// rebase, where the run absorbs it ([`Self::absorbed`]), and a run, by the burst it restarts,
    /// which it wakes ([`Residual::woken`]), where the deadline forced this one. The whole subtree
    /// holds it already.
    pub(crate) fn owe(&mut self, note: &EntryNote, now: Instant) {
        let owed = match &mut self.absorbed {
            Some(absorbed) => absorbed,
            None => {
                self.residual.woken.get_or_insert(now);
                &mut self.residual.owed
            }
        };
        if let PathScope::Paths(owed) = owed {
            owed.insert(note.chain());
        }
    }

    /// The whole subtree is owed: while the commands run as what is said then is ([`Self::owe`]);
    /// once the rebase is in flight, a walk that may have read before the loss, by the burst it
    /// restarts. `woken` is when what puts it in doubt came, where that wakes a watch at rest.
    pub(crate) fn owe_whole(&mut self, woken: Option<Instant>) {
        match (&self.phase, &mut self.absorbed) {
            (PostFirePhase::Awaiting(_), Some(absorbed)) => *absorbed = PathScope::Whole,
            (PostFirePhase::Awaiting(_), None) | (PostFirePhase::Rebasing { .. }, _) => {
                self.residual.owed = PathScope::Whole;
                self.residual.woken = self.residual.woken.or(woken);
            }
        }
    }

    /// Whether the whole subtree is owed where what is said while the commands run is
    /// ([`Self::owe_whole`]): so it is wherever anything was found of the anchor then.
    #[must_use]
    pub(crate) fn owes_whole(&self) -> bool {
        matches!(self.absorbed.as_ref().unwrap_or(&self.residual.owed), PathScope::Whole)
    }

    /// What the rebase sent now reads afresh, after a forced run as after any: what the run absorbed,
    /// all the residual owes, and what the view holds that no watch speaks for — asked of `unwatched`
    /// only where less than the whole subtree is owed already. Empty where the run left nothing to
    /// read. What the residual names is not read: the burst it restarts is told it, and reads it.
    #[must_use]
    pub(crate) fn rebase(&self, unwatched: impl FnOnce() -> PathScope) -> PathScope {
        let nothing = PathScope::default();
        let absorbed = self.absorbed.as_ref().unwrap_or(&nothing);
        let (PathScope::Paths(absorbed), PathScope::Paths(owed)) = (absorbed, &self.residual.owed)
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
    /// and runs where they differ. A forced run's rebase folds nothing: it may find moved what no
    /// path that was said names.
    #[must_use]
    pub(super) fn kept(&self) -> Cow<'_, PathScope> {
        match (&self.phase, &self.absorbed) {
            (PostFirePhase::Awaiting(_), _) => Cow::Borrowed(&self.failed),
            (PostFirePhase::Rebasing { .. }, None) => Cow::Owned(PathScope::Whole),
            (PostFirePhase::Rebasing { .. }, Some(_)) => {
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

    /// The burst that restarts from this residual, born at `now` and timed by `spec` as every
    /// pre-fire burst is ([`PreFireBurst::new`]). It is told what was said, and owes what is owed
    /// and `parked` — the caller's drained standing obligation, which an unread rebase has just
    /// filled with what its run absorbed. It is woken by the change the residual says, or at `now`,
    /// and bounded from `now` alone: a bound counted from that change, where the read after a run
    /// outlasts it, would force each run in turn, over a tree nothing else touches.
    ///
    /// Its window opens at `now`, by a surprise, where it owes anything: no event will announce what
    /// is owed, so its quiet counts from the read that ends here. Otherwise it opens where the
    /// residual's did — a forced conclusion's own window, or the last thing said after a run's exit
    /// — and at `now`, by an event, where neither did: no window crosses a run. A window it opens
    /// itself was opened by no one entry.
    #[must_use]
    pub(crate) fn into_pre_fire(
        self, parked: PathScope, now: Instant, spec: SettleSpec,
    ) -> PreFireBurst {
        let Self { named, mut owed, opened, woken } = self;
        owed.union(parked);
        let opened = if owed.is_empty() {
            opened.unwrap_or(WindowOpening {
                at: now,
                origin: WindowOrigin { by: WindowTrigger::Event, path: None },
            })
        } else {
            WindowOpening {
                at: now,
                origin: WindowOrigin { by: WindowTrigger::Surprise, path: None },
            }
        };
        PreFireBurst::new(named, owed, Some(opened), woken, now, spec)
    }
}

impl ActiveBurst {
    /// Delegate to the post-fire run; [`Self::PreFire`] carries no fire, folding to
    /// [`AwaitVerdict::Unawaited`], no wildcard.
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
    /// layer of the park cascade ([`crate::model::Watch::park_burst_evidence`]), wildcard-free:
    ///
    /// - `PreFire ⇒` its `named`, its `owed` and what a walk in flight covers, taken: what an earlier
    ///   burst was told is not the next one's announcement.
    /// - `PostFire ⇒` what its run absorbed, taken, and nothing where the deadline forced it: the
    ///   rest its rebase was sent for is read again anyway — what the residual owes by the burst it
    ///   restarts, what no watch speaks for by every closing read.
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
            Self::PostFire(burst) => burst.absorbed.as_mut().map_or_default(std::mem::take),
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
}

#[cfg(test)]
mod tests {
    use super::{
        AwaitVerdict, Deadline, EntryNote, EntryNotes, Failures, PathScope, PostFireBurst,
        PreFireBurst, PreFirePhase, QuiescenceVerdict, Reach, Residual, Run, RunEnd, StableReason,
        Window, WindowOpening, WindowOrigin, WindowTrigger, quiescence_verdict,
    };
    use crate::testkit::{
        MAX_SETTLE, SETTLE, batching_burst, held, opened, path_set, rebasing, run,
    };
    use specter_core::testkit::entry_path;
    use specter_core::{CorrelationId, EffectOutcome, ProofAuthority, SettleSpec, Termination};
    use std::num::NonZeroU32;
    use std::path::Path;
    use std::sync::Arc;
    use std::time::Instant;

    /// What the cells' bursts are timed by.
    const SPEC: SettleSpec = SettleSpec { settle: SETTLE, max_settle: MAX_SETTLE };

    /// The reason of a forced conclusion whose window `by` last opened, at no one entry.
    fn forced(by: WindowTrigger) -> StableReason {
        StableReason::Forced(opened(Instant::now(), by).origin)
    }

    fn non_zero(count: u32) -> NonZeroU32 {
        NonZeroU32::new(count).expect("a count of commands is never zero")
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
        let (armed, reached) = (Deadline::Armed(Instant::now()), Deadline::Reached);
        let origin = opened(Instant::now(), WindowTrigger::Surprise).origin;
        let open = Window::Open(&origin);
        for window in [Window::Closed, open] {
            assert_eq!(quiescence_verdict(&undischarged, armed, window), QuiescenceVerdict::Retry);
            assert_eq!(
                quiescence_verdict(&undischarged, reached, window),
                QuiescenceVerdict::Abandon { first_unread: Arc::from(Path::new("a/denied")) },
            );
        }
        let read = ProofAuthority::Authoritative;
        for deadline in [armed, reached] {
            assert_eq!(
                quiescence_verdict(&read, deadline, Window::Closed),
                QuiescenceVerdict::Stable(StableReason::Natural),
            );
        }
        assert_eq!(quiescence_verdict(&read, armed, open), QuiescenceVerdict::Retry);
        assert_eq!(
            quiescence_verdict(&read, reached, open),
            QuiescenceVerdict::Stable(forced(WindowTrigger::Surprise)),
        );
    }

    /// A run counts each completion of an Effect it minted down to its end, which hands over how
    /// its commands ended: how many there were, how many failed, and how the last of those ended. A
    /// completion it did not mint — before its first or past its last — counts nothing, nor does
    /// one once it has ended. A run is born with every Effect out.
    #[test]
    fn a_run_counts_to_its_end() {
        let run = run(5, 3);
        assert_eq!((run.len(), run.outstanding()), (non_zero(3), 3));
        let mut burst = batching_burst().into_post_fire(run, &StableReason::Natural);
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
        let mut per_file = batching_burst().into_post_fire(run, &StableReason::Natural);
        for (number, outcome) in [(5, failed), (9, failed), (6, EffectOutcome::Ok), (7, failed)] {
            let _ = per_file.note_effect_completion(CorrelationId::from(number), outcome, base);
        }
        let PathScope::Paths(paths) = &per_file.failed else {
            panic!("a per-file run fails its files alone: {:?}", per_file.failed);
        };
        assert_eq!(held(paths), [Path::new("/w"), Path::new("/w/d/b")]);

        let run = Run::new(CorrelationId::from(1));
        let mut subtree = batching_burst().into_post_fire(run, &StableReason::Natural);
        let _ = subtree.note_effect_completion(CorrelationId::from(1), failed, base);
        assert!(matches!(subtree.failed, PathScope::Whole));
    }

    /// `Rebasing` awaits no run, so a completion there counts nothing.
    #[test]
    fn note_effect_completion_on_rebasing_is_unawaited() {
        let mut burst = PostFireBurst::new(rebasing(), &StableReason::Natural, Residual::default());
        assert_eq!(
            burst.note_effect_completion(
                CorrelationId::from(1),
                EffectOutcome::Ok,
                Path::new("/w")
            ),
            AwaitVerdict::Unawaited
        );
    }

    /// What is said while a run's commands run is owed as the chain a walk reads for it — a listing
    /// and a file at their own paths, a departure at the listing that held it — and the whole subtree
    /// holds any. A run a quiet tree started absorbs it; one the deadline forced absorbs nothing,
    /// and the burst it restarts owes it.
    #[test]
    fn what_is_said_under_a_run_is_owed_as_the_chain_a_walk_reads_for_it() {
        let at = |path: &str| Arc::from(Path::new(path));
        let chains = ["/w/d", "/w/f", "/w/g"].map(Path::new);
        let now = Instant::now();
        for reason in [StableReason::Natural, forced(WindowTrigger::Event)] {
            let mut burst = batching_burst().into_post_fire(run(1, 1), &reason);
            assert_eq!(burst.absorbed.is_some(), reason == StableReason::Natural, "{reason:?}");
            burst.owe(&EntryNote::Listing(at("/w/d")), now);
            burst.owe(&EntryNote::File(at("/w/f")), now);
            burst.owe(&EntryNote::Gone(at("/w/g/gone")), now);
            let owed = burst.absorbed.as_ref().unwrap_or(&burst.residual.owed);
            assert!(matches!(owed, PathScope::Paths(owed) if held(owed) == chains), "{reason:?}");
            assert_eq!(burst.residual.owed.is_empty(), burst.absorbed.is_some(), "{reason:?}");

            burst.owe_whole(Some(now));
            burst.owe(&EntryNote::File(at("/w/f")), now);
            assert!(burst.owes_whole(), "{reason:?}");
        }
    }

    /// The rebase reads what was said while the commands ran, all the residual owes and what no watch
    /// speaks for, whatever started the run. What the residual names is the restart's to read: a
    /// run that left none of the three reads nothing.
    #[test]
    fn the_rebase_reads_what_was_said_what_the_residual_owes_and_what_is_unwatched() {
        for reason in [StableReason::Natural, forced(WindowTrigger::Event)] {
            let mut burst = batching_burst().into_post_fire(run(1, 1), &reason);
            burst.residual.named = files_said(&["named"]);
            assert!(burst.rebase(PathScope::default).is_empty(), "{reason:?}: a name is not read");

            burst.residual.owed = PathScope::Paths(path_set(&["/w/owed"]));
            burst.owe(&EntryNote::File(Arc::from(Path::new("/w/said"))), Instant::now());
            let read = burst.rebase(|| PathScope::Paths(path_set(&["/w/unwatched"])));
            let all = ["/w/owed", "/w/said", "/w/unwatched"].map(Path::new);
            assert!(matches!(&read, PathScope::Paths(read) if held(read) == all), "{reason:?}");
        }
    }

    /// The rebase reads the whole subtree where the run absorbed it, where the residual owes it,
    /// and where no watch speaks for it — which it asks only where neither of the first two holds.
    #[test]
    fn the_rebase_reads_the_whole_subtree_where_any_of_its_terms_is_whole() {
        let unasked = || -> PathScope { panic!("the whole subtree is owed already") };
        let mut absorbed = batching_burst().into_post_fire(run(1, 1), &StableReason::Natural);
        absorbed.owe_whole(None);
        assert!(matches!(absorbed.rebase(unasked), PathScope::Whole));
        let mut owed = batching_burst().into_post_fire(run(1, 1), &StableReason::Natural);
        owed.residual.owed = PathScope::Whole;
        assert!(matches!(owed.rebase(unasked), PathScope::Whole));
        assert!(matches!(
            batching_burst()
                .into_post_fire(run(1, 1), &StableReason::Natural)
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

    /// [`PreFireBurst::rest`]'s rule, row by row: a look at the pace where one is owed and comes
    /// before the window's close, and the close otherwise, never before the pace.
    #[test]
    fn rest_takes_a_look_where_one_is_owed_before_the_close() {
        let born = Instant::now();
        let mut burst = batching_burst();
        burst.next_read = born;
        burst.opened = Some(opened(born, WindowTrigger::Event));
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

    /// A burst is born resting by the rule, its bound a `max_settle` on: told a listing's event,
    /// for a look at once.
    #[test]
    fn a_burst_told_a_listing_is_born_resting_for_a_look_at_once() {
        let born = Instant::now();
        let mut named = EntryNotes::default();
        named.note(EntryNote::Listing(Arc::from(Path::new("/w"))));
        let opened = opened(born, WindowTrigger::Event);

        let burst = PreFireBurst::new(named, PathScope::default(), Some(opened), None, born, SPEC);

        assert!(matches!(burst.phase, PreFirePhase::Batching { until } if until == born));
        assert_eq!(burst.rest(SETTLE).0, Reach::Look, "for a look");
        assert_eq!(burst.deadline(), Deadline::Armed(born + MAX_SETTLE));
    }

    /// A burst restarted from what was said alone is told it, is Standard, owes nothing, and opens
    /// its window at its birth by an event: no window crosses a run. Told files alone, it rests for
    /// that window's close, opened by no one entry.
    #[test]
    fn a_restart_from_what_was_said_opens_at_its_birth() {
        let now = Instant::now();
        let burst = Residual { named: files_said(&["c1", "c2"]), ..Residual::default() }
            .into_pre_fire(PathScope::default(), now, SPEC);
        assert_eq!(burst.deadline(), Deadline::Armed(now + MAX_SETTLE));
        assert!(
            matches!(burst.phase, PreFirePhase::Batching { until } if until == now + SETTLE),
            "the close, a settle after its birth",
        );
        assert_eq!(held(&burst.named.files), [Path::new("/w/c1"), Path::new("/w/c2")]);
        assert!(burst.owed.is_empty());
        assert_eq!(burst.opened, Some(opened(now, WindowTrigger::Event)));
    }

    /// Where the residual's window opened — a forced conclusion's own, or the last thing said after
    /// a run's exit — the restart's opens, at the same entry, and closes a settle after.
    #[test]
    fn a_restart_opens_where_its_residuals_window_did() {
        let born = Instant::now();
        let said = WindowOpening {
            at: born,
            origin: WindowOrigin {
                by: WindowTrigger::Event,
                path: Some(Path::new("/w/c1").into()),
            },
        };
        let now = born + SETTLE / 2;
        let burst = Residual {
            named: files_said(&["c1"]),
            opened: Some(said.clone()),
            ..Residual::default()
        }
        .into_pre_fire(PathScope::default(), now, SPEC);
        assert_eq!(burst.opened, Some(said));
        assert!(matches!(burst.phase, PreFirePhase::Batching { until } if until == born + SETTLE));
    }

    /// What is owed — the residual's own, or what was parked — no event will announce: the restart
    /// owes it, and its window opens at its birth by a surprise, at no one entry, wherever and at
    /// whichever the residual's opened.
    #[test]
    fn a_restart_that_owes_anything_opens_at_its_birth_by_a_surprise() {
        let born = Instant::now();
        let said = WindowOpening {
            at: born,
            origin: WindowOrigin {
                by: WindowTrigger::Event,
                path: Some(Path::new("/w/c2").into()),
            },
        };
        let now = born + SETTLE / 2;
        let owing = Residual {
            owed: PathScope::Paths(path_set(&["/w/c1"])),
            opened: Some(said.clone()),
            ..Residual::default()
        }
        .into_pre_fire(PathScope::default(), now, SPEC);
        assert!(
            matches!(&owing.owed, PathScope::Paths(owed) if held(owed) == [Path::new("/w/c1")])
        );
        assert_eq!(owing.opened, Some(opened(now, WindowTrigger::Surprise)));

        let parked =
            Residual { named: files_said(&["c2"]), opened: Some(said), ..Residual::default() }
                .into_pre_fire(PathScope::Whole, now, SPEC);
        assert!(matches!(parked.owed, PathScope::Whole), "it owes what was parked");
        assert_eq!(parked.opened, Some(opened(now, WindowTrigger::Surprise)));
        assert_eq!(held(&parked.named.files), [Path::new("/w/c2")], "and is told what was said");
    }

    /// A conclusion proved all its burst owes, but where a surprise held its window open to the
    /// deadline; what was said since its read was sent stays, whatever concluded it.
    #[test]
    fn a_conclusion_discharges_what_it_owes_but_where_a_surprise_forced_it() {
        for (reason, still_owed) in [
            (StableReason::Natural, false),
            (forced(WindowTrigger::Event), false),
            (forced(WindowTrigger::Surprise), true),
        ] {
            let mut burst = batching_burst();
            burst.named = files_said(&["c1"]);
            burst.owed = PathScope::Paths(path_set(&["/w/c0"]));
            burst.discharge(&reason);
            assert_eq!(!burst.owed.is_empty(), still_owed, "{reason:?}");
            assert_eq!(held(&burst.named.files), [Path::new("/w/c1")], "{reason:?}");
        }
    }

    /// The fire carries what the burst holds as the residual, and no window.
    #[test]
    fn the_fire_carries_what_the_burst_holds_and_no_window() {
        let mut burst = batching_burst();
        burst.named = files_said(&["c1"]);
        burst.owed = PathScope::Paths(path_set(&["/w/c0"]));
        burst.opened = Some(opened(Instant::now(), WindowTrigger::Event));
        let fired = burst.into_post_fire(run(1, 1), &StableReason::Natural);
        assert_eq!(held(&fired.residual.named.files), [Path::new("/w/c1")]);
        assert!(matches!(
            &fired.residual.owed,
            PathScope::Paths(owed) if held(owed) == [Path::new("/w/c0")]
        ));
        assert_eq!(fired.residual.opened, None, "no window crosses a run");
    }

    /// The baseline keeps what the run failed at its last completion, and at the rebase's answer
    /// every path the residual holds too, as it was said: a departure keeps its own entry. At a
    /// forced run's rebase it keeps the whole subtree, whatever was said.
    #[test]
    fn the_rebase_keeps_what_failed_and_every_path_the_residual_holds() {
        let at = |path: &str| Arc::from(Path::new(path));
        let mut burst = batching_burst().into_post_fire(run(1, 1), &StableReason::Natural);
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

        let forced = forced(WindowTrigger::Event);
        let mut burst = batching_burst().into_post_fire(run(1, 1), &forced);
        assert!(burst.kept().is_empty(), "a forced run's input is folded as any run's is");
        burst.phase = rebasing();
        assert!(matches!(*burst.kept(), PathScope::Whole), "and nothing its rebase reads");
    }
}
