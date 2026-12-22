//! One fire cycle of a watch: its two sides across the fire, the instants each acts at, the run
//! between them, and the verdict a walk's answer folds to.

use crate::model::debt::{PathScope, ViewDebt};
use crate::model::probe::ProbeSlot;
use specter_core::{
    CorrelationId, EffectOutcome, EntryPath, Failures, ProofAuthority, ProofObligation, SettleSpec,
    WindowOrigin,
};
use std::num::NonZeroU32;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// How many times what a look cost the burst rests before its next look. A rest of `k` times the
/// last look's cost holds a burst's looks to `1 / (1 + k)` of one worker whatever a look costs; a
/// ceiling on the rest would shorten it exactly where a look is long against `settle`, which is where
/// that share would then be lost.
const LOOK_REST: u32 = 20;

/// One fire cycle, split by the fire-transition boundary.
///
/// A burst is born of a watch that holds its anchor, which rests again as it ends. It says when the
/// tree is read; what of the tree is owed a read stands beside the view, whatever the burst does
/// ([`crate::model::ViewDebt`]). So the fire transition (`Verifying → Awaiting`) puts a
/// [`PostFireBurst`] in a [`PreFireBurst`]'s place and carries nothing across: every field of the
/// first is an instant or a phase with no reader past it.
///
/// **Pre-fire** (`Batching | Verifying | Draining`): the burst waits out its window, reads, and folds
/// each answer by [`quiescence_verdict`] — the answer's certificate, the burst's [`Deadline`] and
/// the [`Window`] the answer met.
///
/// **Post-fire** (`Awaiting | Rebasing`): the run, which absorbs what is said while its command runs
/// unless the deadline forced it, then, where it left anything to read, the rebase — one read of
/// the *post-command* tree ([`crate::model::ViewDebt::rebase`]), a cut that proves nothing and is
/// not read again.
///
/// Each side is boxed: a burst is the one large state a watch holds, and holds only while it runs,
/// so an idle watch is the size of its other states.
#[derive(Debug)]
pub(crate) enum ActiveBurst {
    PreFire(Box<PreFireBurst>),
    PostFire(Box<PostFireBurst>),
}

/// Pre-fire lifecycle — every phase before the fire transition: the instants the burst acts at.
///
/// The burst rests until the read it takes next ([`Self::rest`]): a look, where a listing moved or
/// an entry left its name and its pace allows ([`Self::next_read`]), before its window closes; its
/// closing read otherwise, when the window closes a `settle` after what last asked it for quiet
/// ([`Self::opened`]). A closing read's answer is folded by [`quiescence_verdict`] over the burst's
/// [`Deadline`] and the [`Window`] the walk met between its send and its answer ([`Self::window`])
/// — once what the answer said is taken in: a commit that reopened the window, or a directory a walk
/// could not read. A look's answer is never folded.
#[derive(Debug)]
pub(crate) struct PreFireBurst {
    /// The burst's bound: written at its birth, and reached by its edge,
    /// [`crate::model::HeldAnchor::reach_deadline`].
    pub(super) deadline: Deadline,
    /// Which phase the burst is in: written by the held anchor's edges, none of them over a walk in
    /// flight, whose slot would drop armed ([`ProbeSlot`]).
    pub(super) phase: PreFirePhase,
    /// When the window last opened, by what, and at which entry: an event, or a commit that reopened
    /// it. `None` where nothing has asked the burst for quiet: its window is closed.
    pub(crate) opened: Option<WindowOpening>,
    /// The earliest instant the burst's next read may start: its birth, or the last read of its tree
    /// whole, anew ([`Self::renew`]); a look's rest, counted from the look's answer ([`Self::pace`]);
    /// or a `settle` after a walk that could not read.
    pub(super) next_read: Instant,
    /// When what woke the burst came: its birth, or, past a run, the first change that run left it
    /// ([`PostFireBurst::woken`]). The instant an `absorb` window is asked at, for whether it takes
    /// the burst in ([`crate::model::Watch::folds`]).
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
    /// sent. `sent` is when the walk was sent: an answer meets the window open where anything opened
    /// it less than a `settle` before then, or since ([`PreFireBurst::window`]).
    Verifying {
        reach: Reach,
        slot: ProbeSlot,
        root: EntryPath,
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
    /// The read a window closes on: all that events said, all that is owed, all that no watch speaks
    /// for. Its answer is folded.
    Close,
}

/// Who said what a watch is told ([`crate::model::HeldAnchor::note`]). A burst past its fire parts
/// on it: what is said while its commands run may be the commands' own write.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) enum NoteOrigin {
    /// An event: the kernel said it, as it is stepped.
    Event,
    /// What the watch's own walk, or a bind its own claim asked for, found against its view.
    Own,
    /// What a bind another claim asked for, or none, found against the watch's view.
    Other,
}

/// Post-fire lifecycle — the run, then the rebase over the *post-command* tree.
///
/// The rebase, sent where the run left anything to read ([`crate::model::ViewDebt::rebase`]), is
/// one read: its answer is a cut, not a proof, and it is not read again. What the pre-fire burst
/// left unproven is owed through it. No window crosses the boundary — a read taken before the command
/// ran proves nothing of the tree after it — and no deadline: a post-fire burst is due at nothing.
///
/// **What is said while its commands run** may be their own write. A run a quiet tree started absorbs
/// it ([`Self::absorbed`]), and the rebase folds it. One the deadline forced started on a tree still
/// moving, so it absorbs nothing: what was said is owed, and the rebase folds nothing.
///
/// A forced run is read after all the same, for all its commands may have written, heard or not,
/// before the next burst's time begins. Were any of it first found in that burst's own time, it would
/// hold the burst's window open: where a read outlasts `max_settle` its run would be forced in turn,
/// and each after it, without end, over a tree nothing else writes.
#[derive(Debug)]
pub(crate) struct PostFireBurst {
    /// Which phase the burst is in: written at its birth, and as the read after the run is sent
    /// ([`crate::model::HeldAnchor::send_rebase`]).
    pub(super) phase: PostFirePhase,
    /// What of the run's input its failed Effects were handed: the file of each failed per-file
    /// Effect, or the whole subtree where a subtree Effect failed. The baseline moves over none of
    /// it ([`crate::model::HeldAnchor::kept`]).
    pub(super) failed: PathScope,
    /// What the run absorbed: what was said that its command may have written — an event while it
    /// ran, and what a bind another claim asked for found against the fire-time view until the rebase
    /// answered — each as the chain a walk reads for it ([`crate::model::EntryNote`]); the whole
    /// subtree where an overflow met the run, or its anchor left its name or refused it. Owed a fold:
    /// the rebase reads it, and the baseline moves over it; where the rebase could not read, it is
    /// owed a read. `None` where the deadline forced the run: what was said is owed one at once.
    pub(super) absorbed: Option<PathScope>,
    /// When the first change came that the run does not absorb, one that would have woken a watch
    /// at rest: it wakes the burst that follows ([`PreFireBurst::woken`]), however long the run and
    /// the read after it go on. `None` where none came, that burst woken at its birth.
    pub(super) woken: Option<Instant>,
}

/// Post-fire phase discriminator: each phase holds the one thing it waits on, the run or the read.
///
/// `Awaiting`: the fire's Effects are out, and each completion of one counts its [`Run`] down; the
/// last sends the rebase, or ends the burst where the run left nothing to read. Each command bounds
/// the wait by its own deadline, where it runs.
///
/// `Rebasing` holds the walk in flight as `Verifying` does — a [`ProbeSlot`] with the walk's root,
/// what it was sent for and when. An answer that read all it was sent for moves the baseline to the
/// view, but for what the run failed and what is owed since, and over nothing where the deadline
/// forced the run; one that could not commits nothing. Either ends the burst.
#[derive(Debug)]
pub(crate) enum PostFirePhase {
    Awaiting(Run),
    /// The run's one read, in flight. `slot` holds the correlation its response must echo; the single
    /// disarm at response dispatch is the consume-once guarantee. `root` is where the walk roots
    /// under its anchor and its answer is committed, `obligation` what the walker was told to read
    /// afresh, and `sent` when it was sent: the run's last completion. `opened` is where the window
    /// of the burst that follows opens: at the last thing an event said since. No window crosses a
    /// run, so none opens past a fire but here.
    Rebasing {
        slot: ProbeSlot,
        root: EntryPath,
        obligation: ProofObligation,
        sent: Instant,
        opened: Option<WindowOpening>,
    },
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
    /// No run awaits it: the watch awaits none, or the run it awaits did not mint this Effect —
    /// another run's — or has ended.
    Unawaited,
}

/// When a burst's window last opened, by what, and at which entry. The window closes a `settle` after
/// `at`.
#[derive(Debug, Clone, Eq, PartialEq)]
pub(crate) struct WindowOpening {
    pub(crate) at: Instant,
    /// At the entry an event or a bind's finding named, the anchor where the watch holds it for the
    /// first time, or anew, or the first a commit showed of the kind that reopened the window; at
    /// none where no one entry opened it: a burst born over what is owed, or told several things at
    /// once.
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
    /// A burst born at `born`, timed by `spec`, its window `opened` by what asked it for quiet, if
    /// anything did, and woken at `woken`, by a change a run left it, or else at its birth. Its bound
    /// falls `max_settle` past its birth alone: counted from what woke it, where the read after a
    /// run outlasts it, it would force each run in turn, over a tree nothing else touches. It may
    /// read from its birth, and rests for its first read over `debt`, what its view is owed, by the
    /// rule every later rest takes ([`Self::rest`]); one that reads at its birth sends that read
    /// over its first rest.
    #[must_use]
    pub(crate) fn new(
        debt: &ViewDebt, opened: Option<WindowOpening>, woken: Option<Instant>, born: Instant,
        spec: SettleSpec,
    ) -> Self {
        let mut burst = Self {
            deadline: Deadline::Armed(born + spec.max_settle),
            phase: PreFirePhase::Batching { until: born },
            opened,
            next_read: born,
            woken: woken.unwrap_or(born),
        };
        burst.rest_again(debt, spec.settle);
        burst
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

    /// The read the burst rests for over `debt`, what its view is owed, and the instant it is due:
    /// a look at [`Self::next_read`], where one is owed ([`ViewDebt::owes_look`]) and comes before
    /// the window's close; the closing read at the close otherwise — a `settle` after the window
    /// last opened, and never before `next_read`; `next_read` itself where nothing has opened it. A
    /// look its pace holds past the close is the closing read's to take, which reads all that was
    /// said.
    #[must_use]
    pub(crate) fn rest(&self, debt: &ViewDebt, settle: Duration) -> (Reach, Instant) {
        let next_read = self.next_read;
        let close =
            self.opened.as_ref().map_or(next_read, |opened| (opened.at + settle).max(next_read));
        if debt.owes_look() && next_read < close {
            (Reach::Look, next_read)
        } else {
            (Reach::Close, close)
        }
    }

    /// The burst rests for the read it takes next ([`Self::rest`]), until the instant that read is
    /// due.
    pub(super) fn rest_again(&mut self, debt: &ViewDebt, settle: Duration) {
        let (_, until) = self.rest(debt, settle);
        self.phase = PreFirePhase::Batching { until };
    }

    /// Its tree is to be read whole, anew, from `now`: what the last look cost paces the reads of
    /// the tree it read, not of this one. The window opens again where `opened` is, and stands where
    /// it is not.
    pub(super) fn renew(&mut self, opened: Option<WindowOpening>, now: Instant) {
        self.next_read = now;
        self.opened = opened.or_else(|| self.opened.take());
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

    /// A look sent at `sent` answered at `now`: the next read waits [`LOOK_REST`] times what it cost,
    /// from its answer. The cost is the engine's own measure, emission to answer: under a busy pool
    /// it counts the wait for a worker too.
    pub(super) fn pace(&mut self, sent: Instant, now: Instant) {
        self.next_read = now + now.saturating_duration_since(sent).saturating_mul(LOOK_REST);
    }
}

impl PostFireBurst {
    /// The fire: a burst past it awaits `run`, whose pre-fire burst concluded by `reason`, which
    /// says whether it absorbs ([`Self::absorbed`]). `run` holds at least one Effect, so a post-fire
    /// burst is born awaiting a completion, having failed nothing and absorbed nothing yet.
    #[must_use]
    pub(super) fn new(run: Run, reason: &StableReason) -> Self {
        Self {
            phase: PostFirePhase::Awaiting(run),
            failed: PathScope::default(),
            absorbed: match reason {
                StableReason::Natural => Some(PathScope::default()),
                StableReason::Forced(_) => None,
            },
            woken: None,
        }
    }

    #[must_use]
    pub(crate) const fn phase(&self) -> &PostFirePhase {
        &self.phase
    }

    /// What the run absorbed; `None` where the deadline forced it, which absorbs nothing — see the
    /// field doc.
    #[must_use]
    pub(crate) const fn absorbed(&self) -> Option<&PathScope> {
        self.absorbed.as_ref()
    }

    /// Apply the completion of the Effect minted `correlation`, which ended as `outcome` says,
    /// returning its verdict: the awaited [`Run`] counts it, and where it failed, what it was handed
    /// joins [`Self::failed`], read under `base`: its file's path, or the whole subtree for a subtree
    /// run's. `Rebasing` awaits none, and a completion no run awaits joins nothing.
    #[must_use]
    pub(super) fn note_effect_completion(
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
                Some(file) => self.failed.insert(Arc::from(file.under(base))),
                None => self.failed = PathScope::Whole,
            }
        }
        verdict
    }
}

impl ActiveBurst {
    /// When its window last opened, and by what; past its fire, where that of the burst that follows
    /// opens ([`PostFirePhase::Rebasing`]).
    pub(super) const fn opened(&self) -> Option<&WindowOpening> {
        match self {
            Self::PreFire(burst) => burst.opened.as_ref(),
            Self::PostFire(burst) => match &burst.phase {
                PostFirePhase::Awaiting(_) => None,
                PostFirePhase::Rebasing { opened, .. } => opened.as_ref(),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AwaitVerdict, Deadline, Failures, PathScope, PostFireBurst, PreFireBurst, PreFirePhase,
        QuiescenceVerdict, Reach, Run, RunEnd, StableReason, ViewDebt, Window, quiescence_verdict,
    };
    use crate::model::debt::EntryNote;
    use crate::testkit::{
        MAX_SETTLE, SETTLE, SETTLE_SPEC, batching_burst, opened, paths, rebasing, run,
    };
    use specter_core::testkit::entry_path;
    use specter_core::{CorrelationId, EffectOutcome, ProofAuthority, Termination, WindowTrigger};
    use std::num::NonZeroU32;
    use std::path::Path;
    use std::sync::Arc;
    use std::time::Instant;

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
        let mut burst = PostFireBurst::new(run, &StableReason::Natural);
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
        let mut per_file = PostFireBurst::new(run, &StableReason::Natural);
        for (number, outcome) in [(5, failed), (9, failed), (6, EffectOutcome::Ok), (7, failed)] {
            let _ = per_file.note_effect_completion(CorrelationId::from(number), outcome, base);
        }
        assert_eq!(paths(&per_file.failed), [Path::new("/w"), Path::new("/w/d/b")]);

        let run = Run::new(CorrelationId::from(1));
        let mut subtree = PostFireBurst::new(run, &StableReason::Natural);
        let _ = subtree.note_effect_completion(CorrelationId::from(1), failed, base);
        assert!(matches!(subtree.failed, PathScope::Whole));
    }

    /// `Rebasing` awaits no run, so a completion there counts nothing.
    #[test]
    fn note_effect_completion_on_rebasing_is_unawaited() {
        let fired = PostFireBurst::new(run(1, 1), &StableReason::Natural);
        let mut burst = PostFireBurst { phase: rebasing(), ..fired };
        assert_eq!(
            burst.note_effect_completion(
                CorrelationId::from(1),
                EffectOutcome::Ok,
                Path::new("/w")
            ),
            AwaitVerdict::Unawaited
        );
    }

    /// [`PreFireBurst::rest`]'s rule, row by row: a look at the pace where one is owed and comes
    /// before the window's close, and the close otherwise, never before the pace.
    #[test]
    fn rest_takes_a_look_where_one_is_owed_before_the_close() {
        let born = Instant::now();
        let mut debt = ViewDebt::new();
        let mut burst = batching_burst();
        burst.next_read = born;
        burst.opened = Some(opened(born, WindowTrigger::Event));
        let close = (Reach::Close, born + SETTLE);
        assert_eq!(burst.rest(&debt, SETTLE), close, "no look owed: the close");

        debt.note(&EntryNote::Listing(Arc::from(Path::new("/w"))));
        assert_eq!(burst.rest(&debt, SETTLE), (Reach::Look, born), "a look owed, before the close");

        burst.next_read = born + SETTLE * 2;
        assert_eq!(
            burst.rest(&debt, SETTLE),
            (Reach::Close, born + SETTLE * 2),
            "a look the pace holds past the close is the close's, at the pace",
        );
    }

    /// A burst is born resting by the rule, its bound a `max_settle` on: over a listing's event,
    /// for a look at once.
    #[test]
    fn a_burst_born_over_a_listing_rests_for_a_look_at_once() {
        let born = Instant::now();
        let mut debt = ViewDebt::new();
        debt.note(&EntryNote::Listing(Arc::from(Path::new("/w"))));
        let opened = opened(born, WindowTrigger::Event);

        let burst = PreFireBurst::new(&debt, Some(opened), None, born, SETTLE_SPEC);

        assert!(matches!(burst.phase, PreFirePhase::Batching { until } if until == born));
        assert_eq!(burst.rest(&debt, SETTLE).0, Reach::Look, "for a look");
        assert_eq!(burst.deadline(), Deadline::Armed(born + MAX_SETTLE));
    }
}
