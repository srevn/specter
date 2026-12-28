//! One fire cycle of a watch: its two sides across the fire, the instants each acts at, the walk
//! either waits for and the run between them, and what a walk's answer concludes.

use crate::watch::state::debt::{PathScope, ViewDebt};
use specter_core::{
    CorrelationId, EffectOutcome, EntryPath, Failures, ProbeCorrelation, SettleSpec, WindowOrigin,
};
use std::borrow::Cow;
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
/// ([`ViewDebt`]). So the fire transition (`Verifying → Awaiting`) puts a [`PostFireBurst`] in a
/// [`PreFireBurst`]'s place and carries nothing across: every field of the first is an instant or a
/// phase with no reader past it.
///
/// **Pre-fire** (`Batching | Verifying | Draining`): the burst waits out its window, reads, and
/// judges each closing read's answer ([`PreFireBurst::verdict`]).
///
/// **Post-fire** (`Awaiting | Rebasing`): the run, which absorbs what is said while its command runs
/// unless the deadline forced it, then, where it left anything to read, the rebase — one read of
/// the *post-command* tree ([`ViewDebt::rebase`]), a cut that proves nothing and is not read again.
///
/// Each side is boxed: a burst is the one large state a watch holds, and holds only while it runs,
/// so an idle watch is the size of its other states.
#[derive(Debug)]
pub(in crate::watch) enum ActiveBurst {
    PreFire(Box<PreFireBurst>),
    PostFire(Box<PostFireBurst>),
}

/// Pre-fire lifecycle — every phase before the fire transition: the instants the burst acts at.
///
/// The burst rests until the read it takes next ([`Self::rest`]): a look, where a listing moved or
/// an entry left its name and its pace allows ([`Self::next_read`]), before its window closes; its
/// closing read otherwise, when the window closes a `settle` after what last asked it for quiet
/// ([`Self::opened`]). A closing read's answer is judged once what it said is taken in
/// ([`Self::verdict`]); a look's never is.
#[derive(Debug)]
pub(in crate::watch) struct PreFireBurst {
    /// The burst's bound: armed at its birth, and reached as it is taken
    /// ([`crate::watch::HeldAnchor::take_due`]).
    pub(super) deadline: Deadline,
    /// Which phase the burst is in: written by the held anchor's edges.
    pub(super) phase: PreFirePhase,
    /// When the window last opened, by what, and at which entry: an event, or a commit that reopened
    /// it. `None` where nothing has asked the burst for quiet: its window is closed.
    pub(super) opened: Option<WindowOpening>,
    /// The earliest instant the burst's next read may start: its birth, or the last read of its tree
    /// whole, anew ([`Self::renew`]); a look's rest, counted from the look's answer ([`Self::pace`]);
    /// or a `settle` after a walk that could not read.
    pub(super) next_read: Instant,
    /// When what woke the burst came: its birth, or, past a run, the first change that run left it
    /// ([`PostFireBurst::woken`]). The instant an `absorb` window is asked at, for whether it takes
    /// the burst in ([`crate::watch::HeldAnchor::folds`]).
    pub(super) woken: Instant,
}

/// Pre-fire phase discriminator.
///
/// `Batching` holds the instant the burst rests until, `Verifying` the walk in flight. `Draining`
/// holds nothing: its exit is a fresh query over the live tree
/// ([`crate::watch::WatchState::holds_ancestors_as`]), asked as a step ends in which a hold may have
/// dropped ([`crate::Engine::sweep_draining`]).
#[derive(Debug)]
pub(in crate::watch) enum PreFirePhase {
    /// No walk in flight: the burst rests until `until`, the instant [`PreFireBurst::rest`] gave as
    /// it began to rest.
    Batching { until: Instant },
    /// A walk in flight, the read `reach` says.
    Verifying { reach: Reach, walk: Walk },
    /// Self-stable, its run held back ([`crate::Engine::holds_back`]). It keeps nothing of what
    /// concluded it: the tree is the view, as after any read, and the reconfirm read, taken once
    /// nothing holds it or an `absorb` takes it in, is judged by its own answer.
    Draining,
}

/// A walk in flight, as its answer is met: by the correlation it echoes, at the directory the walk
/// roots at, where what it read is committed, and by when it was sent.
///
/// The phase that waits for it holds it, so a watch waits for one at most, and holds it until what
/// its answer says moves the burst on. One overwritten or let go with its burst loses the walk's
/// time and nothing else: what it was sent for is the view's debt ([`ViewDebt::cover`]), and its
/// answer is stale.
#[derive(Debug)]
pub(crate) struct Walk {
    pub(crate) correlation: ProbeCorrelation,
    /// Its path under the anchor.
    pub(in crate::watch) root: EntryPath,
    pub(in crate::watch) sent: Instant,
}

/// Which read a pre-fire burst rests for, or has in flight.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(in crate::watch) enum Reach {
    /// What a listing's event or a departure asked for: the listings said to have moved, and no more.
    /// Its answer is committed and sorted, and never judged: it shows new entries, so they are
    /// watched and timed, and its "no difference" proves nothing.
    Look,
    /// The read a window closes on: all that events said, all that is owed, all that no watch speaks
    /// for. Its answer is judged.
    Close,
}

/// Who said what a watch is told ([`crate::watch::HeldAnchor::take_note`]). A burst past its fire
/// parts on it: what is said while its commands run may be the commands' own write.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) enum NoteOrigin {
    /// An event: the kernel said it, or a bind found it in the round of a drain's step
    /// ([`crate::step::Step::origin`]).
    Event,
    /// What the watch's own walk, or a bind its own claim asked for, found against its view.
    Own,
    /// What a bind another claim asked for, or none, found against the watch's view in any other
    /// step.
    Other,
}

/// Post-fire lifecycle — the run, then the rebase over the *post-command* tree.
///
/// The rebase, sent where the run left anything to read ([`ViewDebt::rebase`]), is one read: its
/// answer is a cut, not a proof, and it is not read again. A walk that finds its root gone takes
/// none, and is followed by one of the listing that held the root; one rooted below an anchor found
/// replaced says nothing of that, and gives way to one of the whole subtree. What the pre-fire burst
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
pub(in crate::watch) struct PostFireBurst {
    /// Which phase the burst is in: written at its birth, and as the read after the run is sent
    /// ([`crate::watch::HeldAnchor::wait_for_rebase`]).
    pub(super) phase: PostFirePhase,
    /// What of the run's input its failed Effects were handed: the file of each failed per-file
    /// Effect, or the whole subtree where a subtree Effect failed. The baseline moves over none of
    /// it ([`Self::kept`]).
    failed: PathScope,
    /// What the run absorbed: what was said that its command may have written — an event while it
    /// ran, and, until the rebase answered, what a bind another claim asked for found against the
    /// fire-time view, or a root the rebase found gone — each as the chain a walk reads for it
    /// ([`crate::watch::state::EntryNote`]); the whole subtree where that was of its anchor, or an
    /// overflow met the run ([`crate::watch::HeldAnchor::absorb_whole`]). Owed a fold: the rebase
    /// reads it, and the baseline moves over it; where the rebase could not read, it is owed a read.
    /// `None` where the deadline forced the run: what was said is owed one at once.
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
/// `Rebasing` holds the walk in flight as `Verifying` does. An answer that read all it was sent for
/// moves the baseline to the view, but for what the run failed and what is owed since, and over
/// nothing where the deadline forced the run; one that could not commits nothing. Either ends the
/// burst; one whose root was gone has the listing that held it walked in its place.
#[derive(Debug)]
pub(in crate::watch) enum PostFirePhase {
    Awaiting(Run),
    /// The run's one read, in flight, sent at the run's last completion. `opened` is where the window
    /// of the burst that follows opens: at the last thing an event said since. No window crosses a
    /// run, so none opens past a fire but here.
    Rebasing {
        walk: Walk,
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
    pub(in crate::watch) const fn outstanding(&self) -> u32 {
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
    pub(in crate::watch) fn note(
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
pub(in crate::watch) enum AwaitVerdict {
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
pub(in crate::watch) struct WindowOpening {
    pub(in crate::watch) at: Instant,
    /// At the entry an event or a bind's finding named, the anchor where the watch holds it for the
    /// first time, or anew, or the first a commit showed of the kind that reopened the window; at
    /// none where no one entry opened it: a burst born over what is owed, or told several things at
    /// once.
    pub(in crate::watch) origin: WindowOrigin,
}

/// A burst's bound: the instant it falls at, its birth `max_settle` on. Reached, the next answer of
/// a closing read that read is the burst's last, whatever arrives.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(in crate::watch) enum Deadline {
    Armed(Instant),
    Reached,
}

/// Why a burst concluded: its window closed, or its deadline cut the window short, by what last
/// opened it ([`Self::forced`]).
///
/// [`PreFireBurst::verdict`] alone makes one, of the answer that concluded its burst: so what is
/// handed one, a run's start or a pin, is told of a burst that concluded, and asks no phase. Whose
/// burst it was is no part of it.
#[derive(Debug, Eq, PartialEq)]
pub(crate) struct StableReason {
    forced: Option<WindowOrigin>,
}

impl StableReason {
    /// What last opened the window the deadline cut short; `None` where the window had closed.
    #[must_use]
    pub(crate) const fn forced(&self) -> Option<&WindowOrigin> {
        self.forced.as_ref()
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
    pub(super) fn new(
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
    pub(in crate::watch) const fn phase(&self) -> &PreFirePhase {
        &self.phase
    }

    #[must_use]
    pub(in crate::watch) const fn deadline(&self) -> Deadline {
        self.deadline
    }

    #[must_use]
    pub(in crate::watch) const fn opened(&self) -> Option<&WindowOpening> {
        self.opened.as_ref()
    }

    /// The instant the burst next acts with nothing said to it: its bound while armed, or the instant
    /// it rests until, whichever falls first; none where its bound is reached and it rests for
    /// nothing. It reads the two fields the burst's own edges write, and nothing else: the registry
    /// files the burst by it at each of them ([`crate::watch::Watches::due`]).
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
    pub(in crate::watch) fn rest(&self, debt: &ViewDebt, settle: Duration) -> (Reach, Instant) {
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

    /// Whether the answer of its walk in flight is its last: a closing read's, the deadline reached.
    #[must_use]
    pub(super) const fn reads_last(&self) -> bool {
        matches!(self.deadline, Deadline::Reached)
            && matches!(self.phase, PreFirePhase::Verifying { reach: Reach::Close, .. })
    }

    /// Why the answer of its walk in flight, read whole and taken in, concludes it; `None` where it
    /// does not. A closing read's does where it met the window closed, and, the deadline reached,
    /// where it met it open, forced by what last opened it. A look's never does.
    #[must_use]
    pub(super) fn verdict(&self, settle: Duration) -> Option<StableReason> {
        let PreFirePhase::Verifying { reach: Reach::Close, walk } = &self.phase else {
            return None;
        };
        // Met open: opened less than a `settle` before the walk was sent, which the deadline then
        // took early, or since.
        let open = self.opened.as_ref().filter(|opened| opened.at + settle > walk.sent);
        match (open, self.deadline) {
            (None, _) => Some(StableReason { forced: None }),
            (Some(opened), Deadline::Reached) => {
                Some(StableReason { forced: Some(opened.origin.clone()) })
            }
            (Some(_), Deadline::Armed(_)) => None,
        }
    }

    /// The burst concluded on its walk's answer, and its run is held back.
    pub(super) fn drain(&mut self) {
        // A conclusion is a walk's answer's, so the phase it leaves is `Verifying`.
        debug_assert!(
            matches!(self.phase, PreFirePhase::Verifying { .. }),
            "drain off a phase that answered no walk: {:?}",
            self.phase,
        );
        self.phase = PreFirePhase::Draining;
    }

    /// The walk in flight is done with what it was sent for, by its answer at `now`: that was read,
    /// or went with the walk's root. It is owed every later closing read ([`ViewDebt::owe_covered`]).
    /// A look paces the next read ([`Self::pace`]). A closing read was sent for every directory no
    /// walk could read ([`ViewDebt::closing_read`]), so none is unread but what its answer says is,
    /// and one that closes again is named again.
    pub(super) fn finish_walk(&mut self, debt: &mut ViewDebt, now: Instant) {
        debt.owe_covered();
        match self.phase {
            PreFirePhase::Verifying { reach: Reach::Look, walk: Walk { sent, .. } } => {
                self.pace(sent, now);
            }
            PreFirePhase::Verifying { reach: Reach::Close, .. } => debt.clear_unread(),
            PreFirePhase::Batching { .. } | PreFirePhase::Draining => {}
        }
    }

    /// A look sent at `sent` answered at `now`: the next read waits [`LOOK_REST`] times what it cost,
    /// from its answer. The cost is the engine's own measure, emission to answer: under a busy pool
    /// it counts the wait for a worker too.
    fn pace(&mut self, sent: Instant, now: Instant) {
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
            absorbed: reason.forced().is_none().then(PathScope::default),
            woken: None,
        }
    }

    #[must_use]
    pub(in crate::watch) const fn phase(&self) -> &PostFirePhase {
        &self.phase
    }

    /// What the run absorbed; `None` where the deadline forced it, which absorbs nothing — see the
    /// field doc.
    #[must_use]
    pub(super) const fn absorbed(&self) -> Option<&PathScope> {
        self.absorbed.as_ref()
    }

    /// What the baseline keeps where it moves past this fire ([`crate::watch::Baseline::rebase`]),
    /// `debt` being what the view is owed. At the run's last completion, what the run failed, the
    /// view being the tree the fire was decided on. At the answer of the read after it, also every
    /// path the view is owed, and each entry as it was said — a listing, a file, a departure its
    /// own: the burst that follows reads them, and runs where they differ. A forced run's read folds
    /// nothing: it may find moved what no path that was said names.
    #[must_use]
    pub(super) fn kept(&self, debt: &ViewDebt) -> Cow<'_, PathScope> {
        match (&self.phase, &self.absorbed) {
            (PostFirePhase::Awaiting(_), _) => Cow::Borrowed(&self.failed),
            (PostFirePhase::Rebasing { .. }, None) => Cow::Owned(PathScope::Whole),
            (PostFirePhase::Rebasing { .. }, Some(_)) => {
                let mut kept = debt.paths();
                kept.union(self.failed.clone());
                Cow::Owned(kept)
            }
        }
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
            Self::PreFire(burst) => burst.opened(),
            Self::PostFire(burst) => match &burst.phase {
                PostFirePhase::Awaiting(_) => None,
                PostFirePhase::Rebasing { opened, .. } => opened.as_ref(),
            },
        }
    }

    /// When what its watch has still to settle came: what woke it; past its fire, the first change
    /// its run leaves the burst that follows, `None` where it has left none.
    #[must_use]
    pub(in crate::watch) const fn woken(&self) -> Option<Instant> {
        match self {
            Self::PreFire(burst) => Some(burst.woken),
            Self::PostFire(burst) => burst.woken,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AwaitVerdict, Deadline, Failures, PathScope, PostFireBurst, PreFireBurst, PreFirePhase,
        Reach, Run, RunEnd, StableReason, ViewDebt,
    };
    use crate::testkit::{MAX_SETTLE, SETTLE, SETTLE_SPEC};
    use crate::watch::state::debt::EntryNote;
    use crate::watch::state::tests::{batching_burst, opened, paths, rebasing};
    use crate::watch::tests::{reason, run, walk};
    use specter_core::testkit::entry_path;
    use specter_core::{CorrelationId, EffectOutcome, Termination, WindowTrigger};
    use std::num::NonZeroU32;
    use std::path::Path;
    use std::sync::Arc;
    use std::time::Instant;

    fn non_zero(count: u32) -> NonZeroU32 {
        NonZeroU32::new(count).expect("a count of commands is never zero")
    }

    /// [`PreFireBurst::verdict`], row by row: a closing read's answer that met the window closed
    /// concludes, deadline or not; one that met it open, by what opened it less than a `settle`
    /// before the walk was sent or since, concludes nothing while the deadline is armed, and once
    /// it is reached is forced by that. A look's concludes nothing, whatever it met.
    #[test]
    fn verdict_judges_a_closing_read_by_the_window_it_met() {
        let a_settle_before = Instant::now();
        let sent = a_settle_before + SETTLE;
        let judged = |reach, at: Option<Instant>, deadline| {
            let phase = PreFirePhase::Verifying { reach, walk: walk(sent) };
            let opened = at.map(|at| opened(at, WindowTrigger::Surprise));
            PreFireBurst { deadline, phase, opened, ..batching_burst() }.verdict(SETTLE)
        };
        let surprise = opened(sent, WindowTrigger::Surprise).origin;
        let [natural, forced] = [None, Some(surprise)].map(|forced| Some(StableReason { forced }));
        for (at, armed, reached) in [
            (None, &natural, &natural),
            (Some(a_settle_before), &natural, &natural),
            (Some(a_settle_before + SETTLE / 2), &None, &forced),
            (Some(sent + SETTLE), &None, &forced),
        ] {
            assert_eq!(&judged(Reach::Close, at, Deadline::Armed(sent)), armed, "{at:?}");
            assert_eq!(&judged(Reach::Close, at, Deadline::Reached), reached, "{at:?}");
            for deadline in [Deadline::Armed(sent), Deadline::Reached] {
                assert_eq!(judged(Reach::Look, at, deadline), None, "{at:?}");
            }
        }
    }

    /// A run counts each completion of an Effect it minted down to its end, which hands over how
    /// its commands ended: how many there were, how many failed, and how the last of those ended. A
    /// completion it did not mint — before its first or past its last — counts nothing, nor does
    /// one once it has ended. A run is born with every Effect out.
    #[test]
    fn a_run_counts_to_its_end() {
        let run = run(5, 3);
        assert_eq!((run.len(), run.outstanding()), (non_zero(3), 3));
        let mut burst = PostFireBurst::new(run, &reason(None));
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
        let mut per_file = PostFireBurst::new(run, &reason(None));
        for (number, outcome) in [(5, failed), (9, failed), (6, EffectOutcome::Ok), (7, failed)] {
            let _ = per_file.note_effect_completion(CorrelationId::from(number), outcome, base);
        }
        assert_eq!(paths(&per_file.failed), [Path::new("/w"), Path::new("/w/d/b")]);

        let run = Run::new(CorrelationId::from(1));
        let mut subtree = PostFireBurst::new(run, &reason(None));
        let _ = subtree.note_effect_completion(CorrelationId::from(1), failed, base);
        assert!(matches!(subtree.failed, PathScope::Whole));
    }

    /// `Rebasing` awaits no run, so a completion there counts nothing.
    #[test]
    fn note_effect_completion_on_rebasing_is_unawaited() {
        let fired = PostFireBurst::new(run(1, 1), &reason(None));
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
