//! What a watch knows of its anchor: while it holds none, what stopped its path and what it has seen
//! of it; while it holds it, the tree as last read, what of it is owed a read, and the burst it is
//! in, with the edges that write the two.

use crate::watch::state::Baseline;
use crate::watch::state::burst::{
    ActiveBurst, AwaitVerdict, Deadline, NoteOrigin, PostFireBurst, PostFirePhase, PreFireBurst,
    PreFirePhase, Reach, Run, StableReason, Walk, WindowOpening,
};
use crate::watch::state::debt::{EntryNote, PathScope, PathSet, ViewDebt};
use crate::watch::state::reaction::SpawnState;
use crate::watch::state::snapshot::TreeSnapshot;
use specter_core::{
    ClassSet, CorrelationId, DescentWitness, Diff, DirSnapshot, EffectOutcome, ProbeFailure,
    ResourceId, ResourceKind, SettleSpec, StateLabel, UnwatchableKind, WindowOrigin, WindowTrigger,
};
use std::num::NonZeroU32;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

/// Whether a watch holds its anchor, with what it knows of it or holds of it.
#[derive(Debug)]
pub(in crate::watch) enum AnchorState {
    /// It holds no anchor. Between steps it rests where its path stopped; inside a step's round it
    /// may hold a claim on its anchor that awaits its answer.
    Pending(DescentState),
    /// It holds its anchor.
    Held(HeldAnchor),
}

impl AnchorState {
    /// The word the watch reads, on `list` and `show`: its burst's phase, `idle` where it is in none,
    /// and where it holds no anchor its descent's ([`DescentState::label`]).
    #[must_use]
    pub(in crate::watch) const fn label(&self) -> StateLabel {
        match self {
            Self::Pending(descent) => descent.label(),
            Self::Held(held) => match held.burst() {
                None => StateLabel::Idle,
                Some(ActiveBurst::PreFire(burst)) => match &burst.phase {
                    PreFirePhase::Batching { .. } => StateLabel::Batching,
                    PreFirePhase::Verifying { .. } => StateLabel::Verifying,
                    PreFirePhase::Draining => StateLabel::Draining,
                },
                Some(ActiveBurst::PostFire(burst)) => match &burst.phase {
                    PostFirePhase::Awaiting(_) => StateLabel::Awaiting,
                    PostFirePhase::Rebasing { .. } => StateLabel::Rebasing,
                },
            },
        }
    }
}

/// What a watch holds of its anchor.
///
/// It is given up whole: with the anchor's loss ([`crate::watch::WatchState::lose_anchor`]), or as
/// another object under the name takes its place, its burst alone standing ([`Self::replace`]). The
/// baseline is no part of it ([`Baseline`]).
///
/// The burst says when the tree is read and the debt what is owed a read. An edge that moves the
/// burst's phase, or an instant it is due at, is one of this, called in its watch's turn alone
/// ([`crate::Engine::lend`]), so a watch is always filed by the burst it holds. An edge of one side
/// of the fire, or of a burst's end, that finds no such burst is its caller's breach, and so is one
/// that would end a run with a command still out, for its last completion alone ends a run
/// ([`Self::awaits_run`]). Each is loud in a debug build, and writes nothing.
#[derive(Debug)]
pub(crate) struct HeldAnchor {
    view: AnchorView,
    /// What of the view is owed a read, whatever the burst does. Boxed, as a burst's sides are: each
    /// run reads every watch for what holds it back ([`crate::coverage::is_held`]), and passes this
    /// by.
    debt: Box<ViewDebt>,
    /// The burst it is in; `None` where it rests. What holds a `Draining` one back is kept nowhere:
    /// it is asked of the live tree and the registry at each consult ([`crate::coverage::is_held`]).
    burst: Option<ActiveBurst>,
}

impl HeldAnchor {
    /// An object of `kind`, as its kernel watch was put on it: nothing of it read, so all of it owed,
    /// and at rest.
    pub(in crate::watch) fn new(kind: ResourceKind) -> Self {
        Self { view: AnchorView::Unread(kind), debt: Box::new(ViewDebt::new()), burst: None }
    }

    /// Hold another object in its place, of `kind`. The burst stands, its instants as they were;
    /// all else that was held of the last object is handed back, what was said and owed of it with
    /// its view.
    pub(in crate::watch) fn replace(&mut self, kind: ResourceKind) -> Self {
        let burst = self.burst.take();
        std::mem::replace(self, Self { burst, ..Self::new(kind) })
    }

    /// `tree`, as a read that read all it was sent for leaves it, is the view: its one writer.
    pub(in crate::watch) fn install_view(&mut self, tree: TreeSnapshot) {
        self.view = AnchorView::Read(tree);
    }

    /// The anchor's kind: what its kernel watch was put on, then what was read there.
    #[must_use]
    pub(crate) const fn kind(&self) -> ResourceKind {
        match &self.view {
            AnchorView::Unread(kind) => *kind,
            AnchorView::Read(tree) => tree.kind(),
        }
    }

    /// The tree at the anchor as last read whole; `None` where no read has read it.
    #[must_use]
    pub(in crate::watch) const fn view(&self) -> Option<&TreeSnapshot> {
        match &self.view {
            AnchorView::Unread(_) => None,
            AnchorView::Read(tree) => Some(tree),
        }
    }

    /// What of the view is owed a read.
    #[must_use]
    pub(in crate::watch) const fn debt(&self) -> &ViewDebt {
        &self.debt
    }

    /// The view's listing, where it is a directory's.
    #[must_use]
    pub(crate) const fn view_dir(&self) -> Option<&Arc<DirSnapshot>> {
        match &self.view {
            AnchorView::Read(TreeSnapshot::Dir(listing)) => Some(listing),
            AnchorView::Read(TreeSnapshot::File(_)) | AnchorView::Unread(_) => None,
        }
    }

    /// Whether the view is one `baseline` does not hold ([`Baseline::holds`]); with no view nothing
    /// differs.
    #[must_use]
    pub(in crate::watch) fn differs(&self, baseline: &Baseline) -> bool {
        self.view().is_some_and(|view| !baseline.holds(view))
    }

    /// The burst the watch is in; `None` where it rests.
    #[must_use]
    pub(in crate::watch) const fn burst(&self) -> Option<&ActiveBurst> {
        self.burst.as_ref()
    }

    /// Its burst, where it is in one before its fire.
    #[must_use]
    const fn pre_fire_burst(&self) -> Option<&PreFireBurst> {
        match &self.burst {
            Some(ActiveBurst::PreFire(burst)) => Some(burst),
            Some(ActiveBurst::PostFire(_)) | None => None,
        }
    }

    /// Its burst, where it is in one past its fire.
    #[must_use]
    pub(super) const fn post_fire_burst(&self) -> Option<&PostFireBurst> {
        match &self.burst {
            Some(ActiveBurst::PostFire(burst)) => Some(burst),
            Some(ActiveBurst::PreFire(_)) | None => None,
        }
    }

    /// Whether its burst is past its fire: its run awaited, or the read after it.
    #[must_use]
    pub(crate) const fn is_past_fire(&self) -> bool {
        self.post_fire_burst().is_some()
    }

    /// True iff its burst is held in `Draining`.
    #[must_use]
    pub(crate) const fn is_draining(&self) -> bool {
        match &self.burst {
            Some(ActiveBurst::PreFire(burst)) => matches!(burst.phase, PreFirePhase::Draining),
            Some(ActiveBurst::PostFire(_)) | None => false,
        }
    }

    /// When its burst before its fire is next due ([`PreFireBurst::due`]); never past it, nor where
    /// the watch is in none.
    #[must_use]
    pub(crate) fn due(&self) -> Option<Instant> {
        self.pre_fire_burst()?.due()
    }

    /// True iff its burst is past its conclusion: held in `Draining`, where it concluded and holds
    /// its fire back, or past its fire.
    #[must_use]
    pub(in crate::watch) const fn has_concluded(&self) -> bool {
        self.is_draining() || self.is_past_fire()
    }

    /// How many commands of the run the watch awaits have not ended; `None` where it awaits none. A
    /// removal leaves them running, in the run it keeps ([`Self::into_run`]). An awaited run has
    /// one out: its last completion moves its burst on in the step that counts it
    /// ([`Run::outstanding`]).
    #[must_use]
    pub(crate) const fn outstanding(&self) -> Option<NonZeroU32> {
        match &self.burst {
            Some(ActiveBurst::PostFire(burst)) => match &burst.phase {
                PostFirePhase::Awaiting(run) => NonZeroU32::new(run.outstanding()),
                PostFirePhase::Rebasing { .. } => None,
            },
            Some(ActiveBurst::PreFire(_)) | None => None,
        }
    }

    /// The run the watch awaits, taken out of all it holds, which goes; `None` where it awaits none.
    /// Its arms are [`Self::outstanding`]'s, which a removal's line reads before the run is kept.
    #[must_use]
    pub(in crate::watch) fn into_run(self) -> Option<Run> {
        match self.burst? {
            ActiveBurst::PostFire(burst) => match burst.phase {
                PostFirePhase::Awaiting(run) => Some(run),
                PostFirePhase::Rebasing { .. } => None,
            },
            ActiveBurst::PreFire(_) => None,
        }
    }

    /// Whether the watch awaits its run, a command of it still out ([`Self::outstanding`]). Until
    /// its last completion the watch gives up nothing: what is found of its anchor meanwhile waits
    /// for the read after the run.
    #[must_use]
    pub(crate) const fn awaits_run(&self) -> bool {
        self.outstanding().is_some()
    }

    /// Whether the run the watch awaits absorbs what is said while its commands run, as one the
    /// deadline forced does not ([`PostFireBurst::absorbed`]).
    #[must_use]
    pub(in crate::watch) const fn absorbs(&self) -> bool {
        match &self.burst {
            Some(ActiveBurst::PostFire(burst)) => {
                matches!(burst.phase, PostFirePhase::Awaiting(_)) && burst.absorbed.is_some()
            }
            Some(ActiveBurst::PreFire(_)) | None => false,
        }
    }

    /// The walk in flight, in the phase that waits for it: `Verifying` before a fire, `Rebasing`
    /// past one. `None` where the watch waits for none.
    #[must_use]
    pub(crate) const fn walk(&self) -> Option<&Walk> {
        match &self.burst {
            Some(ActiveBurst::PreFire(burst)) => match &burst.phase {
                PreFirePhase::Verifying { walk, .. } => Some(walk),
                PreFirePhase::Batching { .. } | PreFirePhase::Draining => None,
            },
            Some(ActiveBurst::PostFire(burst)) => match &burst.phase {
                PostFirePhase::Rebasing { walk, .. } => Some(walk),
                PostFirePhase::Awaiting(_) => None,
            },
            None => None,
        }
    }

    /// Whether the read its burst before its fire has in flight is its last
    /// ([`PreFireBurst::reads_last`]).
    #[must_use]
    pub(in crate::watch) fn reads_last(&self) -> bool {
        self.pre_fire_burst().is_some_and(PreFireBurst::reads_last)
    }

    /// Whether its burst before its fire has reached its bound, past which nothing holds its run
    /// back ([`crate::Engine::fire`]).
    #[must_use]
    pub(crate) fn is_deadline_reached(&self) -> bool {
        self.pre_fire_burst().is_some_and(|burst| burst.deadline == Deadline::Reached)
    }

    /// Whether something asked its burst before its fire for quiet ([`PreFireBurst::opened`]): an
    /// event, an appearance, what an earlier burst left owed.
    #[must_use]
    pub(in crate::watch) fn is_asked(&self) -> bool {
        self.pre_fire_burst().is_some_and(|burst| burst.opened.is_some())
    }

    /// Whether its burst before its fire folds where it would run: the `absorb` window `state` holds
    /// ends past what woke that burst ([`PreFireBurst::woken`]), whether the window was live then
    /// or was armed since, as the burst went on. The burst may outlast the window: what began inside
    /// it is taken in whole.
    #[must_use]
    pub(in crate::watch) fn folds(&self, state: &SpawnState) -> bool {
        self.pre_fire_burst()
            .is_some_and(|burst| state.absorb_window_if_live(burst.woken).is_some())
    }

    /// `note` is said, from `origin`, at `now`.
    ///
    /// At rest a burst is born on it, its window open at the entry it names, and rests for its first
    /// read: a look at once for a listing or a departure, its window's close otherwise. A look is
    /// taken where it falls due, after the drain that named it, so it covers every listing that drain
    /// named.
    ///
    /// Before a fire its window opens there, whoever said it. A walk in flight is kept, and its
    /// answer meets the window open. A rest is cut short where the read it is for now falls sooner;
    /// one whose read falls later stands, and rests again as it ends. A draining burst rests again.
    ///
    /// Past a fire it is the run's or the next burst's, by who said it, and when:
    ///
    /// | said by | |
    /// |---|---|
    /// | an event while the commands run, the read after them, or, until that answers, another claim's bind | The commands may have written it, so the run folds it where it absorbs ([`PostFireBurst::absorbed`]). Under one the deadline forced it is owed, and wakes the next burst. |
    /// | the fire's own binds | The next burst's, which it neither wakes nor opens a window for: they were answered before the commands spawned, and no window crosses a run. |
    /// | an event once the run is over | The next burst's, which it wakes, its window opening there: nothing is the commands' by then. |
    pub(in crate::watch) fn take_note(
        &mut self, note: &EntryNote, origin: NoteOrigin, now: Instant, spec: SettleSpec,
    ) {
        match &mut self.burst {
            None => {
                self.debt.note(note);
                self.start_burst(Some(WindowOpening { at: now, origin: note.into() }), now, spec);
            }
            Some(ActiveBurst::PreFire(burst)) => {
                self.debt.note(note);
                burst.opened = Some(WindowOpening { at: now, origin: note.into() });
                let (_, due) = burst.rest(&self.debt, spec.settle);
                match &mut burst.phase {
                    PreFirePhase::Batching { until } => *until = due.min(*until),
                    draining @ PreFirePhase::Draining => {
                        *draining = PreFirePhase::Batching { until: due };
                    }
                    PreFirePhase::Verifying { .. } => {}
                }
            }
            Some(ActiveBurst::PostFire(burst)) => match (&mut burst.phase, origin) {
                (PostFirePhase::Awaiting(_), NoteOrigin::Event | NoteOrigin::Other)
                | (PostFirePhase::Rebasing { .. }, NoteOrigin::Own | NoteOrigin::Other) => {
                    if let Some(absorbed) = &mut burst.absorbed {
                        absorbed.insert(note.chain());
                    } else {
                        self.debt.owe_note(note);
                        burst.woken.get_or_insert(now);
                    }
                }
                (PostFirePhase::Awaiting(_), NoteOrigin::Own) => self.debt.note(note),
                (PostFirePhase::Rebasing { opened, .. }, NoteOrigin::Event) => {
                    self.debt.note(note);
                    *opened = Some(WindowOpening { at: now, origin: note.into() });
                    burst.woken.get_or_insert(now);
                }
            },
        }
    }

    /// Nothing read vouches for the tree: the whole of it is owed, and a burst is at hand to read
    /// it from `now`. `asked` is what asks for quiet, where anything does.
    ///
    /// A burst before its fire stands, its deadline and what woke it as they were, and its window
    /// too where nothing asks: neither a loss of word nor another tree under the name says when it
    /// was last asked for quiet. At rest one is born, a Seed, its window closed where nothing asks,
    /// so that it concludes on its first fully read answer; and so is one in place of a run's read
    /// in flight, which goes with the tree it was sent for.
    pub(in crate::watch) fn renew_burst(
        &mut self, asked: Option<WindowOrigin>, now: Instant, spec: SettleSpec,
    ) {
        if self.awaits_run() {
            debug_assert!(false, "renew_burst: the watch awaits its run");
            return;
        }
        self.debt.owe(PathScope::Whole);
        let opened = asked.map(|origin| WindowOpening { at: now, origin });
        match &mut self.burst {
            Some(ActiveBurst::PreFire(burst)) => burst.renew(opened, now),
            Some(ActiveBurst::PostFire(_)) | None => self.start_burst(opened, now, spec),
        }
    }

    /// A burst is born at `now` over all the view is owed, at rest or in place of the one that ends,
    /// its window `opened` by what asks it for quiet, if anything does. It names anew each directory
    /// it cannot read; and past a run it was woken by the first change that run left it.
    fn start_burst(&mut self, opened: Option<WindowOpening>, now: Instant, spec: SettleSpec) {
        self.debt.clear_unread();
        // A burst that ran nothing does not hand on what woke it: an `absorb` would take in, without
        // end, a writer that never stops.
        let woken = match &self.burst {
            Some(ActiveBurst::PostFire(ended)) => ended.woken,
            Some(ActiveBurst::PreFire(_)) | None => None,
        };
        let burst = PreFireBurst::new(&self.debt, opened, woken, now, spec);
        self.burst = Some(ActiveBurst::PreFire(Box::new(burst)));
    }

    /// Its burst before its fire, beside what its view is owed: what each edge of that side writes.
    /// Where it is in none, a debug build's panic points at the edge that asked.
    #[track_caller]
    fn pre_fire_mut(&mut self) -> Option<(&mut ViewDebt, &mut PreFireBurst)> {
        let Self { debt, burst: Some(ActiveBurst::PreFire(burst)), .. } = self else {
            debug_assert!(false, "no burst before its fire: {:?}", self.burst);
            return None;
        };
        Some((debt, burst))
    }

    /// The burst holds no walk, and rests for the read it takes next ([`PreFireBurst::rest`]) until
    /// that read is due. Its bound reached, it rests no more: hands back its closing read, which it
    /// takes now, its caller's to send ([`Self::send_read`]).
    #[must_use]
    pub(in crate::watch) fn rest_burst(&mut self, spec: SettleSpec) -> Option<Reach> {
        let (debt, burst) = self.pre_fire_mut()?;
        match burst.deadline {
            Deadline::Armed(_) => {
                burst.rest_again(debt, spec.settle);
                None
            }
            Deadline::Reached => Some(Reach::Close),
        }
    }

    /// What the burst is due at has fallen ([`Self::due`]), and is taken: its bound, which is
    /// reached, or its rest. Hands back the read it takes now, its caller's to send
    /// ([`Self::send_read`]).
    ///
    /// - At its bound, its closing read, but over a walk in flight, which is kept: its answer is
    ///   the burst's last ([`PreFireBurst::reads_last`]), or the closing read follows it at once,
    ///   so the bound holds whatever arrives.
    /// - At its rest, the read it rested for ([`PreFireBurst::rest`]); none where a note or a longer
    ///   settle moved that read later: it rests again until then, to be taken where that falls.
    #[must_use]
    pub(in crate::watch) fn take_due(&mut self, spec: SettleSpec) -> Option<Reach> {
        let (debt, burst) = self.pre_fire_mut()?;
        // Where it fell, and not the clock: a read moved later is taken in its own turn, though a
        // late tick is past that instant too.
        let at = burst.due()?;
        // The bound first where the two fall together: the rest taken first would leave the burst
        // due where it fell.
        if burst.deadline == Deadline::Armed(at) {
            burst.deadline = Deadline::Reached;
            match burst.phase {
                PreFirePhase::Batching { .. } | PreFirePhase::Draining => Some(Reach::Close),
                PreFirePhase::Verifying { .. } => None,
            }
        } else {
            match burst.rest(debt, spec.settle) {
                (reach, due) if due <= at => Some(reach),
                (_, until) => {
                    burst.phase = PreFirePhase::Batching { until };
                    None
                }
            }
        }
    }

    /// The burst takes a read of `reach`, covered as it is taken ([`ViewDebt::cover`]): hands back
    /// what it reads, a look's ([`ViewDebt::look`]) or a closing read's ([`ViewDebt::closing_read`]),
    /// `unwatched` answering what no kernel watch speaks for. `None`, its caller's breach, where no
    /// burst before its fire is there to wait for it.
    ///
    /// It holds something: a burst is born over what was said or is owed, and its conclusion alone
    /// discharges that. One that holds nothing is a breach, loud in a debug build; a release one
    /// takes the whole subtree, for a burst goes on by the read it sends alone.
    #[must_use]
    pub(in crate::watch) fn take_read(
        &mut self, reach: Reach, unwatched: impl FnOnce() -> PathScope,
    ) -> Option<PathScope> {
        let (debt, _) = self.pre_fire_mut()?;
        let read = match reach {
            Reach::Look => debt.look(),
            Reach::Close => debt.closing_read(unwatched),
        };
        debt.cover(reach);
        if read.is_empty() {
            debug_assert!(false, "take_read: nothing to read: {:?}", self.burst);
            return Some(PathScope::Whole);
        }
        Some(read)
    }

    /// The burst before its fire waits for `walk`, the read of `reach` it took ([`Self::take_read`]),
    /// in place of any walk in flight.
    pub(in crate::watch) fn wait_for_read(&mut self, reach: Reach, walk: Walk) {
        if let Some((_, burst)) = self.pre_fire_mut() {
            burst.phase = PreFirePhase::Verifying { reach, walk };
        }
    }

    /// What the commit of the walk in flight shows is sorted against what that walk was sent for
    /// ([`ViewDebt::sort`]), so before the walk is finished ([`PreFireBurst::finish_walk`]). Hands
    /// back what opens the window again ([`Self::note_walk_read`]).
    #[must_use]
    pub(in crate::watch) fn sort_diff(
        &mut self, diff: &Diff, base: &Path, prior: &TreeSnapshot, answer: &TreeSnapshot,
        proof: ClassSet,
    ) -> Option<WindowOrigin> {
        self.debt.sort(diff, base, prior, answer, proof)
    }

    /// The walk in flight read, but for `unread`, and its answer is in the view: it is finished
    /// ([`PreFireBurst::finish_walk`]), each of `unread` is unread from now on, or still, and the
    /// window opens at `now` where what the answer shows asks for quiet, by `origin`
    /// ([`Self::sort_diff`], [`Baseline::appearance`]). Hands back why that concludes the burst,
    /// where it does ([`PreFireBurst::verdict`]), judged once noted: what was read may have opened
    /// the window again.
    #[must_use]
    pub(in crate::watch) fn note_walk_read(
        &mut self, unread: PathSet, origin: Option<WindowOrigin>, now: Instant, spec: SettleSpec,
    ) -> Option<StableReason> {
        let (debt, burst) = self.pre_fire_mut()?;
        burst.finish_walk(debt, now);
        debt.join_unread(unread);
        if let Some(origin) = origin {
            burst.opened = Some(WindowOpening { at: now, origin });
        }
        burst.verdict(spec.settle)
    }

    /// The walk in flight found nothing at its root, `root`, below the anchor: it is finished
    /// ([`PreFireBurst::finish_walk`]), and that departure is said, the window opening at it at
    /// `now`. The burst is not judged, its bound reached or not: the view holds `root` still, and
    /// the listing that held it is yet to be read.
    pub(in crate::watch) fn note_walk_gone(&mut self, root: Arc<Path>, now: Instant) {
        if let Some((debt, burst)) = self.pre_fire_mut() {
            let note = &EntryNote::Gone(root);
            burst.finish_walk(debt, now);
            debt.note(note);
            burst.opened = Some(WindowOpening { at: now, origin: note.into() });
        }
    }

    /// The walk in flight could not read all it was sent for, as said at `now`: what no answer took
    /// in is named again, and the next read waits a `settle`, for the window may have closed, and
    /// would hold it back no more. A read that could not be taken asks for a read, not for quiet:
    /// the window stays as it was.
    pub(in crate::watch) fn note_walk_unread(&mut self, now: Instant, spec: SettleSpec) {
        if let Some((debt, burst)) = self.pre_fire_mut() {
            debt.name_covered();
            burst.next_read = now + spec.settle;
        }
    }

    /// The walk in flight, on either side of the fire, had cause to read `dir` and could not; returns
    /// whether that is news to the burst ([`ViewDebt::note_unread`]).
    pub(in crate::watch) fn note_unread(&mut self, dir: &Arc<Path>) -> bool {
        self.debt.note_unread(dir)
    }

    /// The burst concluded, and its run is held back.
    pub(in crate::watch) fn drain_burst(&mut self) {
        if let Some((_, burst)) = self.pre_fire_mut() {
            burst.drain();
        }
    }

    /// The burst, concluded by `reason`, crosses its fire, awaiting `run`: what the conclusion proved
    /// is owed no more ([`ViewDebt::discharge`]), and the burst's instants have no reader past it.
    pub(in crate::watch) fn fire_burst(&mut self, run: Run, reason: &StableReason) {
        if let Some((debt, _)) = self.pre_fire_mut() {
            debt.discharge(reason);
            self.burst = Some(ActiveBurst::PostFire(Box::new(PostFireBurst::new(run, reason))));
        }
    }

    /// The burst, concluded by `reason`, starts no run: `baseline` is the view from now on, whatever
    /// was said of it since, and the burst is over ([`Self::discharge_burst`]). One over no view, a
    /// first read's in flight, has concluded on nothing: its caller's breach, as one past its fire
    /// is.
    pub(in crate::watch) fn pin_burst(
        &mut self, reason: &StableReason, baseline: &mut Baseline, now: Instant, spec: SettleSpec,
    ) {
        let Self { view: AnchorView::Read(view), burst: Some(ActiveBurst::PreFire(_)), .. } = self
        else {
            debug_assert!(
                false,
                "pin_burst: no burst before its fire over a view: {:?}",
                self.burst
            );
            return;
        };
        *baseline = Baseline::Snapshot(view.clone());
        self.discharge_burst(reason, now, spec);
    }

    /// The burst, concluded by `reason`, is over with nothing run: what the conclusion proved is
    /// owed no more ([`ViewDebt::discharge`]), and the burst ends ([`Self::end_burst`]).
    pub(in crate::watch) fn discharge_burst(
        &mut self, reason: &StableReason, now: Instant, spec: SettleSpec,
    ) {
        self.debt.discharge(reason);
        self.end_burst(now, spec);
    }

    /// Count the completion of the Effect minted `correlation`, which ended as `outcome` says, toward
    /// the run the watch awaits: [`AwaitVerdict::Unawaited`] where it awaits none. What a failed
    /// Effect was handed is read under `base` ([`PostFireBurst::note_effect_completion`]).
    #[must_use]
    pub(in crate::watch) fn note_effect_completion(
        &mut self, correlation: CorrelationId, outcome: EffectOutcome, base: &Path,
    ) -> AwaitVerdict {
        match &mut self.burst {
            Some(ActiveBurst::PostFire(burst)) => {
                burst.note_effect_completion(correlation, outcome, base)
            }
            Some(ActiveBurst::PreFire(_)) | None => AwaitVerdict::Unawaited,
        }
    }

    /// The one read after its run is taken: what the run left to read, `unwatched` answering as a
    /// closing read asks it ([`ViewDebt::rebase`]). It covers nothing: what was said since is the
    /// next burst's to read. `None`, its caller's breach, where no run is over: before a fire, and
    /// while a command of the run is out.
    #[must_use]
    pub(in crate::watch) fn take_rebase(
        &self, unwatched: impl FnOnce() -> PathScope,
    ) -> Option<PathScope> {
        let Some(burst) = self.post_fire_burst().filter(|_| !self.awaits_run()) else {
            debug_assert!(false, "take_rebase: no run that is over: {:?}", self.burst);
            return None;
        };
        Some(self.debt.rebase(burst.absorbed(), unwatched))
    }

    /// The burst past its fire waits for `walk`, the read after its run ([`Self::take_rebase`]), in
    /// place of any walk in flight: where the next burst's window opens stands. The run, counted
    /// out, drops here.
    pub(in crate::watch) fn wait_for_rebase(&mut self, walk: Walk) {
        if self.awaits_run() {
            debug_assert!(false, "wait_for_rebase: the watch awaits its run");
            return;
        }
        if let Some(ActiveBurst::PostFire(burst)) = &mut self.burst {
            let opened = match &mut burst.phase {
                PostFirePhase::Awaiting(_) => None,
                PostFirePhase::Rebasing { opened, .. } => opened.take(),
            };
            burst.phase = PostFirePhase::Rebasing { walk, opened };
        } else {
            debug_assert!(false, "wait_for_rebase: no burst past its fire: {:?}", self.burst);
        }
    }

    /// The whole subtree is in doubt, by an overflow or by what was found of the anchor, and is the
    /// run's, which folds it where it absorbs ([`PostFireBurst::absorbed`]). Under one the deadline
    /// forced it is owed, and wakes the next burst at `woken`, where nothing said before did: `None`
    /// where it wakes no watch at rest.
    pub(in crate::watch) fn absorb_whole(&mut self, woken: Option<Instant>) {
        let Some(ActiveBurst::PostFire(burst)) = &mut self.burst else {
            debug_assert!(false, "absorb_whole: no burst past its fire: {:?}", self.burst);
            return;
        };
        if let Some(absorbed) = &mut burst.absorbed {
            *absorbed = PathScope::Whole;
        } else {
            self.debt.owe(PathScope::Whole);
            burst.woken = burst.woken.or(woken);
        }
    }

    /// The whole subtree is in doubt, by an overflow, and is no run's: it is owed, and past a fire
    /// wakes the next burst at `woken`, where nothing said before did.
    pub(in crate::watch) fn owe_whole(&mut self, woken: Instant) {
        self.debt.owe(PathScope::Whole);
        if let Some(ActiveBurst::PostFire(burst)) = &mut self.burst {
            burst.woken.get_or_insert(woken);
        }
    }

    /// Whether the hold is in doubt until the read after a run has answered: what put the whole
    /// subtree in doubt as the run's ([`Self::absorb_whole`]) may be of the anchor.
    #[must_use]
    pub(in crate::watch) fn is_in_doubt(&self) -> bool {
        match &self.burst {
            Some(ActiveBurst::PostFire(burst)) => {
                matches!(burst.absorbed().unwrap_or_else(|| self.debt.owed()), PathScope::Whole)
            }
            Some(ActiveBurst::PreFire(_)) | None => false,
        }
    }

    /// The burst ends at `now`, where a walk's answer, a conclusion that started no run, or a run
    /// that left nothing to read ended it. Where the view is owed anything still another is born in
    /// its place, and the watch rests otherwise.
    ///
    /// No event will announce what is owed, so over any of it the window of that burst opens at its
    /// birth, by a surprise: its quiet counts from the read that ends here. Told alone, it opens
    /// where the last thing said opened one ([`ActiveBurst::opened`]) — before a fire the ended
    /// burst's own, past it what was said since the run was over — and at its birth, by an event,
    /// where neither did. A window it opens itself was opened by no one entry.
    pub(in crate::watch) fn end_burst(&mut self, now: Instant, spec: SettleSpec) {
        if self.awaits_run() {
            debug_assert!(false, "end_burst: the watch awaits its run");
            return;
        }
        let Some(ended) = &self.burst else {
            debug_assert!(false, "end_burst: the watch rests");
            return;
        };
        if self.debt.is_empty() {
            return self.finish_burst();
        }
        let at_birth = |by| WindowOpening { at: now, origin: WindowOrigin { by, path: None } };
        let opened = if self.debt.owed().is_empty() {
            ended.opened().cloned().unwrap_or_else(|| at_birth(WindowTrigger::Event))
        } else {
            at_birth(WindowTrigger::Surprise)
        };
        self.start_burst(Some(opened), now, spec);
    }

    /// The burst ends at `now` over a walk that read nothing into the view.
    ///
    /// Before its fire it gives up, and the watch rests. Past it what the run absorbed, which its
    /// read could not take, is owed. That alone waits as what a burst that gave up left does: a burst
    /// born of it would read again at every `settle` a directory that stays closed. Where anything
    /// else was said or is owed, one is born ([`Self::end_burst`]), and reads it too.
    pub(in crate::watch) fn abandon_burst(&mut self, now: Instant, spec: SettleSpec) {
        if self.awaits_run() {
            debug_assert!(false, "abandon_burst: the watch awaits its run");
            return;
        }
        match &mut self.burst {
            // Asked before what the run absorbed joins what is owed.
            Some(ActiveBurst::PostFire(burst)) if !self.debt.is_empty() => {
                self.debt.owe(burst.absorbed.take().unwrap_or_default());
                self.end_burst(now, spec);
            }
            Some(ActiveBurst::PostFire(burst)) => {
                self.debt.owe(burst.absorbed.take().unwrap_or_default());
                self.finish_burst();
            }
            Some(ActiveBurst::PreFire(_)) => self.finish_burst(),
            None => debug_assert!(false, "abandon_burst: the watch rests"),
        }
    }

    /// The burst ends and the watch rests. What was said and no read answered is owed the next burst,
    /// each of whose closing reads reads it, and announces nothing to it. Dropped with the burst,
    /// the region it names would be taken from the view, its mtime unmoved, at every read after:
    /// loud once, then never read again.
    ///
    /// Nothing polls for what is owed at rest: it waits for the next change the watch hears, as a
    /// watch that rests on a refusal does ([`DescentFinding::is_refusal`]), so a region that stays
    /// unreadable is asked for once a change.
    fn finish_burst(&mut self) {
        self.debt.owe_covered();
        self.debt.owe_named();
        self.burst = None;
    }
}

/// The tree at an anchor a watch holds, by whether a read has read it. The anchor's kind is read
/// off either ([`HeldAnchor::kind`]), so none beside it can disagree.
#[derive(Debug)]
enum AnchorView {
    /// No read has read it: it is of the kind its kernel watch was put on.
    Unread(ResourceKind),
    /// As the last read that read it whole hands it back. A directory's entries are also the
    /// membership of the claims the watch holds under it, which a view let go gives back by them
    /// ([`HeldAnchor::release_view`]).
    Read(TreeSnapshot),
}

/// What a watch without its anchor last came to rest on, and what it has seen of its path.
///
/// Nothing of a look down its path is kept: a descent is a step's, and between steps the watch rests.
#[derive(Debug)]
pub(in crate::watch) struct DescentState {
    /// What stopped its path where it last came to rest: none until it has, since the watch was
    /// founded or lost its anchor. A prefix that moves or goes leaves it, so a watch that finds its
    /// anchor after it rested says so wherever it stood since.
    finding: Option<DescentFinding>,
    /// `Appeared` once its path was seen incomplete: an anchor found after that appeared. Never back,
    /// and never by an event: a listing's note names no entry, so it cannot tell the awaited name
    /// from a sibling's.
    witness: DescentWitness,
}

impl DescentState {
    /// The state of a watch that has not come to rest, having seen `witness` of its path.
    pub(in crate::watch) const fn new(witness: DescentWitness) -> Self {
        Self { finding: None, witness }
    }

    #[must_use]
    pub(in crate::watch) const fn finding(&self) -> Option<DescentFinding> {
        self.finding
    }

    #[must_use]
    pub(in crate::watch) const fn witness(&self) -> DescentWitness {
        self.witness
    }

    /// The watch comes to rest on `finding`; returns whether that is news: `false` where it rested
    /// on it already.
    #[must_use]
    pub(in crate::watch) fn wait_on(&mut self, finding: DescentFinding) -> bool {
        self.finding.replace(finding) != Some(finding)
    }

    /// Its path was seen incomplete: an anchor it finds from now on appeared.
    pub(in crate::watch) const fn note_incomplete(&mut self) {
        self.witness = DescentWitness::Appeared;
    }

    /// The word the watch reads: `parked` where it rests on a refusal, `pending` where it waits for
    /// a name, or has not come to rest.
    #[must_use]
    pub(in crate::watch) const fn label(&self) -> StateLabel {
        match self.finding {
            Some(finding) if finding.is_refusal() => StateLabel::Parked,
            Some(_) | None => StateLabel::Pending,
        }
    }
}

/// What stopped a watch's path, and the slot of the path it was met at: the watch stands on the
/// directory above that slot, or on the nearest above it whose watch binds.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum DescentFinding {
    /// Nothing is at the name, or what is there the path cannot run through.
    Absent(ResourceId),
    /// The anchor's own name holds what no watch is put on.
    Unwatchable(ResourceId, UnwatchableKind),
    /// The lookup of the name failed.
    Failed(ResourceId, ProbeFailure),
    /// The slot refused its watch, as the Tree holds ([`crate::tree::Tree::refusal`]).
    Refused(ResourceId),
    /// The anchor refused its read.
    Denied(ResourceId),
}

impl DescentFinding {
    /// The slot it was met at.
    #[must_use]
    pub(in crate::watch) const fn resource(self) -> ResourceId {
        match self {
            Self::Absent(resource)
            | Self::Unwatchable(resource, _)
            | Self::Failed(resource, _)
            | Self::Refused(resource)
            | Self::Denied(resource) => resource,
        }
    }

    /// Whether it is a refusal, which says nothing of the path and which no new registration puts
    /// in doubt; any other is an absence, the path seen incomplete.
    #[must_use]
    pub(crate) const fn is_refusal(self) -> bool {
        match self {
            Self::Failed(..) | Self::Refused(_) | Self::Denied(_) => true,
            Self::Absent(_) | Self::Unwatchable(..) => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ActiveBurst, AnchorView, AwaitVerdict, Baseline, CorrelationId, DescentFinding,
        DescentState, DescentWitness, EffectOutcome, HeldAnchor, NoteOrigin, PostFireBurst,
        PostFirePhase, PreFireBurst, PreFirePhase, ProbeFailure, Reach, ResourceId, SpawnState,
        StableReason, StateLabel, TreeSnapshot, UnwatchableKind, WindowOpening,
    };
    use crate::testkit::{MAX_SETTLE, SETTLE, SETTLE_SPEC};
    use crate::watch::state::burst::Deadline;
    use crate::watch::state::debt::{EntryNote, PathScope};
    use crate::watch::state::tests::{batching_burst, opened, paths, rebasing};
    use crate::watch::tests::{path_scope, reason, run, walk};
    use specter_core::testkit::file_leaf;
    use specter_core::{AbsorbMode, EntryKind, ResourceKind, Termination, WindowTrigger};
    use std::path::Path;
    use std::sync::Arc;
    use std::time::Instant;

    /// A burst before its fire, in `phase`.
    fn pre_fire(phase: PreFirePhase) -> ActiveBurst {
        ActiveBurst::PreFire(Box::new(PreFireBurst { phase, ..batching_burst() }))
    }

    /// A burst past its fire, in `phase`.
    fn post_fire(phase: PostFirePhase) -> ActiveBurst {
        let mut burst = PostFireBurst::new(run(1, 1), &reason(None));
        burst.phase = phase;
        ActiveBurst::PostFire(Box::new(burst))
    }

    /// `is_draining` is true of a burst in `Draining`, and of nothing else.
    #[test]
    fn is_draining_is_true_only_in_draining() {
        let verifying = PreFirePhase::Verifying { reach: Reach::Close, walk: walk(Instant::now()) };
        for (burst, draining) in [
            (Some(pre_fire(PreFirePhase::Draining)), true),
            (None, false),
            (Some(ActiveBurst::PreFire(Box::new(batching_burst()))), false),
            (Some(pre_fire(verifying)), false),
            (Some(post_fire(PostFirePhase::Awaiting(run(1, 1)))), false),
            (Some(post_fire(rebasing())), false),
        ] {
            let held = HeldAnchor { burst, ..HeldAnchor::new(ResourceKind::Dir) };
            assert_eq!(held.is_draining(), draining, "{held:?}");
        }
    }

    /// A watch without its anchor reads `parked` where it rests on a refusal, a lookup's, a watch's
    /// or a read's, and `pending` where it waits for a name, or has not come to rest.
    #[test]
    fn a_watch_without_its_anchor_reads_by_what_it_rests_on() {
        let resource = ResourceId::default();
        let denied = ProbeFailure::Denied { errno: 13 };
        let mut descent = DescentState::new(DescentWitness::Unobserved);
        assert_eq!(descent.label(), StateLabel::Pending, "not come to rest");
        for (finding, label) in [
            (DescentFinding::Absent(resource), StateLabel::Pending),
            (DescentFinding::Unwatchable(resource, UnwatchableKind::Special), StateLabel::Pending),
            (DescentFinding::Failed(resource, denied), StateLabel::Parked),
            (DescentFinding::Refused(resource), StateLabel::Parked),
            (DescentFinding::Denied(resource), StateLabel::Parked),
        ] {
            assert!(descent.wait_on(finding), "news: {finding:?}");
            assert_eq!(descent.label(), label, "{finding:?}");
        }
    }

    /// What is said to a held anchor, what a read takes of that, and how a burst ends over it.
    mod burst {
        use super::*;

        fn at(path: &str) -> Arc<Path> {
            Arc::from(Path::new(path))
        }

        /// A directory held in a burst before its fire, its view owed nothing.
        fn proving() -> HeldAnchor {
            let mut held = HeldAnchor::new(ResourceKind::Dir);
            held.renew_burst(None, Instant::now(), SETTLE_SPEC);
            held.debt.discharge(&reason(None));
            held
        }

        /// [`proving`]'s burst past its fire, awaiting the run `reason` concluded it to.
        fn awaiting(reason: &StableReason) -> HeldAnchor {
            let mut held = proving();
            held.fire_burst(run(1, 1), reason);
            held
        }

        /// The one command of the run `held` awaits, handed the file `0`, ends as `outcome`: the
        /// run's last completion, counted.
        fn end_run(held: &mut HeldAnchor, outcome: EffectOutcome) {
            let counted =
                held.note_effect_completion(CorrelationId::from(1), outcome, Path::new("/w"));
            assert!(matches!(counted, AwaitVerdict::Ended(_)), "{counted:?}");
        }

        /// Why a burst concluded whose deadline forced its run, an event holding its window open.
        fn forced() -> StableReason {
            reason(Some(WindowTrigger::Event))
        }

        /// The burst `held` is in past its fire.
        fn past_fire(held: &HeldAnchor) -> &PostFireBurst {
            let Some(ActiveBurst::PostFire(burst)) = held.burst() else {
                panic!("past its fire: {:?}", held.burst())
            };
            burst
        }

        /// When the window of `held`'s burst before its fire last opened.
        fn window(held: &HeldAnchor) -> Option<WindowOpening> {
            let Some(ActiveBurst::PreFire(burst)) = held.burst() else {
                panic!("before its fire: {:?}", held.burst())
            };
            burst.opened.clone()
        }

        /// A burst before its fire folds by a window that ends past what woke it: one live then, or
        /// one armed since, were it of no width. One woken as its window ends runs, as one with no
        /// window does; and a watch at rest, or past its fire, has no burst to fold.
        #[test]
        fn a_burst_folds_by_a_window_that_ends_past_what_woke_it() {
            let before = Instant::now();
            let armed = before + SETTLE;
            let ends = armed + SETTLE;
            let window = |expiry| {
                let mut state = SpawnState::default();
                state.arm_absorb(expiry, AbsorbMode::ConsumeOnFirst);
                state
            };
            let woken = |at| {
                let mut held = HeldAnchor::new(ResourceKind::Dir);
                held.renew_burst(None, at, SETTLE_SPEC);
                held
            };

            assert!(woken(armed).folds(&window(ends)), "woken inside it");
            assert!(woken(before).folds(&window(ends)), "met by its arming");
            assert!(woken(before).folds(&window(armed)), "met by one of no width");
            assert!(!woken(ends).folds(&window(ends)), "woken as it ends");
            assert!(!woken(armed).folds(&SpawnState::default()), "no window");
            let live = window(Instant::now() + MAX_SETTLE);
            assert!(!HeldAnchor::new(ResourceKind::Dir).folds(&live), "at rest");
            assert!(!awaiting(&reason(None)).folds(&live), "past its fire");
        }

        /// A completion counts toward the run the watch awaits, and nowhere else: `Unawaited` at
        /// rest and before a fire.
        #[test]
        fn a_completion_counts_toward_the_run_the_watch_awaits() {
            let complete = |held: &mut HeldAnchor, minted: u64| {
                let correlation = CorrelationId::from(minted);
                held.note_effect_completion(correlation, EffectOutcome::Ok, Path::new("/w"))
            };

            let mut held = HeldAnchor::new(ResourceKind::Dir);
            assert_eq!(complete(&mut held, 1), AwaitVerdict::Unawaited, "at rest");
            held.renew_burst(None, Instant::now(), SETTLE_SPEC);
            assert_eq!(complete(&mut held, 1), AwaitVerdict::Unawaited, "before its fire");

            held.fire_burst(run(1, 2), &reason(None));
            assert_eq!(complete(&mut held, 1), AwaitVerdict::Decremented);
            assert!(matches!(complete(&mut held, 2), AwaitVerdict::Ended(_)));
        }

        /// A read covers what it reads of what was said, by the reach it is taken for: a look the
        /// listings that moved and the entries that left, each read at the listing it is of, and
        /// either alone owes it; a closing read all that is left, the files among it, whose last
        /// state is its.
        #[test]
        fn a_read_covers_what_it_reads_by_its_reach() {
            let now = Instant::now();
            for (note, listing) in
                [(EntryNote::Listing(at("/w/d")), "/w/d"), (EntryNote::Gone(at("/w/g")), "/w")]
            {
                let mut held = proving();
                held.take_note(&EntryNote::File(at("/w/f")), NoteOrigin::Event, now, SETTLE_SPEC);
                assert!(!held.debt.owes_look(), "a file owes none");
                held.take_note(&note, NoteOrigin::Event, now, SETTLE_SPEC);
                assert!(held.debt.owes_look(), "{note:?}");
                let mut take = |reach| {
                    held.take_read(reach, PathScope::default).expect("a burst before its fire")
                };

                assert_eq!(paths(&take(Reach::Look)), [Path::new(listing)]);
                assert_eq!(paths(&take(Reach::Close)), [Path::new("/w/f")], "what the look left");
                let left = held.debt.closing_read(PathScope::default);
                assert!(left.is_empty(), "all that was said is covered: {left:?}");
            }
        }

        /// What is said while a run's commands run is held as the chain a walk reads for it — a
        /// listing and a file at their own paths, a departure at the listing that held it — and the
        /// whole subtree holds any. A run a quiet tree started absorbs it; under one the deadline
        /// forced it is owed. Where the whole subtree is in doubt then, so is the hold, whichever
        /// holds it.
        #[test]
        fn what_is_said_under_a_run_is_held_as_the_chain_a_walk_reads_for_it() {
            let now = Instant::now();
            for reason in [reason(None), forced()] {
                let mut held = awaiting(&reason);
                let absorbs = reason.forced().is_none();
                for note in [
                    EntryNote::Listing(at("/w/d")),
                    EntryNote::File(at("/w/f")),
                    EntryNote::Gone(at("/w/g/gone")),
                ] {
                    held.take_note(&note, NoteOrigin::Event, now, SETTLE_SPEC);
                }
                let said = past_fire(&held).absorbed().unwrap_or_else(|| held.debt.owed());
                assert_eq!(paths(said), ["/w/d", "/w/f", "/w/g"].map(Path::new), "{reason:?}");
                assert_eq!(held.debt.is_empty(), absorbs, "{reason:?}");
                assert!(!held.is_in_doubt(), "{reason:?}");

                held.absorb_whole(Some(now));
                held.take_note(&EntryNote::File(at("/w/f")), NoteOrigin::Event, now, SETTLE_SPEC);

                assert!(held.is_in_doubt(), "{reason:?}");
                assert_eq!(held.debt.is_empty(), absorbs, "{reason:?}");
            }
        }

        /// A burst that ends over what was said alone leaves another in its place, told it, nothing
        /// owed, and bounded from its own birth: its window where the last thing said opened one,
        /// closing a settle after; and at its birth, by an event at no one entry, where nothing did,
        /// as past a run, for no window crosses one. Where nothing was said the watch rests.
        #[test]
        fn a_burst_told_alone_leaves_another_whose_window_is_where_the_last_was() {
            let said_at = Instant::now();
            let now = said_at + SETTLE / 2;
            let file = EntryNote::File(at("/w/c1"));
            let here = Some(WindowOpening { at: said_at, origin: (&file).into() });
            let mut ran = awaiting(&reason(None));
            end_run(&mut ran, EffectOutcome::Ok);
            let scenes = [(proving(), NoteOrigin::Event, here), (ran, NoteOrigin::Own, None)];
            for (mut held, origin, last) in scenes {
                held.take_note(&file, origin, said_at, SETTLE_SPEC);

                held.end_burst(now, SETTLE_SPEC);

                let Some(ActiveBurst::PreFire(burst)) = held.burst() else {
                    panic!("another burst: {:?}", held.burst())
                };
                let expected = last.unwrap_or_else(|| opened(now, WindowTrigger::Event));
                let close = expected.at + SETTLE;
                assert!(
                    matches!(burst.phase, PreFirePhase::Batching { until } if until == close),
                    "{burst:?}",
                );
                assert_eq!(burst.opened, Some(expected));
                assert_eq!(burst.deadline(), Deadline::Armed(now + MAX_SETTLE));
                assert!(held.debt.owed().is_empty());
                let told = held.debt.closing_read(PathScope::default);
                assert_eq!(paths(&told), [Path::new("/w/c1")]);
            }

            let mut held = proving();
            held.end_burst(now, SETTLE_SPEC);
            assert!(held.burst().is_none(), "nothing was said");
        }

        /// No event will announce what is owed: a burst that ends over any of it leaves another whose
        /// window opens at its birth by a surprise, at no one entry, wherever the last was.
        #[test]
        fn a_burst_that_ends_over_what_is_owed_leaves_another_whose_window_opens_at_its_birth() {
            let said_at = Instant::now();
            let now = said_at + SETTLE / 2;
            let mut held = proving();
            held.take_note(&EntryNote::File(at("/w/c2")), NoteOrigin::Event, said_at, SETTLE_SPEC);
            held.debt.owe(path_scope(&["/w/c1"]));

            held.end_burst(now, SETTLE_SPEC);

            assert_eq!(window(&held), Some(opened(now, WindowTrigger::Surprise)));
            assert_eq!(paths(held.debt.owed()), [Path::new("/w/c1")]);
        }

        /// A burst that gives up before its fire rests, all it was told, sent a walk for and owed
        /// the next one's to read, and announcing nothing to it: a departure at the listing that
        /// held it. Give-ups in a row union.
        #[test]
        fn a_burst_that_gives_up_leaves_what_it_was_told_owed() {
            let now = Instant::now();
            let mut held = proving();
            held.debt.owe(path_scope(&["/w/c0"]));
            held.take_note(&EntryNote::File(at("/w/c3")), NoteOrigin::Event, now, SETTLE_SPEC);
            let _ =
                held.take_read(Reach::Close, PathScope::default).expect("a burst before its fire");
            held.wait_for_read(Reach::Close, walk(now));
            held.take_note(&EntryNote::Gone(at("/w/d/x")), NoteOrigin::Event, now, SETTLE_SPEC);

            held.abandon_burst(now, SETTLE_SPEC);

            assert!(held.burst().is_none(), "at rest");
            assert_eq!(paths(held.debt.owed()), ["/w/c0", "/w/c3", "/w/d"].map(Path::new));
            assert!(held.debt.look().is_empty(), "it announces nothing");

            held.take_note(&EntryNote::File(at("/w/c4")), NoteOrigin::Event, now, SETTLE_SPEC);
            held.abandon_burst(now, SETTLE_SPEC);
            assert_eq!(paths(held.debt.owed()), ["/w/c0", "/w/c3", "/w/c4", "/w/d"].map(Path::new));
        }

        /// What a run absorbed and the read after it could not read is owed. Alone it waits at rest;
        /// where anything was said besides, a burst reads it too, its window open by a surprise.
        #[test]
        fn what_a_run_absorbed_and_its_read_could_not_read_is_owed() {
            let now = Instant::now();
            for besides in [None, Some(EntryNote::File(at("/w/c2")))] {
                let mut held = awaiting(&reason(None));
                held.take_note(&EntryNote::File(at("/w/c6")), NoteOrigin::Event, now, SETTLE_SPEC);
                end_run(&mut held, EffectOutcome::Ok);
                held.wait_for_rebase(walk(now));
                if let Some(note) = &besides {
                    held.take_note(note, NoteOrigin::Event, now, SETTLE_SPEC);
                }

                held.abandon_burst(now, SETTLE_SPEC);

                assert_eq!(paths(held.debt.owed()), [Path::new("/w/c6")], "{besides:?}");
                match besides {
                    None => assert!(held.burst().is_none(), "it waits for the next change"),
                    Some(_) => {
                        assert_eq!(window(&held), Some(opened(now, WindowTrigger::Surprise)));
                    }
                }
            }
        }

        /// A pin moves the baseline to the view whole, whatever was said of it since the read that
        /// concluded was sent: another burst is born to read that, and measures it against the tree
        /// the pin took.
        #[test]
        fn a_pin_moves_the_baseline_to_the_view_whole() {
            let now = Instant::now();
            let view = TreeSnapshot::File(file_leaf(EntryKind::File, 1));
            let mut held = HeldAnchor { view: AnchorView::Read(view.clone()), ..proving() };
            held.take_note(&EntryNote::File(at("/w")), NoteOrigin::Event, now, SETTLE_SPEC);
            let mut baseline = Baseline::Absent;

            held.pin_burst(&reason(None), &mut baseline, now, SETTLE_SPEC);

            assert_eq!(baseline, Baseline::Snapshot(view));
            assert!(matches!(held.burst(), Some(ActiveBurst::PreFire(_))), "{:?}", held.burst());
        }

        /// Past a run the baseline keeps what that run failed at its last completion, and at the
        /// answer of the read after it every path the view is owed too, and each entry as it was
        /// said: a departure keeps its own. At a forced run's it keeps the whole subtree, whatever
        /// was said.
        #[test]
        fn the_baseline_keeps_what_failed_and_past_the_run_all_the_view_is_owed() {
            let now = Instant::now();
            let mut held = awaiting(&reason(None));
            held.debt.owe(path_scope(&["/w/owed"]));
            for note in [
                EntryNote::Listing(at("/w/d")),
                EntryNote::File(at("/w/f")),
                EntryNote::Gone(at("/w/d/gone")),
            ] {
                held.take_note(&note, NoteOrigin::Own, now, SETTLE_SPEC);
            }
            let kept = |held: &HeldAnchor| past_fire(held).kept(&held.debt).into_owned();

            end_run(&mut held, EffectOutcome::Failed(Termination::Exit { code: 1 }));
            assert_eq!(paths(&kept(&held)), [Path::new("/w/0")], "the run's last completion");
            held.wait_for_rebase(walk(now));
            let at_the_answer = ["/w/0", "/w/d", "/w/d/gone", "/w/f", "/w/owed"].map(Path::new);
            assert_eq!(paths(&kept(&held)), at_the_answer);

            let mut held = awaiting(&forced());
            end_run(&mut held, EffectOutcome::Ok);
            assert!(kept(&held).is_empty(), "a forced run's input is folded as any run's is");
            held.wait_for_rebase(walk(now));
            assert!(matches!(kept(&held), PathScope::Whole), "and nothing its read finds");
        }
    }
}
