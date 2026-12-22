//! What a watch knows of its anchor: while it holds none, what stopped its path and what it has seen
//! of it; while it holds it, the tree as last read, what of it is owed a read, and the burst it is
//! in, with the edges that write the two.

use crate::model::burst::{
    ActiveBurst, Deadline, NoteOrigin, PostFireBurst, PostFirePhase, PreFireBurst, PreFirePhase,
    Reach, Run, StableReason, WindowOpening,
};
use crate::model::debt::{EntryNote, PathScope, ViewDebt};
use crate::model::probe::ProbeSlot;
use crate::model::snapshot::TreeSnapshot;
use specter_core::{
    DescentWitness, EntryPath, ProbeCorrelation, ProbeFailure, ProofObligation, ResourceId,
    ResourceKind, SettleSpec, StateLabel, UnwatchableKind, WatchStateDiscriminant, WindowOrigin,
    WindowTrigger,
};
use std::borrow::Cow;
use std::num::NonZeroU32;
use std::time::Instant;

/// Watch state machine.
///
/// At most one read is in flight a watch, by representation: its correlation lives in the one
/// [`ProbeSlot`] of the phase that sent it, a burst's `Verifying` before its fire or its `Rebasing`
/// past it, and a watch is in one phase. The response handler routes by that phase, gates on
/// [`Self::probe_correlation`], and consumes by disarming that slot once ([`Self::take_probe`]).
///
/// [`ProbeSlot`]: crate::model::ProbeSlot
#[derive(Debug)]
pub(crate) enum WatchState {
    /// It holds no anchor. Between steps it rests where its path stopped; inside a step's round it
    /// may hold a claim on its anchor that awaits its answer.
    Pending(DescentState),
    /// It holds its anchor.
    Held(HeldAnchor),
}

impl WatchState {
    /// Variant-tag projection used by diagnostics that need to name "what state was the watch
    /// actually in" without copying the payload. The four discriminants line up with the routing
    /// classes burst helpers care about: `Idle` (pre-burst), `Pending` (no anchor), `ActivePreFire`
    /// (batching / verifying / draining), `ActivePostFire` (awaiting / rebasing). Readers that need
    /// the *phase* (operator display vs routing) call [`Self::label`].
    #[must_use]
    pub(crate) const fn discriminant(&self) -> WatchStateDiscriminant {
        match self {
            Self::Pending(_) => WatchStateDiscriminant::Pending,
            Self::Held(held) => match held.burst() {
                None => WatchStateDiscriminant::Idle,
                Some(ActiveBurst::PreFire(_)) => WatchStateDiscriminant::ActivePreFire,
                Some(ActiveBurst::PostFire(_)) => WatchStateDiscriminant::ActivePostFire,
            },
        }
    }

    /// Operator-display projection — one [`StateLabel`] per visible phase. Distinct from
    /// [`Self::discriminant`]: the discriminant names the *routing classes* the burst helpers branch
    /// on (collapsing `Batching | Verifying | Draining` to `ActivePreFire` and `Awaiting | Rebasing`
    /// to `ActivePostFire`), whereas this projection names the eight *phases* an operator reads on
    /// `list` and `show` — every leaf of the [`PreFirePhase`] / [`PostFirePhase`] split, plus `Idle`
    /// and the two words of a watch without its anchor ([`DescentState::label`]).
    #[must_use]
    pub(crate) const fn label(&self) -> StateLabel {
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

    /// Whether the watch holds its anchor.
    #[must_use]
    pub(crate) const fn holds_anchor(&self) -> bool {
        matches!(self, Self::Held(_))
    }

    /// What stopped the watch's path where it last came to rest; `None` where it has not, or holds
    /// its anchor.
    #[must_use]
    pub(crate) const fn finding(&self) -> Option<DescentFinding> {
        match self {
            Self::Pending(descent) => descent.finding,
            Self::Held(_) => None,
        }
    }

    /// The burst the watch is in; `None` where it rests, or holds no anchor.
    #[must_use]
    pub(crate) const fn burst(&self) -> Option<&ActiveBurst> {
        match self {
            Self::Pending(_) => None,
            Self::Held(held) => held.burst(),
        }
    }

    /// The `&mut` mirror of [`Self::burst`], for the watch's edges that write inside its burst.
    pub(super) const fn burst_mut(&mut self) -> Option<&mut ActiveBurst> {
        match self {
            Self::Pending(_) => None,
            Self::Held(held) => held.burst.as_mut(),
        }
    }

    /// True iff the watch's burst is held in `Draining`.
    #[must_use]
    pub(crate) const fn is_draining(&self) -> bool {
        match self.burst() {
            Some(ActiveBurst::PreFire(burst)) => matches!(burst.phase, PreFirePhase::Draining),
            Some(ActiveBurst::PostFire(_)) | None => false,
        }
    }

    /// When the watch's burst before its fire is next due ([`crate::model::PreFireBurst::due`]);
    /// never past it, nor where it is in none.
    #[must_use]
    pub(crate) fn due(&self) -> Option<Instant> {
        match self.burst()? {
            ActiveBurst::PreFire(burst) => burst.due(),
            ActiveBurst::PostFire(_) => None,
        }
    }

    /// True iff the watch's burst is past its conclusion: held in `Draining`, where it concluded
    /// and holds its fire back, or past its fire.
    #[must_use]
    pub(crate) const fn has_concluded(&self) -> bool {
        match self.burst() {
            Some(ActiveBurst::PreFire(burst)) => matches!(burst.phase, PreFirePhase::Draining),
            Some(ActiveBurst::PostFire(_)) => true,
            None => false,
        }
    }

    /// How many commands of the run the watch awaits have not ended; `None` where it awaits none. A
    /// removal leaves them running, in the run [`crate::model::Watch::into_orphan_run`] keeps by
    /// these arms. An awaited run has one out: its last completion moves its burst on in the step
    /// that counts it ([`crate::model::burst::Run::outstanding`]).
    #[must_use]
    pub(crate) const fn outstanding(&self) -> Option<NonZeroU32> {
        match self.burst() {
            Some(ActiveBurst::PostFire(burst)) => match &burst.phase {
                PostFirePhase::Awaiting(run) => NonZeroU32::new(run.outstanding()),
                PostFirePhase::Rebasing { .. } => None,
            },
            Some(ActiveBurst::PreFire(_)) | None => None,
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
    pub(crate) const fn absorbs(&self) -> bool {
        match self.burst() {
            Some(ActiveBurst::PostFire(burst)) => {
                matches!(burst.phase, PostFirePhase::Awaiting(_)) && burst.absorbed.is_some()
            }
            Some(ActiveBurst::PreFire(_)) | None => false,
        }
    }

    /// The correlation of the watch's read in flight, or `None` where it has none: the two phases
    /// that send a read, `Verifying` and `Rebasing`, answer from their armed slot; every other (and
    /// a disarmed slot) yields `None`.
    #[must_use]
    pub(crate) const fn probe_correlation(&self) -> Option<ProbeCorrelation> {
        match self.burst() {
            Some(ActiveBurst::PreFire(burst)) => match &burst.phase {
                PreFirePhase::Verifying { slot, .. } => slot.correlation(),
                PreFirePhase::Batching { .. } | PreFirePhase::Draining => None,
            },
            Some(ActiveBurst::PostFire(burst)) => match &burst.phase {
                PostFirePhase::Rebasing { slot, .. } => slot.correlation(),
                PostFirePhase::Awaiting(_) => None,
            },
            None => None,
        }
    }

    /// Disarm the slot of the phase that holds the watch's read and return its correlation — the
    /// single state-level consume. Total: the two phases that send a read disarm their slot; every
    /// other (and an already-disarmed slot) is a `None` no-op. The disarm leaves the phase intact —
    /// only the slot empties — so a route computed before this call stays valid after it.
    #[must_use]
    pub(super) const fn take_probe(&mut self) -> Option<ProbeCorrelation> {
        match self.burst_mut() {
            Some(ActiveBurst::PreFire(burst)) => match &mut burst.phase {
                PreFirePhase::Verifying { slot, .. } => slot.disarm(),
                PreFirePhase::Batching { .. } | PreFirePhase::Draining => None,
            },
            Some(ActiveBurst::PostFire(burst)) => match &mut burst.phase {
                PostFirePhase::Rebasing { slot, .. } => slot.disarm(),
                PostFirePhase::Awaiting(_) => None,
            },
            None => None,
        }
    }
}

/// What a watch holds of its anchor.
///
/// It is given up whole: the anchor's loss hands it back ([`crate::model::Watches::lose_anchor`]),
/// and another object under the name takes its place, its burst alone standing ([`Self::replace`]).
/// The baseline is no part of it ([`crate::model::Baseline`]).
///
/// The burst says when the tree is read and the debt what is owed a read. An edge that moves the
/// burst's phase, or an instant it is due at, is one of this, reached outside the model through
/// [`crate::model::Watches::write_burst`] alone, so a watch is always filed by the burst it holds.
/// An edge of one side of the fire that finds no burst there writes nothing. The watch's own edges
/// write here too, reached as the watch is ([`crate::model::Watches::get_mut`]), which files nothing,
/// and move neither: they install a view, sort a commit, count a completion and consume a read's
/// slot.
#[derive(Debug)]
pub(crate) struct HeldAnchor {
    pub(super) view: AnchorView,
    /// What of the view is owed a read, whatever the burst does. Boxed, as a burst's sides are: each
    /// run reads every watch for what holds it back ([`crate::coverage::is_held`]), and passes this
    /// by.
    pub(super) debt: Box<ViewDebt>,
    /// The burst it is in; `None` where it rests. What holds a `Draining` one back is kept nowhere:
    /// it is asked of the live tree and the registry at each consult ([`crate::coverage::is_held`]).
    pub(super) burst: Option<ActiveBurst>,
}

impl HeldAnchor {
    /// An object of `kind`, as its kernel watch was put on it: nothing of it read, so all of it owed,
    /// and at rest.
    pub(super) fn new(kind: ResourceKind) -> Self {
        Self { view: AnchorView::Unread(kind), debt: Box::new(ViewDebt::new()), burst: None }
    }

    /// Hold another object in its place, of `kind`. The burst stands, its instants as they were;
    /// all else that was held of the last object is handed back, what was said and owed of it with
    /// its view.
    pub(super) fn replace(&mut self, kind: ResourceKind) -> Self {
        let burst = self.burst.take();
        std::mem::replace(self, Self { burst, ..Self::new(kind) })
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
    pub(crate) const fn view(&self) -> Option<&TreeSnapshot> {
        match &self.view {
            AnchorView::Unread(_) => None,
            AnchorView::Read(tree) => Some(tree),
        }
    }

    /// What of the view is owed a read.
    #[must_use]
    pub(crate) const fn debt(&self) -> &ViewDebt {
        &self.debt
    }

    /// The `&mut` mirror of [`Self::debt`].
    pub(crate) const fn debt_mut(&mut self) -> &mut ViewDebt {
        &mut self.debt
    }

    /// The burst the watch is in; `None` where it rests.
    #[must_use]
    pub(crate) const fn burst(&self) -> Option<&ActiveBurst> {
        self.burst.as_ref()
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
    /// | an event while the commands run, or another claim's bind until the read after them answers | The commands may have written it, so the run folds it where it absorbs ([`PostFireBurst::absorbed`]). Under one the deadline forced it is owed, and wakes the next burst. |
    /// | the fire's own binds, or the read after the run | The next burst's, which it neither wakes nor opens a window for: those binds were answered before the commands spawned, and no window crosses a run. |
    /// | an event once the run is over | The next burst's, which it wakes, its window opening there: nothing is the commands' by then. |
    pub(crate) fn note(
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
            Some(ActiveBurst::PostFire(burst)) => match (origin, &mut burst.phase) {
                (NoteOrigin::Event, PostFirePhase::Awaiting(_)) | (NoteOrigin::Other, _) => {
                    if let Some(absorbed) = &mut burst.absorbed {
                        absorbed.insert(note.chain());
                    } else {
                        self.debt.owe_note(note);
                        burst.woken.get_or_insert(now);
                    }
                }
                (NoteOrigin::Own, _) => self.debt.note(note),
                (NoteOrigin::Event, PostFirePhase::Rebasing { opened, .. }) => {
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
    pub(crate) fn renew_burst(
        &mut self, asked: Option<WindowOrigin>, now: Instant, spec: SettleSpec,
    ) {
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

    /// The burst holds no walk, and rests for the read it takes next ([`PreFireBurst::rest`]) until
    /// that read is due.
    pub(crate) fn rest_burst(&mut self, spec: SettleSpec) {
        if let Self { debt, burst: Some(ActiveBurst::PreFire(burst)), .. } = self {
            burst.rest_again(debt, spec.settle);
        }
    }

    /// The burst sends a read of `reach` at `sent`, under `slot`: the walk rooted at `root`, to read
    /// `obligation`, sent for what it covers of what was said ([`ViewDebt::cover`]). A slot that
    /// finds no burst to hold it drops armed, and panics.
    pub(crate) fn send_read(
        &mut self, reach: Reach, slot: ProbeSlot, root: EntryPath, obligation: ProofObligation,
        sent: Instant,
    ) {
        if let Self { debt, burst: Some(ActiveBurst::PreFire(burst)), .. } = self {
            debt.cover(reach);
            burst.phase = PreFirePhase::Verifying { reach, slot, root, obligation, sent };
        }
    }

    /// The walk in flight read: its answer is the view, or its root is gone. What it was sent for
    /// is owed every later closing read, and the window opens at `now` where its commit asked, by
    /// `origin` ([`crate::Engine::sort_commit`]). A look paces the next read
    /// ([`PreFireBurst::pace`]). A closing read was sent for every directory no walk could read —
    /// they are its own chains, which an unread walk named again — so none is unread, and one that
    /// closes again is named again.
    pub(crate) fn note_walk_read(&mut self, origin: Option<WindowOrigin>, now: Instant) {
        let Self { debt, burst: Some(ActiveBurst::PreFire(burst)), .. } = self else {
            return;
        };
        debt.owe_covered();
        match burst.phase {
            PreFirePhase::Verifying { reach: Reach::Look, sent, .. } => burst.pace(sent, now),
            PreFirePhase::Verifying { reach: Reach::Close, .. } => debt.clear_unread(),
            PreFirePhase::Batching { .. } | PreFirePhase::Draining => {}
        }
        if let Some(origin) = origin {
            burst.opened = Some(WindowOpening { at: now, origin });
        }
    }

    /// The walk in flight could not read what it was sent for, as said at `now`: that is named again,
    /// and the next read waits a `settle`. A read that could not be taken asks for a read, not for
    /// quiet: the window stays as it was.
    pub(crate) fn note_walk_unread(&mut self, now: Instant, spec: SettleSpec) {
        if let Self { debt, burst: Some(ActiveBurst::PreFire(burst)), .. } = self {
            debt.name_covered();
            burst.next_read = now + spec.settle;
        }
    }

    /// The burst's bound is reached.
    pub(crate) fn reach_deadline(&mut self) {
        if let Some(ActiveBurst::PreFire(burst)) = &mut self.burst {
            burst.deadline = Deadline::Reached;
        }
    }

    /// The burst concluded, and its run is held back.
    pub(crate) fn drain_burst(&mut self) {
        if let Some(ActiveBurst::PreFire(burst)) = &mut self.burst {
            burst.drain();
        }
    }

    /// The burst, concluded by `reason`, crosses its fire, awaiting `run`: what the view is owed
    /// stands beside it, and its instants have no reader past it. A watch that holds no burst before
    /// its fire is left as it is, loud in a debug build.
    pub(crate) fn fire_burst(&mut self, run: Run, reason: &StableReason) {
        if let Some(ActiveBurst::PreFire(_)) = self.burst {
            self.burst = Some(ActiveBurst::PostFire(Box::new(PostFireBurst::new(run, reason))));
        } else {
            debug_assert!(false, "fire_burst: no burst before its fire: {:?}", self.burst);
        }
    }

    /// The run is over, and its one read is sent at `sent`, under `slot`: the walk rooted at `root`,
    /// to read `obligation`. The run, counted out, drops here; a slot that finds no run drops armed,
    /// and panics.
    pub(crate) fn send_rebase(
        &mut self, slot: ProbeSlot, root: EntryPath, obligation: ProofObligation, sent: Instant,
    ) {
        if let Some(ActiveBurst::PostFire(burst)) = &mut self.burst {
            burst.phase = PostFirePhase::Rebasing { slot, root, obligation, sent, opened: None };
        }
    }

    /// The whole subtree is in doubt, by an overflow or by what was found of the anchor. While a
    /// run is awaited that is the run's to fold, where it absorbs what is said then
    /// ([`PostFireBurst::absorbed`]). Otherwise it is owed: the read after a run may have read before
    /// the loss, so what is lost as it is out is no run's. Past a fire it then wakes the next burst
    /// at `woken`, where nothing said before did: `None` where it wakes no watch at rest.
    pub(crate) fn owe_whole(&mut self, woken: Option<Instant>) {
        match &mut self.burst {
            Some(ActiveBurst::PostFire(burst)) => match (&burst.phase, &mut burst.absorbed) {
                (PostFirePhase::Awaiting(_), Some(absorbed)) => *absorbed = PathScope::Whole,
                (PostFirePhase::Awaiting(_), None) | (PostFirePhase::Rebasing { .. }, _) => {
                    self.debt.owe(PathScope::Whole);
                    burst.woken = burst.woken.or(woken);
                }
            },
            Some(ActiveBurst::PreFire(_)) | None => self.debt.owe(PathScope::Whole),
        }
    }

    /// Whether the hold is in doubt from while a run was awaited: what put the whole subtree in doubt
    /// then ([`Self::owe_whole`]) may be of the anchor, and was left to the read after the run.
    #[must_use]
    pub(crate) fn is_in_doubt(&self) -> bool {
        match &self.burst {
            Some(ActiveBurst::PostFire(burst)) => {
                matches!(burst.absorbed().unwrap_or_else(|| self.debt.owed()), PathScope::Whole)
            }
            Some(ActiveBurst::PreFire(_)) | None => false,
        }
    }

    /// What the baseline keeps where it moves now ([`crate::model::Watch::rebase_baseline`]). At a
    /// pin, nothing. At the run's last completion, what the run failed, the view being the tree the
    /// fire was decided on. At the answer of the read after it, also every path the view is owed,
    /// and each entry as it was said — a listing, a file, a departure its own: the burst that follows
    /// reads them, and runs where they differ. A forced run's read folds nothing: it may find moved
    /// what no path that was said names.
    #[must_use]
    pub(super) fn kept(&self) -> Cow<'_, PathScope> {
        let Some(ActiveBurst::PostFire(burst)) = &self.burst else {
            return Cow::Owned(PathScope::default());
        };
        match (&burst.phase, burst.absorbed()) {
            (PostFirePhase::Awaiting(_), _) => Cow::Borrowed(&burst.failed),
            (PostFirePhase::Rebasing { .. }, None) => Cow::Owned(PathScope::Whole),
            (PostFirePhase::Rebasing { .. }, Some(_)) => {
                let mut kept = self.debt.paths();
                kept.union(burst.failed.clone());
                Cow::Owned(kept)
            }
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
    pub(crate) fn end_burst(&mut self, now: Instant, spec: SettleSpec) {
        let Some(ended) = &self.burst else {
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
    pub(crate) fn abandon_burst(&mut self, now: Instant, spec: SettleSpec) {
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
            Some(ActiveBurst::PreFire(_)) | None => self.finish_burst(),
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
pub(super) enum AnchorView {
    /// No read has read it: it is of the kind its kernel watch was put on.
    Unread(ResourceKind),
    /// As the last read that read it whole hands it back. A directory's entries are also the
    /// membership of the claims the watch holds under it, which a view let go gives back by them
    /// ([`crate::graft::release_view`]).
    Read(TreeSnapshot),
}

/// What a watch without its anchor last came to rest on, and what it has seen of its path.
///
/// Nothing of a look down its path is kept: a descent is a step's, and between steps the watch rests.
#[derive(Debug)]
pub(crate) struct DescentState {
    /// What stopped its path where it last came to rest: none until it has, since the watch was
    /// founded or lost its anchor. A prefix that moves or goes leaves it, so a watch that finds its
    /// anchor after it rested says so wherever it stood since.
    pub(super) finding: Option<DescentFinding>,
    /// `Appeared` once its path was seen incomplete: an anchor found after that appeared. Never back,
    /// and never by an event: a listing's note names no entry, so it cannot tell the awaited name
    /// from a sibling's.
    pub(super) witness: DescentWitness,
}

impl DescentState {
    /// The state of a watch that has not come to rest, having seen `witness` of its path.
    pub(super) const fn new(witness: DescentWitness) -> Self {
        Self { finding: None, witness }
    }

    #[must_use]
    pub(crate) const fn finding(&self) -> Option<DescentFinding> {
        self.finding
    }

    #[must_use]
    pub(crate) const fn witness(&self) -> DescentWitness {
        self.witness
    }

    /// The word the watch reads: `parked` where it rests on a refusal, `pending` where it waits for
    /// a name, or has not come to rest.
    #[must_use]
    pub(crate) const fn label(&self) -> StateLabel {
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
    /// The slot refused its watch, as the Tree holds ([`crate::model::Tree::refusal`]).
    Refused(ResourceId),
    /// The anchor refused its read.
    Denied(ResourceId),
}

impl DescentFinding {
    /// The slot it was met at.
    #[must_use]
    pub(crate) const fn resource(self) -> ResourceId {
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
        ActiveBurst, DescentState, HeldAnchor, NoteOrigin, PostFireBurst, PostFirePhase,
        PreFireBurst, PreFirePhase, Reach, StableReason, WatchState, WindowOpening,
    };
    use crate::model::burst::Deadline;
    use crate::model::debt::{EntryNote, PathScope};
    use crate::model::probe::ProbeSlot;
    use crate::testkit::{
        MAX_SETTLE, SETTLE, SETTLE_SPEC, batching_burst, opened, path_scope, paths, rebasing, run,
    };
    use specter_core::{
        DescentWitness, EntryPath, ProbeCorrelation, ProofObligation, ResourceKind, WindowTrigger,
    };
    use std::path::Path;
    use std::sync::Arc;
    use std::time::Instant;

    fn pending() -> WatchState {
        WatchState::Pending(DescentState::new(DescentWitness::Unobserved))
    }

    /// At rest over a directory nothing has read.
    fn resting() -> WatchState {
        WatchState::Held(HeldAnchor::new(ResourceKind::Dir))
    }

    /// [`resting`]'s watch, in `burst`.
    fn in_burst(burst: ActiveBurst) -> WatchState {
        WatchState::Held(HeldAnchor { burst: Some(burst), ..HeldAnchor::new(ResourceKind::Dir) })
    }

    /// A burst before its fire, in `phase`.
    fn pre_fire(phase: PreFirePhase) -> ActiveBurst {
        ActiveBurst::PreFire(Box::new(PreFireBurst { phase, ..batching_burst() }))
    }

    /// A burst past its fire, in `phase`.
    fn post_fire(phase: PostFirePhase) -> ActiveBurst {
        let fired = PostFireBurst::new(run(1, 1), &StableReason::Natural);
        ActiveBurst::PostFire(Box::new(PostFireBurst { phase, ..fired }))
    }

    /// A closing read of the whole tree in flight, under `slot`.
    fn verifying(slot: ProbeSlot) -> PreFirePhase {
        PreFirePhase::Verifying {
            reach: Reach::Close,
            slot,
            root: EntryPath::BASE,
            obligation: ProofObligation::WholeSubtree,
            sent: Instant::now(),
        }
    }

    /// `is_draining` is true of a burst in `Draining`, and of nothing else.
    #[test]
    fn is_draining_is_true_only_in_draining() {
        assert!(in_burst(pre_fire(PreFirePhase::Draining)).is_draining());
        for state in [
            pending(),
            resting(),
            in_burst(ActiveBurst::PreFire(Box::new(batching_burst()))),
            in_burst(pre_fire(verifying(ProbeSlot::default()))),
            in_burst(post_fire(PostFirePhase::Awaiting(run(1, 1)))),
            in_burst(post_fire(rebasing())),
        ] {
            assert!(!state.is_draining(), "expected !is_draining for {state:?}");
        }
    }

    /// `probe_correlation` projects the slot of the phase that sent a read, on either side of the
    /// fire; `take_probe` consumes it once and idles it. Both are total: a watch without its anchor,
    /// one at rest and a burst in any other phase hold no slot.
    #[test]
    fn probe_correlation_and_take_probe_track_the_slot_of_the_phase_that_reads() {
        let correlation = ProbeCorrelation::from(42);
        let rebase = PostFirePhase::Rebasing {
            slot: ProbeSlot::armed(correlation),
            root: EntryPath::BASE,
            obligation: ProofObligation::WholeSubtree,
            sent: Instant::now(),
            opened: None,
        };
        let reads = [pre_fire(verifying(ProbeSlot::armed(correlation))), post_fire(rebase)];
        for mut reading in reads.map(in_burst) {
            assert_eq!(reading.probe_correlation(), Some(correlation));
            assert_eq!(reading.take_probe(), Some(correlation));
            assert_eq!(reading.probe_correlation(), None, "slot idled after take");
            assert_eq!(reading.take_probe(), None, "second take is a None no-op");
        }
        for mut state in [
            pending(),
            resting(),
            in_burst(ActiveBurst::PreFire(Box::new(batching_burst()))),
            in_burst(post_fire(PostFirePhase::Awaiting(run(1, 1)))),
        ] {
            assert_eq!(state.probe_correlation(), None, "{state:?}");
            assert_eq!(state.take_probe(), None, "{state:?}");
        }
    }

    // -----------------------------------------------------------------------
    // the burst and what the view is owed: what is said, and how a burst ends
    // -----------------------------------------------------------------------

    fn at(path: &str) -> Arc<Path> {
        Arc::from(Path::new(path))
    }

    /// A directory held in a burst before its fire, its view owed nothing.
    fn proving() -> HeldAnchor {
        let mut held = HeldAnchor::new(ResourceKind::Dir);
        held.renew_burst(None, Instant::now(), SETTLE_SPEC);
        held.debt_mut().discharge(&StableReason::Natural);
        held
    }

    /// [`proving`]'s burst past its fire, awaiting the run `reason` concluded it to.
    fn awaiting(reason: &StableReason) -> HeldAnchor {
        let mut held = proving();
        held.fire_burst(run(1, 1), reason);
        held
    }

    /// What a run the deadline forced as an event held its window open was concluded by.
    fn forced() -> StableReason {
        StableReason::Forced(opened(Instant::now(), WindowTrigger::Event).origin)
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

    /// What is said while a run's commands run is held as the chain a walk reads for it — a listing
    /// and a file at their own paths, a departure at the listing that held it — and the whole subtree
    /// holds any. A run a quiet tree started absorbs it; under one the deadline forced it is owed.
    /// Where the whole subtree is in doubt then, so is the hold, whichever holds it.
    #[test]
    fn what_is_said_under_a_run_is_held_as_the_chain_a_walk_reads_for_it() {
        let now = Instant::now();
        for reason in [StableReason::Natural, forced()] {
            let mut held = awaiting(&reason);
            let absorbs = reason == StableReason::Natural;
            for note in [
                EntryNote::Listing(at("/w/d")),
                EntryNote::File(at("/w/f")),
                EntryNote::Gone(at("/w/g/gone")),
            ] {
                held.note(&note, NoteOrigin::Event, now, SETTLE_SPEC);
            }
            let said = past_fire(&held).absorbed().unwrap_or_else(|| held.debt().owed());
            assert_eq!(paths(said), ["/w/d", "/w/f", "/w/g"].map(Path::new), "{reason:?}");
            assert_eq!(held.debt().is_empty(), absorbs, "{reason:?}");
            assert!(!held.is_in_doubt(), "{reason:?}");

            held.owe_whole(Some(now));
            held.note(&EntryNote::File(at("/w/f")), NoteOrigin::Event, now, SETTLE_SPEC);

            assert!(held.is_in_doubt(), "{reason:?}");
            assert_eq!(held.debt().is_empty(), absorbs, "{reason:?}");
        }
    }

    /// A burst that ends over what was said alone leaves another in its place, told it, nothing owed,
    /// and bounded from its own birth: its window where the last thing said opened one, closing a
    /// settle after; and at its birth, by an event at no one entry, where nothing did, as past a
    /// run, for no window crosses one. Where nothing was said the watch rests.
    #[test]
    fn a_burst_told_alone_leaves_another_whose_window_is_where_the_last_was() {
        let said_at = Instant::now();
        let now = said_at + SETTLE / 2;
        let file = EntryNote::File(at("/w/c1"));
        let here = Some(WindowOpening { at: said_at, origin: (&file).into() });
        let scenes = [
            (proving(), NoteOrigin::Event, here),
            (awaiting(&StableReason::Natural), NoteOrigin::Own, None),
        ];
        for (mut held, origin, last) in scenes {
            held.note(&file, origin, said_at, SETTLE_SPEC);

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
            assert!(held.debt().owed().is_empty());
            let told = held.debt().closing_read(PathScope::default);
            assert_eq!(paths(&told), [Path::new("/w/c1")]);
        }

        let mut held = proving();
        held.end_burst(now, SETTLE_SPEC);
        assert!(held.burst().is_none(), "nothing was said");
    }

    /// No event will announce what is owed: a burst that ends over any of it leaves another whose
    /// window opens at its birth by a surprise, at no one entry, wherever the last was. A watch at
    /// rest ends no burst, whatever is owed.
    #[test]
    fn a_burst_that_ends_over_what_is_owed_leaves_another_whose_window_opens_at_its_birth() {
        let said_at = Instant::now();
        let now = said_at + SETTLE / 2;
        let mut held = proving();
        held.note(&EntryNote::File(at("/w/c2")), NoteOrigin::Event, said_at, SETTLE_SPEC);
        held.debt_mut().owe(path_scope(&["/w/c1"]));

        held.end_burst(now, SETTLE_SPEC);

        assert_eq!(window(&held), Some(opened(now, WindowTrigger::Surprise)));
        assert_eq!(paths(held.debt().owed()), [Path::new("/w/c1")]);

        held.abandon_burst(now, SETTLE_SPEC);
        assert!(!held.debt().is_empty(), "fixture: at rest over what is owed");
        held.end_burst(now, SETTLE_SPEC);
        assert!(held.burst().is_none());
    }

    /// A burst that gives up before its fire rests, all it was told, sent a walk for and owed the
    /// next one's to read, and announcing nothing to it: a departure at the listing that held it.
    /// Give-ups in a row union.
    #[test]
    fn a_burst_that_gives_up_leaves_what_it_was_told_owed() {
        let now = Instant::now();
        let mut held = proving();
        held.debt_mut().owe(path_scope(&["/w/c0"]));
        held.note(&EntryNote::File(at("/w/c3")), NoteOrigin::Event, now, SETTLE_SPEC);
        let whole = ProofObligation::WholeSubtree;
        held.send_read(Reach::Close, ProbeSlot::default(), EntryPath::BASE, whole, now);
        held.note(&EntryNote::Gone(at("/w/d/x")), NoteOrigin::Event, now, SETTLE_SPEC);

        held.abandon_burst(now, SETTLE_SPEC);

        assert!(held.burst().is_none(), "at rest");
        assert_eq!(paths(held.debt().owed()), ["/w/c0", "/w/c3", "/w/d"].map(Path::new));
        assert!(held.debt().look().is_empty(), "it announces nothing");

        held.note(&EntryNote::File(at("/w/c4")), NoteOrigin::Event, now, SETTLE_SPEC);
        held.abandon_burst(now, SETTLE_SPEC);
        assert_eq!(paths(held.debt().owed()), ["/w/c0", "/w/c3", "/w/c4", "/w/d"].map(Path::new));
    }

    /// What a run absorbed and the read after it could not read is owed. Alone it waits at rest;
    /// where anything was said besides, a burst reads it too, its window open by a surprise.
    #[test]
    fn what_a_run_absorbed_and_its_read_could_not_read_is_owed() {
        let now = Instant::now();
        for besides in [None, Some(EntryNote::File(at("/w/c2")))] {
            let mut held = awaiting(&StableReason::Natural);
            held.note(&EntryNote::File(at("/w/c6")), NoteOrigin::Event, now, SETTLE_SPEC);
            let whole = ProofObligation::WholeSubtree;
            held.send_rebase(ProbeSlot::default(), EntryPath::BASE, whole, now);
            if let Some(note) = &besides {
                held.note(note, NoteOrigin::Event, now, SETTLE_SPEC);
            }

            held.abandon_burst(now, SETTLE_SPEC);

            assert_eq!(paths(held.debt().owed()), [Path::new("/w/c6")], "{besides:?}");
            match besides {
                None => assert!(held.burst().is_none(), "it waits for the next change"),
                Some(_) => {
                    assert_eq!(window(&held), Some(opened(now, WindowTrigger::Surprise)));
                }
            }
        }
    }

    /// The baseline keeps nothing at a pin, what the run failed at its last completion, and at the
    /// answer of the read after it every path the view is owed too, and each entry as it was said:
    /// a departure keeps its own. At a forced run's it keeps the whole subtree, whatever was said.
    #[test]
    fn the_baseline_keeps_what_failed_and_past_the_run_all_the_view_is_owed() {
        let now = Instant::now();
        let mut held = proving();
        held.debt_mut().owe(path_scope(&["/w/owed"]));
        for note in [
            EntryNote::Listing(at("/w/d")),
            EntryNote::File(at("/w/f")),
            EntryNote::Gone(at("/w/d/gone")),
        ] {
            held.note(&note, NoteOrigin::Event, now, SETTLE_SPEC);
        }
        assert!(held.kept().is_empty(), "a pin");

        let failed = path_scope(&["/w/failed"]);
        let fired = PostFireBurst::new(run(1, 1), &StableReason::Natural);
        held.burst = Some(ActiveBurst::PostFire(Box::new(PostFireBurst { failed, ..fired })));
        assert_eq!(paths(&held.kept()), [Path::new("/w/failed")], "the run's last completion");
        held.send_rebase(ProbeSlot::default(), EntryPath::BASE, ProofObligation::WholeSubtree, now);
        let at_the_answer = ["/w/d", "/w/d/gone", "/w/f", "/w/failed", "/w/owed"].map(Path::new);
        assert_eq!(paths(&held.kept()), at_the_answer);

        let mut held = awaiting(&forced());
        assert!(held.kept().is_empty(), "a forced run's input is folded as any run's is");
        held.send_rebase(ProbeSlot::default(), EntryPath::BASE, ProofObligation::WholeSubtree, now);
        assert!(matches!(*held.kept(), PathScope::Whole), "and nothing its read finds");
    }
}
