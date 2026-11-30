//! One fire cycle of a Profile: its two sides across the fire, their phases and timers, and the
//! verdict a walk's answer folds to.

use crate::ids::{CorrelationId, ResourceId, TimerId};
use crate::input::FsEvent;
use crate::op::ProofAuthority;
use crate::probe::ProbeSlot;
use crate::sub::ClassSet;
use std::collections::BTreeSet;
use std::num::NonZeroU32;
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
/// **Post-fire** (`Awaiting | Rebasing | Settling`): the actuator gate, then the rebase loop over
/// the *post-command* tree — `Settling ⇄ Rebasing`, bounded by its own [`CeilingState`] — which reads
/// each answer's certificate and its hash sample ([`QuiescenceWitness::reopened`]) against its
/// ceiling itself. No sample crosses the fire. Its one accumulator, the fire-tail residual, is not
/// a proof-obligation source (the `WholeSubtree` walk observes everything regardless), only the
/// restart seed, reset at every `Rebasing` re-entry so a `Stable` terminal restarts only on the
/// genuine final-window race.
#[derive(Debug)]
pub enum ActiveBurst {
    PreFire(PreFireBurst),
    PostFire(PostFireBurst),
}

/// What an event, or a bind's or a walk's finding, says of an entry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Noted {
    /// A directory's entry list moved.
    Listing(Arc<Path>),
    /// A file changed.
    File(Arc<Path>),
    /// An entry left its name: its object was removed or renamed, a bind found another there or none,
    /// or a walk found none at its root.
    Gone(Arc<Path>),
}

impl Noted {
    /// What `event` at `path` says. A change that holds `structure` is a listing's, for a directory
    /// registers no other class and a file never that one; any other change is a file's. So a slot
    /// whose kind is not yet known is noted truly.
    #[must_use]
    pub const fn new(path: Arc<Path>, event: &FsEvent) -> Self {
        match event {
            FsEvent::Changed(classes) if classes.contains(ClassSet::STRUCTURE) => {
                Self::Listing(path)
            }
            FsEvent::Changed(_) => Self::File(path),
            FsEvent::Gone(_) => Self::Gone(path),
        }
    }

    /// The chain a walk reads afresh for what was said: the listing that moved, the file that
    /// changed, or the listing that held what left — its own name holds nothing to read.
    #[must_use]
    pub fn chain(&self) -> Arc<Path> {
        match self {
            Self::Listing(path) | Self::File(path) => Arc::clone(path),
            // A departure noted is never the root's: an anchor's is its loss.
            Self::Gone(path) => path.parent().map_or_else(|| Arc::clone(path), Arc::from),
        }
    }
}

/// A set of paths in component order: what a burst was told of, by path alone.
///
/// Its paths are the chains a walk must read afresh, and their component-LCA bounds where the walk
/// may root. `Path` orders by component (std's `impl Ord for Path` compares `components()`), so every
/// member shares whatever leading components the first and the last share.
#[derive(Debug, Default)]
pub struct PathSet(BTreeSet<Arc<Path>>);

impl PathSet {
    /// An empty set. `const` for the burst constructors and the typed post-fire move.
    #[must_use]
    pub const fn new() -> Self {
        Self(BTreeSet::new())
    }

    /// Add `path`, and say whether it was new: a path named again is held once.
    pub fn insert(&mut self, path: Arc<Path>) -> bool {
        self.0.insert(path)
    }

    /// Nothing named yet.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Every path, in component order.
    pub fn iter(&self) -> impl Iterator<Item = &Arc<Path>> + '_ {
        self.0.iter()
    }

    /// The component-wise lowest common ancestor: the deepest path every member is at or under, the
    /// components the first and the last share — so `/a` is never an ancestor of `/ab` — or `None`
    /// for an empty set. A lone path, the common single-file edit, is its own, returned with no
    /// allocation.
    #[must_use]
    pub fn lca(&self) -> Option<Arc<Path>> {
        let (first, last) = (self.0.first()?, self.0.last()?);
        let shared = first.components().zip(last.components()).take_while(|(a, b)| a == b).count();
        match first.components().count() - shared {
            0 => Some(Arc::clone(first)),
            below => first.ancestors().nth(below).map(Arc::from),
        }
    }
}

impl Extend<Arc<Path>> for PathSet {
    fn extend<I: IntoIterator<Item = Arc<Path>>>(&mut self, paths: I) {
        self.0.extend(paths);
    }
}

impl IntoIterator for PathSet {
    type Item = Arc<Path>;
    type IntoIter = std::collections::btree_set::IntoIter<Arc<Path>>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

/// Sealed N=2 hash-channel sample carrier — the source of the verdict floor's
/// [`QuiescenceWitness::HashChannel`] `prior` field. Owned by both [`PreFireBurst`] and
/// [`PostFireBurst`] (a separate sample sequence each, across the fire boundary): `None` until the
/// first Authoritative sample advances it, `Some(hash)` after.
///
/// The newtype *is* the single-writer discipline. The inner `Option` is private and [`Self::advance`]
/// is the sole mutation; both that and [`Self::fresh`] are `pub(crate)`, so the engine — which holds
/// a blanket `&mut` to the burst for cat-a phase swaps — has no syntactic name for the field and
/// cannot reset it. The `transition_to_settling` carrier-clobber footgun is a compile error, not a
/// silent quiescence regression.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CertifiedSample(Option<u128>);

impl CertifiedSample {
    /// A carrier that has observed no sample yet — the birth value at every burst construction. No
    /// construction path may seed a prior sample (the no-bypass discipline): the post-command /
    /// post-rebase tree a fresh burst samples is a *different* tree, so carrying a hash across would
    /// be a category error.
    #[must_use]
    pub(crate) const fn fresh() -> Self {
        Self(None)
    }

    /// Record `hash` as the current Authoritative sample and return the prior (`None` on the first
    /// sample). The returned prior is the [`QuiescenceWitness::HashChannel`] `prior` input. The
    /// `Authoritative`-only contract sits at the caller (the verdict choke in
    /// `certify_probe_response`, reached via [`crate::Profile::advance_certified_sample`]); the
    /// carrier itself is a total `&mut` mutation with no phase gate, since its lifetime is the
    /// burst's.
    #[must_use]
    pub(crate) const fn advance(&mut self, hash: u128) -> Option<u128> {
        let prior = self.0;
        self.0 = Some(hash);
        prior
    }
}

/// Sealed monotone fold latch — the frozen "this burst folds instead of fires" decision, owned by
/// [`PreFireBurst`] only. Born from the operator's birth consult, set (never cleared) by the
/// reverse-race retro-latch [`PreFireBurst::latch_fold`], and read at verdict time via
/// [`crate::ProfileState::burst_fold_latched`].
///
/// Like [`CertifiedSample`], the newtype *is* the seal: the inner `bool` is private and the
/// constructor / mutator / reader are all `pub(crate)`, so the engine's blanket cat-a `&mut` cannot
/// flip the latch outside the retro-latch edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FoldLatch(bool);

impl FoldLatch {
    /// The birth value — the operator's `absorb` window state consulted at the burst's birth instant
    /// ([`crate::Profile::absorb_window_live`]). `true` iff a window was already live, so the burst
    /// is born folding; the reverse race (operator arms *after* birth) is handled by [`Self::latch`].
    #[must_use]
    pub(crate) const fn born(consulted_live: bool) -> Self {
        Self(consulted_live)
    }

    /// Set the latch — monotone (set-only) and idempotent under re-arm. The sole in-life mutation,
    /// driven by the [`ActiveBurst::latch_fold`] cascade for the reverse race.
    pub(crate) const fn latch(&mut self) {
        self.0 = true;
    }

    /// Whether this burst folds its terminal verdict instead of firing.
    #[must_use]
    pub(crate) const fn is_latched(self) -> bool {
        self.0
    }
}

/// Pre-fire lifecycle — every phase before the fire transition.
///
/// The burst reads when its window closes, a `settle` after what last asked it for quiet
/// ([`Self::opened`]), and never before its pace allows ([`Self::next_read`]): [`Self::close_at`].
/// Each answer is folded by [`quiescence_verdict`] over the burst's [`Self::deadline`] and the
/// [`Window`] the walk met between its send and its answer ([`Self::window`]) — once the engine has
/// written here what the answer said: a commit that reopened the window, or a directory a walk could
/// not read.
///
/// Every field but `phase` lives the burst's whole pre-fire life; the typed move to [`PostFireBurst`]
/// keeps `intent` alone.
#[derive(Debug)]
pub struct PreFireBurst {
    /// The burst's bound. Reached, the next answer that read is the burst's last.
    pub deadline: Deadline,
    pub phase: PreFirePhase,
    pub intent: BurstIntent,
    /// What the burst was told, by the chain a walk reads afresh for each ([`Noted::chain`]): its
    /// trigger, each later note, and the standing obligation drained at its birth. Paths, not slots,
    /// so a reaped trigger leaves its chain; and it only grows.
    pub dirty: PathSet,
    /// The directories this burst's walks had cause to read and could not, since one last read all
    /// it was sent for: each is named once, as it joins.
    pub unread: PathSet,
    /// When the window last opened, and by what: an event, or a commit that reopened it. `None` where
    /// nothing has asked the burst for quiet: its window is closed.
    pub opened: Option<Opened>,
    /// The earliest instant the burst's next read may start: its birth, or a `settle` after a walk
    /// that could not read.
    pub next_read: Instant,
    /// The commits that reopened the window by a surprise since the burst last noted an event, read
    /// at a forced conclusion for its narration.
    pub surprised: u32,
    /// Pre-fire N=2 sample carrier — see [`CertifiedSample`] for the sealed single-writer contract.
    /// Advanced on each fully read answer of a burst that owes a proof its events cannot witness;
    /// born fresh and never advanced otherwise. Dropped by omission at [`Self::into_post_fire`]:
    /// the post-fire side opens its own [`PostFireBurst::last_certified_hash`] sequence over the
    /// post-command tree.
    pub(crate) last_certified_hash: CertifiedSample,
    /// Frozen "fold instead of fire" decision — see [`FoldLatch`] for the sealed monotone-latch
    /// contract. When set, a would-be-firing verdict is overridden to a silent baseline advance
    /// ([`crate::Diagnostic::QuiescenceAbsorbed`]).
    ///
    /// **Orthogonal to [`Self::intent`].** Intent feeds the proof-obligation axis
    /// ([`crate::Profile::event_chains_prove_quiescence`] — events-complete `Standard ⇒ Chains`,
    /// all else ⇒ `WholeSubtree`); a fold-latched burst still runs its probe semantics in full and
    /// changes only the *terminal consequence*. **Dropped by omission** at [`Self::into_post_fire`]
    /// — a fold replaces the fire, so a latched burst must never cross the boundary; the move
    /// debug-asserts `!latched` as the structural dual of the verdict-time override.
    pub(crate) fold_latched: FoldLatch,
}

/// Pre-fire phase discriminator.
///
/// `Batching` holds the timer the burst rests on, `Verifying` the walk in flight — a [`ProbeSlot`]
/// with its root and the instant it was sent — so a verify in flight without a correlation or a
/// target is unconstructable and I5 ("at most one outstanding probe") is a representability property
/// of the single slot. `Draining` holds nothing: its exit is a fresh query over the live tree
/// ([`crate::ProfileState::in_active_standard_burst`]), swept at every `finish_burst_to_idle`.
#[derive(Debug)]
pub enum PreFirePhase {
    /// No walk in flight: the burst rests until `timer`, armed at its window's close, its pace
    /// allowing ([`PreFireBurst::close_at`]).
    Batching { timer: TimerId },
    /// A walk in flight.
    ///
    /// `slot` holds the correlation the response must echo; consuming the response disarms it exactly
    /// once — the structural consume-once guarantee. `target` is the walk's root (`pre_fire_target`),
    /// where its answer is committed. `sent` is when the walk was sent: an answer meets the window
    /// open where anything opened it less than a `settle` before then, or since
    /// ([`PreFireBurst::window`]).
    ///
    /// Constructing the variant *requires* every field, so a verify phase without a correlation or
    /// without a target cannot exist:
    ///
    /// ```compile_fail
    /// use specter_core::{PreFirePhase, ProbeSlot};
    /// // Missing `target` and `sent` — the struct literal is incomplete.
    /// let _ = PreFirePhase::Verifying { slot: ProbeSlot::empty() };
    /// ```
    ///
    /// ```
    /// use specter_core::{PreFirePhase, ProbeSlot, ResourceId};
    /// let _ = PreFirePhase::Verifying {
    ///     slot: ProbeSlot::empty(),
    ///     target: ResourceId::default(),
    ///     sent: std::time::Instant::now(),
    /// };
    /// ```
    Verifying { slot: ProbeSlot, target: ResourceId, sent: Instant },
    /// Self-stable; descendants pending. The stable snapshot lives on `Profile.current`, where the
    /// concluding answer was committed when it arrived, so the tree-reconcile / Watch side keeps a
    /// faithful baseline. The reconfirm read, taken once no covered descendant is still in an Active
    /// Standard burst, folds its own answer, so the verdict does not depend on the splice-mutated
    /// snapshot. Holding a duplicate `TreeSnapshot` on the variant would only invite drift between
    /// the two references.
    Draining,
}

/// Post-fire lifecycle — the rebase loop over the *post-command* tree.
///
/// Its samples are spaced by a `last_event_time`, captured by `absorb_event_into_fire_tail` on every
/// absorbed FsEvent, and bounded by a [`CeilingState`], the post-fire twin of pre-fire's
/// [`Deadline`]. Nothing of the pre-fire burst's decision crosses the boundary
/// ([`PreFireBurst::into_post_fire`] keeps its `intent` alone): the ceiling opens
/// [`CeilingState::NotStarted`] — the stale pre-fire deadline timer lazy-drops via
/// [`PostFireBurst::timer_token`]'s `Settle | BurstDeadline` arm — the residual opens empty, and
/// `last_event_time` opens `None`, so the absorb tail reckons from its own first absorbed event. No
/// probe target on the post-fire side: Rebasing always targets the Profile's anchor (the variant
/// carries the `ProbeSlot` only).
///
/// `intent: BurstIntent` survives post-fire so `dispatch_rebase_{vanished,failed}` can tag the
/// `ProbeVanished` / `ProbeFailed` diagnostic with it (Seed-driven drift rebases and Standard-driven
/// post-fire rebases both reach PostFire, and the diagnostic distinguishes them). It is also the
/// field [`crate::ProfileState::in_active_standard_burst`] reads — the reconfirm query treats a
/// post-fire Standard burst as still covering its ancestors for the burst's full lifetime. The
/// fire-tail residual restart is **not** gated on it: the reconfirm is a fresh query, not a
/// per-origin refcount, so a Seed origin restarts just as a Standard one does.
///
/// **Single construction seam.** Every `PostFireBurst` is born fresh — `ceiling:
/// CeilingState::NotStarted`, `last_certified_hash: None` — through [`Self::new`];
/// [`PreFireBurst::into_post_fire`] (the typed fire move) is its only production caller. The
/// post-command tree is a *different tree* than the one the pre-fire burst observed, so neither the
/// pre-fire N=2 sample carrier (`PreFireBurst::last_certified_hash`) nor any other pre-fire fold
/// input carries across the fire: the rebase loop opens its own independent sample sequence over
/// the post-command tree.
#[derive(Debug)]
pub struct PostFireBurst {
    pub intent: BurstIntent,
    pub phase: PostFirePhase,
    /// The final-window restart seed — events absorbed during the post-fire tail (`Awaiting |
    /// Rebasing | Settling`), captured by path in `absorb_event_into_fire_tail` in `drive_burst`'s
    /// post-fire arm. Single-purpose: when the rebase loop terminates `Stable(_)` — natural or
    /// ceiling-forced; both run the identical final-round-trip race window — on a `ReturnToIdle`
    /// burst with a non-empty residual, restart a fresh debounced Standard burst seeded from it
    /// (`into_pre_fire_residual` moves the whole provenance, so the restarted burst's first verify
    /// has its captured paths intact). The non-committing terminals (`Abandon`, a ceiling-forced
    /// transient probe failure) park it into [`crate::Profile::park_burst_evidence`]'s standing
    /// obligation instead, for the next burst to re-prove. A zombie (`Reap`) burst or an empty
    /// residual drops it at `finish_burst_to_idle`. The restarted burst's settle window reckons from
    /// the rebase-response instant, not the absorbed events', a bounded ≤ one-`settle` extra re-fire
    /// latency.
    ///
    /// **Per-entry reset.** Cleared at *every* `Rebasing` entry (`transition_to_rebasing`, both the
    /// first `Awaiting → Rebasing` walk and each `Settling → Rebasing` re-arm), so when the loop
    /// terminates the residual holds only events from the **final** probe round-trip — the genuine
    /// final-window race (a change observed by the sensor's certifying walk's instant but after the
    /// engine could fold it). Without this per-entry reset, any tree-touching command would leave a
    /// non-empty residual and spuriously restart; with it the restart fires only for the real race.
    ///
    /// **Not a proof-obligation source.** The rebase probe walks `WholeSubtree`, so earlier-round
    /// absorbs are folded into the rebase verdict directly by the walk — never read off this
    /// accumulator.
    pub final_window_residual: PathSet,
    /// Wall-clock instant of the most recent `FsEvent` absorbed into this post-fire burst by
    /// `absorb_event_into_fire_tail` (or the `Rebasing → Settling` transition instant via
    /// `transition_to_settling` — the HashChannel spacing window's deadline source of truth); born
    /// `None` (the absorb tail reckons from its own first absorbed event, not from the fire instant).
    ///
    /// **Writers** (cat-a, both `engine/burst.rs`):
    /// - `absorb_event_into_fire_tail` — on every absorbed event.
    /// - `transition_to_settling` — at the sole Settling entry (`Rebasing → Settling` undischarged
    ///   loop-back), pinning `Some(now)` so the spacing window's quiet-check is anchored on the
    ///   transition instant rather than a stale absorb instant.
    ///
    /// **Reader.** `handle_post_fire_settle_expired` consumes the timestamp to decide reschedule vs
    /// transition.
    pub last_event_time: Option<Instant>,
    /// Consecutive rebase samples looped back through `Settling` because their hash moved from the
    /// last — a surprise ([`QuiescenceWitness::reopened`]) — with no intervening absorbed event,
    /// counting this loop's own windows over the post-command tree. Born `0`;
    /// `transition_to_settling` increments only when the sample observed motion (a transient refusal,
    /// a probe failure or a first sample holds the streak), `absorb_event_into_fire_tail` zeroes on
    /// every absorbed `FsEvent`. Read once, at the `RebaseCeiling` forced terminal whose sample
    /// moved, for the [`crate::Diagnostic::ChangeOutsideEventMask`] upgrade. Dropped by omission at
    /// [`Self::into_pre_fire_residual`].
    pub retry_streak: u32,
    /// The rebase-loop ceiling lifecycle, the post-fire twin of [`PreFireBurst::deadline`]. See
    /// [`CeilingState`] for the three valid states and the algorithmic-edge writers.
    ///
    /// Read at the dispatch as `forced = matches!(self.ceiling, CeilingState::Reached)`, its one
    /// response-path reader; the [`Self::timer_token`] projection for [`TimerKind::RebaseCeiling`]
    /// reads the [`CeilingState::Armed`] payload.
    pub ceiling: CeilingState,
    /// Post-fire N=2 sample carrier — see [`CertifiedSample`] — for the rebase loop's `WholeSubtree`
    /// samples. A rebase commits a new baseline and can never commit a mid-write state, so the
    /// post-fire loop always owes quiescence proof: [`crate::Profile::events_witness_quiescence`]
    /// `== false` is the *sole* engagement gate (for events-reliable Profiles the field is born fresh
    /// and never advanced; the dispatch reads [`QuiescenceWitness::EventsReliable`] instead). Dropped
    /// by omission at [`Self::into_pre_fire_residual`] — the restarted pre-fire burst opens its own
    /// sequence over the post-rebase tree.
    pub(crate) last_certified_hash: CertifiedSample,
}

/// Post-fire phase discriminator.
///
/// `Awaiting` has no pre-fire peer (the actuator gate); `Settling ⇄ Rebasing` is the rebase loop,
/// bounded by [`PostFireBurst::ceiling`].
///
/// `Awaiting { run, gate_deadline }`: the fire's Effects are out, and each completion its [`Run`]
/// holds counts down; the last advances to `Rebasing` (or, when the burst carries
/// [`crate::BurstFinish::Reap`], finishes the burst). `gate_deadline` is the recovery timer for an
/// actuator that never reports completion: its expiry forces the burst into `Rebasing`, or a zombie
/// burst straight into [`crate::ProfileState::Idle`] via reap.
///
/// `Rebasing` carries a [`ProbeSlot`]: the post-fire baseline-capture probe's liveness *and* identity
/// live on the phase, so a rebase in flight without its correlation is unconstructable. A rebase
/// response that settles rebases `baseline := current` and finishes (or restarts on a non-empty
/// residual); one that does not loops back through `Settling`.
///
/// `Settling { settle_timer }`: settle-sized spacing wait between rebase samples — the `Rebasing ⇄
/// Settling` retry loop, entered only where a rebase did not settle (the natural rebase entry is
/// probe-first, so `Settling` debounces only the retry loop, not the command's own event tail). No
/// [`ProbeSlot`]: no probe is in flight during the spacing window (the slot lives on `Rebasing`),
/// only the settle timer. `absorb_event_into_fire_tail` updates [`PostFireBurst::last_event_time`]
/// on every absorbed `FsEvent`; `handle_post_fire_settle_expired` reads the same field on expiry
/// and either reschedules (events arrived since the timer was scheduled) or transitions to
/// `Rebasing`. `settle_timer` is the phase's correlation token, exactly as `Batching`'s is.
#[derive(Debug)]
pub enum PostFirePhase {
    Awaiting {
        run: Run,
        gate_deadline: TimerId,
    },
    /// Post-fire baseline-capture probe at the anchor. The [`ProbeSlot`] holds the correlation the
    /// rebase response must echo while it is in flight; the single disarm at response dispatch is
    /// the consume-once guarantee. The variant requires the slot, so a rebase phase without a
    /// correlation is unrepresentable:
    ///
    /// ```compile_fail
    /// use specter_core::PostFirePhase;
    /// let _: PostFirePhase = PostFirePhase::Rebasing;
    /// ```
    Rebasing(ProbeSlot),
    /// Settle-sized spacing wait between rebase samples (the `Rebasing ⇄ Settling` retry loop,
    /// entered only where a rebase did not settle). `settle_timer` is the live settle deadline;
    /// absorbed `FsEvent`s update [`PostFireBurst::last_event_time`], and on expiry
    /// `handle_post_fire_settle_expired` reschedules if events arrived since, otherwise drives
    /// `Settling → Rebasing` for the next sample. No [`ProbeSlot`]: a stray `EffectComplete` / probe
    /// response here is a late, untracked arrival (folded to the same routing as `Rebasing`).
    Settling {
        settle_timer: TimerId,
    },
}

/// The rebase-loop ceiling lifecycle — three valid states.
///
/// The post-fire twin of pre-fire's [`Deadline`], with a state before it is armed: a timer held while
/// the ceiling is armed, then a terminal latch the next rebase response reads as `forced`.
///
/// **Two writers, one edge each.** Both cat-a in `engine/burst.rs`:
/// - `Engine::arm_rebase_loop_ceiling` — [`Self::NotStarted`] → [`Self::Armed`] at the natural
///   `Awaiting → Rebasing` entry. Single caller: `on_effect_complete::LastReached + ReturnToIdle`.
/// - `Engine::reach_rebase_loop_ceiling` — [`Self::Armed`] → [`Self::Reached`] (natural ceiling
///   expiry; the prior timer reference is dropped at the same write) or [`Self::NotStarted`] →
///   [`Self::Reached`] (gate-deadline-recovery latches the ceiling without an in-heap timer entry).
///
/// The single-source falsifiability grep is one line: `rg 'self\.ceiling = ' --type rust crates/` —
/// expect exactly the two writers plus the burst-fresh default in `PostFireBurst::new`.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum CeilingState {
    /// Pre-`Settling` entry — no ceiling timer exists yet. The burst-fresh default at
    /// [`PostFireBurst::new`].
    NotStarted,
    /// Ceiling timer live in the heap. Reachable only via `Engine::arm_rebase_loop_ceiling`'s sole
    /// edge, from [`Self::NotStarted`]. The payload is the [`TimerId`] the `Engine`'s `pop_expired`
    /// resolves the heap entry against; the post-fire [`PostFireBurst::timer_token`] projection for
    /// [`TimerKind::RebaseCeiling`] reads it.
    Armed(TimerId),
    /// Ceiling fired (`handle_rebase_ceiling`'s `reach_rebase_loop_ceiling` call, from
    /// [`Self::Armed`]) OR gate-deadline-recovery latched the ceiling without arming a timer
    /// (`handle_gate_deadline`'s non-zombie arm, from [`Self::NotStarted`]). Both routes land here;
    /// the next rebase response reads it as `forced`.
    Reached,
}

/// The Effects one fire emitted, as the consecutive correlations it minted for them, and how many
/// of them have not completed.
///
/// A completion counts once, and only toward the run holding its correlation. The run counts down
/// rather than ticking Effects off, so a completion delivered twice would end it early.
#[derive(Debug)]
pub struct Run {
    first: CorrelationId,
    len: NonZeroU32,
    outstanding: u32,
}

impl Run {
    /// The run of the `len` Effects whose correlations follow on from `first`, none of them
    /// completed.
    #[must_use]
    pub const fn new(first: CorrelationId, len: NonZeroU32) -> Self {
        Self { first, len, outstanding: len.get() }
    }

    /// How many of the run's Effects have not completed.
    #[must_use]
    pub const fn outstanding(&self) -> u32 {
        self.outstanding
    }

    /// Counts the completion of the Effect minted `correlation`: [`AwaitVerdict::Unawaited`] for
    /// one the run does not hold, or once every Effect of the run has completed.
    fn note(&mut self, correlation: CorrelationId) -> AwaitVerdict {
        let holds = correlation
            .as_u64()
            .checked_sub(self.first.as_u64())
            .is_some_and(|offset| offset < u64::from(self.len.get()));
        if !holds || self.outstanding == 0 {
            return AwaitVerdict::Unawaited;
        }
        self.outstanding -= 1;
        if self.outstanding == 0 { AwaitVerdict::LastReached } else { AwaitVerdict::Decremented }
    }
}

/// Verdict of one `EffectComplete` against the run a Profile awaits.
///
/// Three variants, not a `bool`, because the route is resolved from the same call: "counted, more
/// in flight" vs "the run's last" vs "no run awaits it" must each be representable.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum AwaitVerdict {
    /// Counted; the run has more in flight.
    Decremented,
    /// The run's last completion; the caller routes on.
    LastReached,
    /// No run awaits it: the Profile is not `Active(PostFire(Awaiting))`, or the run it awaits did
    /// not emit this Effect.
    Unawaited,
}

/// What last asked a burst for quiet.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Unsettled {
    /// The kernel spoke: an event, a bind's finding, or the listing a first-seen entry came by.
    Event,
    /// A read found what the kernel had not said.
    Surprise,
}

/// When a burst's window last opened, and by what. The window closes a `settle` after `at`.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct Opened {
    pub at: Instant,
    pub by: Unsettled,
}

/// The window a walk's answer met: closed where it had closed by the time the walk was sent and
/// nothing reopened it since, open otherwise, by what last opened it ([`PreFireBurst::window`]).
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Window {
    Closed,
    Open(Unsettled),
}

/// A burst's bound, armed at its birth `max_settle` on. Reached, the next answer that read is the
/// burst's last, whatever arrives.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Deadline {
    Armed(TimerId),
    Reached,
}

/// What the hash channel made of one fully read answer — the test, until a commit's diff is sorted,
/// of whether its commit reopens the burst's window ([`Self::reopened`]).
///
/// - [`Self::EventsReliable`] — the channel is not engaged: the burst owes no proof (a cold Seed),
///   or its events witness every class that could move its proof object
///   ([`crate::Profile::events_witness_quiescence`]), so a window's silence is believed.
/// - [`Self::HashChannel`] — an events-incomplete burst that owes a proof: `prior` is the burst's
///   last sample (`CertifiedSample`, `None` before its first), `response` this answer's hash.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum QuiescenceWitness {
    EventsReliable,
    HashChannel { prior: Option<u128>, response: u128 },
}

impl QuiescenceWitness {
    /// How the commit of the answer this witness judged reopens its burst's window: by a surprise
    /// where its hash moved from the burst's last sample; as an event does where it is the first
    /// sample — it has none to agree with and observed no motion, so a second read a `settle` on
    /// decides; not at all where it agreed, or where silence is believed.
    #[must_use]
    pub const fn reopened(self) -> Option<Unsettled> {
        match self {
            Self::HashChannel { prior: Some(prior), response } if prior == response => None,
            Self::HashChannel { prior: Some(_), .. } => Some(Unsettled::Surprise),
            Self::HashChannel { prior: None, .. } => Some(Unsettled::Event),
            Self::EventsReliable => None,
        }
    }
}

/// Why a [`QuiescenceVerdict::Stable`] concluded: its window closed, or its deadline cut the window
/// short, by what last opened it.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum StableReason {
    Natural,
    Forced(Unsettled),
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
pub enum QuiescenceVerdict {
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
pub fn quiescence_verdict(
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
    /// - [`TimerKind::AwaitGateDeadline`] / [`TimerKind::PostFireSettle`] /
    ///   [`TimerKind::RebaseCeiling`] — type-impossible here (these fields live on [`PostFireBurst`]
    ///   only); the arms return `None` to encode the structural absence.
    ///
    /// Consumed via the [`ActiveBurst`] / [`crate::ProfileState`] delegation chain by the engine's
    /// stale-timer filter; each layer only enumerates the kinds its data shape can actually carry,
    /// so the type-impossible pairs fold to `None` at the leaf without a wildcard fallthrough.
    #[must_use]
    pub const fn timer_token(&self, kind: TimerKind) -> Option<TimerId> {
        match kind {
            TimerKind::Settle => match &self.phase {
                PreFirePhase::Batching { timer } => Some(*timer),
                PreFirePhase::Verifying { .. } | PreFirePhase::Draining => None,
            },
            TimerKind::BurstDeadline => match self.deadline {
                Deadline::Armed(timer) => Some(timer),
                Deadline::Reached => None,
            },
            TimerKind::AwaitGateDeadline | TimerKind::PostFireSettle | TimerKind::RebaseCeiling => {
                None
            }
        }
    }

    /// Construct a pre-fire burst — the single construction seam: born at `born`, its deadline armed
    /// on the `deadline` timer, its window `opened` by what asked it for quiet, if anything did.
    ///
    /// Born fresh, always: it may read from its birth (`next_read`), has read nothing unreadable,
    /// has been surprised by nothing, and its `last_certified_hash` opens `CertifiedSample::fresh`
    /// (sole in-life writer: the cat-(b) [`Self::advance_certified_sample`]). Those fields take no
    /// parameter precisely because *no* construction path may seed them — the no-bypass discipline
    /// applied to construction, mirroring [`PostFireBurst::new`].
    ///
    /// `fold_latched` *is* a parameter — the operator's birth consult
    /// ([`crate::Profile::absorb_window_live`] at the burst's birth instant), a computed construction
    /// value like `intent`; its only in-life writer is the reverse-race retro-latch
    /// [`Self::latch_fold`].
    #[must_use]
    pub const fn new(
        deadline: TimerId, phase: PreFirePhase, intent: BurstIntent, dirty: PathSet,
        opened: Option<Opened>, born: Instant, fold_latched: bool,
    ) -> Self {
        Self {
            deadline: Deadline::Armed(deadline),
            phase,
            intent,
            dirty,
            unread: PathSet::new(),
            opened,
            next_read: born,
            surprised: 0,
            last_certified_hash: CertifiedSample::fresh(),
            fold_latched: FoldLatch::born(fold_latched),
        }
    }

    /// When the burst's window closes, its pace allowing: a `settle` after it last opened, and never
    /// before `next_read`; `next_read` alone where nothing has opened it.
    #[must_use]
    pub fn close_at(&self, settle: Duration) -> Instant {
        self.opened.map_or(self.next_read, |opened| (opened.at + settle).max(self.next_read))
    }

    /// The window an answer to the walk `sent` then meets: open, by what last opened it, where that
    /// was less than a `settle` before the walk was sent — the deadline took the walk early — or
    /// since; closed otherwise. A walk sent at its window's close whose answer reopened nothing meets
    /// it closed.
    #[must_use]
    pub fn window(&self, sent: Instant, settle: Duration) -> Window {
        match self.opened {
            Some(Opened { at, by }) if at + settle > sent => Window::Open(by),
            Some(_) | None => Window::Closed,
        }
    }

    /// Advance the pre-fire N=2 sample carrier — the sole in-life mutator of
    /// `Self::last_certified_hash`. Records `hash` as the current Authoritative sample and returns
    /// the prior value (`None` on first sample). The returned prior threads through the cat-(b)
    /// cascade to the certifier as the [`QuiescenceWitness::HashChannel`] `prior` input.
    ///
    /// **Authoritative-only contract.** Callers gate on [`crate::ProofAuthority`] before reaching
    /// this writer — an Undischarged observation must not advance the carrier (its hash would not
    /// reflect a faithful read of every obligation chain). The gate sits at the caller (the verdict
    /// choke in `certify_probe_response`), not on this writer; the writer is a total function on
    /// the burst, mirroring [`PostFireBurst::note_effect_completion`]'s no-public-setter-floor
    /// discipline.
    ///
    /// **No phase gate.** The carrier's lifetime is the burst's lifetime (preserved across every
    /// pre-fire phase swap), so the writer takes `&mut PreFireBurst` and writes unconditionally.
    /// `Verifying` is the only structurally reachable phase at the verdict choke (a response-bearing
    /// transition); the cat-(b) edge does not re-enforce that, by design.
    #[must_use]
    pub const fn advance_certified_sample(&mut self, hash: u128) -> Option<u128> {
        self.last_certified_hash.advance(hash)
    }

    /// Set the fold latch — the retro-latch leaf of the [`ActiveBurst::latch_fold`] cascade. Set-only
    /// (monotone) and idempotent: an operator arming a window over an already-running pre-fire burst
    /// flips it once and a re-arm is a no-op. The sole in-life writer of `Self::fold_latched`;
    /// construction sets the field directly from the birth consult. Total `&mut self`, no phase gate
    /// — the carrier's lifetime is the burst's lifetime, mirroring
    /// [`Self::advance_certified_sample`].
    pub const fn latch_fold(&mut self) {
        self.fold_latched.latch();
    }

    /// Typed move from pre-fire to post-fire — the fire transition.
    ///
    /// Drops, by leaving them out of the [`PostFireBurst::new`] construction this delegates to:
    /// - `deadline` — an armed timer lazy-drops by [`PostFireBurst::timer_token`]'s `None` arm once
    ///   it expires post-fire; the post-fire loop has its own ceiling, a disjoint decision over the
    ///   post-command tree.
    /// - Pre-fire probe target — homed on [`PreFirePhase::Verifying`]'s payload, so it dies with
    ///   the pre-fire phase. Rebasing always targets the anchor.
    /// - `dirty` and `unread` — pre-fire-only. Post-fire opens a *fresh, empty*
    ///   `final_window_residual` (the fire-tail residual), not the pre-fire captured-path provenance.
    /// - `opened`, `next_read` and `surprised` — the pre-fire window and pace. Post-fire opens its
    ///   own `last_event_time = None`; the absorb tail reckons from its own first absorbed event,
    ///   not the fire instant.
    /// - `last_certified_hash` — the pre-fire N=2 sample carrier. Post-fire opens its own
    ///   `PostFireBurst::last_certified_hash` `= None` for an independent rebase-loop sample sequence
    ///   over the post-command tree (a different tree than the one the pre-fire carrier sampled, so
    ///   cross-carrying a hash would be a category error).
    /// - `fold_latched` — pre-fire-only. A fold *replaces* the fire, so a latched burst must never
    ///   reach this move; the entry `debug_assert` is the structural dual of the verdict-time
    ///   `AbsorbFold` override, fail-stopping a classify-routing bug. Post-fire has no latch.
    ///
    /// `intent` is preserved (read by `dispatch_rebase_*` for the diagnostic).
    ///
    /// `run` holds at least one Effect, so a post-fire burst is born awaiting a completion.
    ///
    /// Sole production caller: `transition_to_awaiting` in `burst.rs`.
    #[must_use]
    pub fn into_post_fire(self, run: Run, gate_deadline: TimerId) -> PostFireBurst {
        debug_assert!(
            !self.fold_latched.is_latched(),
            "into_post_fire: fold-latched burst must not fire — a latched \
             verdict folds to AbsorbFold (silent baseline advance), never \
             crosses the fire boundary",
        );
        PostFireBurst::new(
            self.intent,
            PostFirePhase::Awaiting { run, gate_deadline },
            PathSet::new(),
        )
    }
}

impl PostFireBurst {
    /// The `TimerId` armed on this burst for `kind`, or `None` if the post-fire shape doesn't carry
    /// a slot for `kind`.
    ///
    /// Post-fire owns:
    /// - [`TimerKind::AwaitGateDeadline`] — lives on [`PostFirePhase::Awaiting`]'s `gate_deadline`
    ///   field; `None` once the burst leaves `Awaiting` (the field doesn't exist on `Rebasing` /
    ///   `Settling`).
    /// - [`TimerKind::PostFireSettle`] — lives on [`PostFirePhase::Settling`]'s `settle_timer` field;
    ///   `None` in `Awaiting` / `Rebasing` (no settle window in flight).
    /// - [`TimerKind::RebaseCeiling`] — lives on the [`Self::ceiling`] field as the
    ///   [`CeilingState::Armed`] payload. The other two states ([`CeilingState::NotStarted`] /
    ///   [`CeilingState::Reached`]) hold no live timer and fold to `None` — covering both the pre-arm
    ///   state (no `Settling` entry yet) and the post-fire latched state (timer consumed by
    ///   `pop_expired`, the terminal bit now structurally [`CeilingState::Reached`]). The
    ///   just-expired ceiling id lazy-drops either way — `timer_token` is `&self`, it does not
    ///   observe the consume.
    /// - [`TimerKind::Settle`] / [`TimerKind::BurstDeadline`] — type-impossible here (the fields
    ///   were dropped at [`PreFireBurst::into_post_fire`]); the arm returns `None` to encode the
    ///   structural absence.
    #[must_use]
    pub const fn timer_token(&self, kind: TimerKind) -> Option<TimerId> {
        match kind {
            TimerKind::AwaitGateDeadline => match &self.phase {
                PostFirePhase::Awaiting { gate_deadline, .. } => Some(*gate_deadline),
                PostFirePhase::Rebasing(_) | PostFirePhase::Settling { .. } => None,
            },
            TimerKind::PostFireSettle => match &self.phase {
                PostFirePhase::Settling { settle_timer } => Some(*settle_timer),
                PostFirePhase::Awaiting { .. } | PostFirePhase::Rebasing(_) => None,
            },
            TimerKind::RebaseCeiling => match self.ceiling {
                CeilingState::Armed(t) => Some(t),
                CeilingState::NotStarted | CeilingState::Reached => None,
            },
            TimerKind::Settle | TimerKind::BurstDeadline => None,
        }
    }

    /// Construct a post-fire burst — the single construction seam.
    ///
    /// Born fresh, always: `ceiling` is [`CeilingState::NotStarted`] (no ceiling timer armed yet,
    /// no terminal latched), `last_event_time` is `None` (the absorb tail reckons from its own first
    /// absorbed event, not from the fire instant), `last_certified_hash` opens
    /// `CertifiedSample::fresh` — no pre-fire sample carries across the fire — and `retry_streak`
    /// opens `0` (the rebase loop counts its own event-silent windows). Those invariant-bearing
    /// fields take no parameter precisely because *no* construction path may seed them — the only
    /// mutations are the cat-a engine helpers (`arm_rebase_loop_ceiling`,
    /// `reach_rebase_loop_ceiling`, `transition_to_settling`, `absorb_event_into_fire_tail` — each
    /// documented at its production writer) plus the cat-(b) carrier writer
    /// ([`crate::Profile::advance_certified_sample`]), the no-bypass discipline applied to
    /// construction.
    ///
    /// Sole production caller: [`PreFireBurst::into_post_fire`] (the typed fire move).
    #[must_use]
    pub const fn new(
        intent: BurstIntent, phase: PostFirePhase, final_window_residual: PathSet,
    ) -> Self {
        Self {
            intent,
            phase,
            final_window_residual,
            last_event_time: None,
            retry_streak: 0,
            ceiling: CeilingState::NotStarted,
            last_certified_hash: CertifiedSample::fresh(),
        }
    }

    /// Empty the fire-tail residual, at a `Rebasing` entry: the `WholeSubtree` walk it starts reads
    /// whatever the residual named, so a `Stable` terminal restarts only on what its final walk
    /// missed. [`PreFireBurst`] has no analogue: no edge drops a fire-bearing burst's paths.
    pub fn reset_residual(&mut self) {
        self.final_window_residual = PathSet::new();
    }

    /// Apply the completion of the Effect minted `correlation`, returning its verdict: the awaited
    /// [`Run`] counts it, and `Rebasing` / `Settling` await none.
    #[must_use]
    pub fn note_effect_completion(&mut self, correlation: CorrelationId) -> AwaitVerdict {
        match &mut self.phase {
            PostFirePhase::Awaiting { run, .. } => run.note(correlation),
            PostFirePhase::Rebasing(_) | PostFirePhase::Settling { .. } => AwaitVerdict::Unawaited,
        }
    }

    /// Advance the post-fire N=2 sample carrier — the structural mirror of
    /// [`PreFireBurst::advance_certified_sample`] for the rebase loop's sample sequence. Same
    /// `Authoritative`-only caller contract; same no-phase-gate writer shape; same
    /// no-public-setter-floor discipline shared with [`Self::note_effect_completion`]. Sole in-life
    /// mutator of `Self::last_certified_hash`.
    #[must_use]
    pub const fn advance_certified_sample(&mut self, hash: u128) -> Option<u128> {
        self.last_certified_hash.advance(hash)
    }

    /// Typed move from post-fire back to a fresh pre-fire `Batching` burst — the symmetric inverse
    /// of [`PreFireBurst::into_post_fire`].
    ///
    /// Consumes the post-fire burst at the rebase-ok boundary and re-arms a Standard debounce burst,
    /// moving the `final_window_residual` provenance over whole: the events
    /// `absorb_event_into_fire_tail` captured while the rebase probe was already in flight. Without
    /// this the residual has no consumer — it drops when the post-fire burst is torn down, so a
    /// descendant change that landed during the rebase round-trip is seen only by the next unrelated
    /// event. The move keeps the captured paths intact, so the restarted Standard burst's first
    /// verify obligates over them.
    ///
    /// **In-place move, never finish-then-start.** The typed `PostFire → PreFire` move preserves
    /// the watched anchor: it neither installs nor releases a contribution, so the restarted burst
    /// keeps the original burst's kernel-watch state without a finish/start round-trip. The single
    /// balancing `Unwatch` (if any) still runs at the restarted burst's eventual reap.
    ///
    /// **Origin-agnostic.** `intent` is *set* (not inherited) to `Standard` because a restarted
    /// debounce burst *is* Standard by definition. This is precisely where a Seed-origin fire-tail
    /// residual (Seed drift → fire → rebase, with events absorbed while the rebase probe was in
    /// flight) rejoins the Standard debounce lifecycle rather than being dropped — the closed
    /// Seed-residual event-loss. The reconfirm machinery is a fresh query over the live tree, not a
    /// refcount, so there is no per-origin balance to preserve and no origin gate.
    ///
    /// The restarted burst's window opens at `now` — the rebase-response instant, not the absorbed
    /// events' (those timestamps are discarded at absorb) — by an event, so it carries a bounded ≤
    /// one-`settle` extra re-fire latency in exchange for never losing the residual. It lands in
    /// `Batching` on `timer`, so no probe is in flight; the next `transition_to_verifying` constructs
    /// a [`PreFirePhase::Verifying`] with a freshly computed target, exactly as in a fresh
    /// `start_standard_burst`. The post-fire ceiling, sample carrier and streak are dropped by
    /// omission — all post-fire-only, tied to the discarded post-fire sample sequence; the restarted
    /// burst arms its own `deadline` and opens its own carrier, as a fresh `start_standard_burst`
    /// does.
    ///
    /// `fold_latched` is **threaded, not dropped** — it is a fresh birth consult (a construction
    /// param like `deadline` / `timer` / `now`), because the restart *is* the next pre-fire burst's
    /// birth. This is what lets an operator arm a window during post-fire and have it apply to the
    /// residual restart that carries the final-window-race events: the caller passes the live
    /// window's birth consult for the restart instant.
    ///
    /// `parked` is the caller's drained standing obligation
    /// ([`crate::Profile::take_standing_obligation`]) — every pre-fire burst birth begins from the
    /// drained set, this one included — and the restarted burst holds both. Parks pair with burst
    /// finishes, so in every current sequence the set is empty by the time a live post-fire burst
    /// restarts; draining it here regardless keeps the birth rule uniform across the three
    /// constructors, and a future park edge cannot strand evidence.
    ///
    /// Sole production caller: `restart_burst_from_fire_tail_residual` in `burst.rs`.
    #[must_use]
    pub fn into_pre_fire_residual(
        self, parked: PathSet, deadline: TimerId, timer: TimerId, now: Instant, fold_latched: bool,
    ) -> PreFireBurst {
        debug_assert!(
            !self.final_window_residual.is_empty(),
            "into_pre_fire_residual: empty residual — the restart has no \
             seed; the caller must gate on a non-empty fire-tail residual",
        );
        let mut dirty = parked;
        dirty.extend(self.final_window_residual);
        PreFireBurst::new(
            deadline,
            PreFirePhase::Batching { timer },
            BurstIntent::Standard,
            dirty,
            Some(Opened { at: now, by: Unsettled::Event }),
            now,
            fold_latched,
        )
    }
}

impl ActiveBurst {
    /// Delegate to the lifecycle-side projection. [`Self::PreFire`] and [`Self::PostFire`] carry
    /// disjoint timer fields by construction; this dispatcher routes to whichever side the burst is
    /// currently on without re-enumerating the type-impossible cross-pairs.
    #[must_use]
    pub const fn timer_token(&self, kind: TimerKind) -> Option<TimerId> {
        match self {
            Self::PreFire(pre) => pre.timer_token(kind),
            Self::PostFire(post) => post.timer_token(kind),
        }
    }

    /// The burst's [`BurstIntent`]. `intent` is a field on **both** [`PreFireBurst`] and
    /// [`PostFireBurst`] (it survives the fire transition); this is the lifecycle-side projection
    /// that reads it without re-enumerating the cross-pairs — same wildcard-free PreFire/PostFire
    /// shape as [`Self::timer_token`]. Sole consumer:
    /// [`crate::ProfileState::in_active_standard_burst`].
    #[must_use]
    pub const fn intent(&self) -> BurstIntent {
        match self {
            Self::PreFire(pre) => pre.intent,
            Self::PostFire(post) => post.intent,
        }
    }

    /// Delegate to the post-fire run; [`Self::PreFire`] carries no fire, folding to
    /// [`AwaitVerdict::Unawaited`] — same shape-fold as [`Self::timer_token`], no wildcard.
    #[must_use]
    pub fn note_effect_completion(&mut self, correlation: CorrelationId) -> AwaitVerdict {
        match self {
            Self::PostFire(post) => post.note_effect_completion(correlation),
            Self::PreFire(_) => AwaitVerdict::Unawaited,
        }
    }

    /// Delegate to whichever burst variant is live — both pre-fire and post-fire own a
    /// `last_certified_hash` carrier (a separate sample sequence each, across the fire boundary).
    /// Wildcard-free dispatch, same layered shape as [`Self::timer_token`] and
    /// [`Self::note_effect_completion`], distinguished only by the fact that **both** variants
    /// advance (no `Unawaited`-style fold on this delegate: the carrier exists on both sides).
    #[must_use]
    pub const fn advance_certified_sample(&mut self, hash: u128) -> Option<u128> {
        match self {
            Self::PreFire(pre) => pre.advance_certified_sample(hash),
            Self::PostFire(post) => post.advance_certified_sample(hash),
        }
    }

    /// Take the live carrier's evidence store, leaving it empty — `PreFire ⇒ dirty` (the burst's
    /// captured-path provenance), `PostFire ⇒ final_window_residual` (the fire-tail restart seed).
    /// The lifecycle layer of the park cascade ([`crate::Profile::park_burst_evidence`]);
    /// wildcard-free dispatch with both variants taking (each side owns an evidence store), the same
    /// layered shape as [`Self::advance_certified_sample`]. Crate-private: the only legitimate reader
    /// is the park edge — the take runs immediately before the burst finish, so the emptied store
    /// never feeds another verify.
    #[must_use]
    pub(crate) fn take_evidence(&mut self) -> PathSet {
        match self {
            Self::PreFire(pre) => std::mem::take(&mut pre.dirty),
            Self::PostFire(post) => std::mem::take(&mut post.final_window_residual),
        }
    }

    /// Drive the fold latch onto the live pre-fire burst — the lifecycle layer of the retro-latch
    /// cascade. **Asymmetric**, the mirror image of [`Self::note_effect_completion`]: the latch lives
    /// on [`PreFireBurst`] only, so `PreFire ⇒ set` and `PostFire ⇒ no-op` (a post-fire burst has
    /// already crossed the fire boundary — there is no pre-fire consequence left to fold).
    /// Wildcard-free, so a future [`Self`] variant is a compile error, not a silent miss.
    pub const fn latch_fold(&mut self) {
        match self {
            Self::PreFire(pre) => pre.latch_fold(),
            Self::PostFire(_) => {}
        }
    }
}

/// `Standard` — event-driven burst; preserves baseline; fires Effect on stable. `Seed` — fresh
/// Profile or post-Effect rebase; sets baseline; no Effect.
#[derive(Debug, Default, Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum BurstIntent {
    #[default]
    Standard,
    Seed,
}

/// Discriminator for a scheduled timer's role within a Burst's lifecycle.
///
/// `Settle` — the timer a pre-fire burst rests on in [`PreFirePhase::Batching`], armed at its next
/// read ([`PreFireBurst::close_at`]). Expiry reads, or re-arms where the read moved later.
/// `BurstDeadline` — the burst's bound, armed at its birth and held by [`Deadline::Armed`]. Expiry
/// reaches the deadline and dispatches by current phase. Once the burst crosses
/// [`PreFireBurst::into_post_fire`] no field holds it, and a stale fire is filtered out by the
/// [`PostFireBurst::timer_token`] projection (the engine's stale-drain consumes the projection
/// through [`crate::ProfileState::timer_token`]). `AwaitGateDeadline` — recovery timer armed at
/// [`PostFirePhase::Awaiting`] entry. Expiry indicates the actuator is taking longer than expected
/// (likely a hung child); the engine force-transitions to `Rebasing` to re-establish a baseline
/// against disk reality. `PostFireSettle` — the post-fire mirror of `Settle`: the re-sample spacing
/// wait armed during [`PostFirePhase::Settling`]. On expiry,
/// `Engine::handle_post_fire_settle_expired` decides whether to reschedule (events arrived since
/// the timer was scheduled) or drive `Settling → Rebasing` for the next sample — the post-fire
/// analogue of pre-fire's `on_settle_expired`. Carried on [`PostFireBurst`]; structurally `None` on
/// pre-fire (the post-fire analogue of how `Settle` is `None` on `Verifying`/`Draining`).
/// `RebaseCeiling` — the post-fire mirror of `BurstDeadline`: the rebase loop's max bound, armed
/// once at the natural `Awaiting → Settling` entry and tracked on the `rebase_ceiling` lifecycle.
/// Expiry latches the loop's terminal, applied at the next `Rebasing` response. Like `BurstDeadline`,
/// it is filtered to `None` once consumed (here: once `Reached`), so the stale entry lazy-drops.
///
/// Carried alongside [`TimerId`] on the engine's heap entry and on
/// [`crate::input::Input::TimerExpired`] so dispatch routes directly on the kind without re-deriving
/// from Profile state. The [`TimerId`] continues to act as the lazy-invalidation epoch — `kind` only
/// narrows the validation slot, it does not replace it.
#[derive(Debug, Default, Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum TimerKind {
    #[default]
    Settle,
    BurstDeadline,
    AwaitGateDeadline,
    PostFireSettle,
    RebaseCeiling,
}

#[cfg(test)]
mod tests {
    use super::{
        ActiveBurst, AwaitVerdict, BurstIntent, Deadline, Opened, PathSet, PostFireBurst,
        PostFirePhase, PreFireBurst, PreFirePhase, QuiescenceVerdict, Run, StableReason, TimerKind,
        Unsettled, Window, quiescence_verdict,
    };
    use crate::ids::{CorrelationId, TimerId};
    use crate::op::ProofAuthority;
    use crate::probe::ProbeSlot;
    use crate::resource::ResourceRole;
    use crate::tree::Tree;
    use std::num::NonZeroU32;
    use std::path::Path;
    use std::sync::Arc;

    fn tid(n: u64) -> TimerId {
        TimerId::from(n)
    }

    /// The run of `len` Effects whose correlations follow on from `first`.
    fn run(first: u64, len: u32) -> Run {
        Run::new(CorrelationId::from(first), NonZeroU32::new(len).expect("a run holds an Effect"))
    }

    /// Inline twin of `testkit::path_set` — the `testkit` feature is off for `cargo nextest run -p
    /// specter-core`, so the canonical fixture is unreachable from this module's build. Paths must
    /// be absolute, as production's are: an LCA is shared from the root down, so a relative path is
    /// a fixture bug, caught loudly in dev/CI and inert in release.
    fn path_set(paths: &[&str]) -> PathSet {
        let mut set = PathSet::new();
        set.extend(paths.iter().map(|path| {
            debug_assert!(path.starts_with('/'), "path_set: '{path}' must be an absolute path");
            Arc::from(Path::new(path))
        }));
        set
    }

    /// What `set` holds, in its order.
    fn held(set: &PathSet) -> Vec<&Path> {
        set.iter().map(AsRef::as_ref).collect()
    }

    // `PathSet`'s LCA, where a Standard walk may root, pinned on the type: the engine's
    // `pre_fire_target` pins reach it only through a listing.

    #[test]
    fn path_set_lca_is_component_wise_not_byte_prefix() {
        // `/w/a` is NOT a prefix of `/w/ab`: a byte-prefix LCA would root the walk at `/w/a` and
        // clip `/w/ab`. Component-wise, the only shared ancestor is `/w`.
        let lca = |paths: &[&str]| path_set(paths).lca();
        assert_eq!(lca(&["/w/a", "/w/ab"]).as_deref(), Some(Path::new("/w")));
        // A divergent pair reduces to its real ancestor, and a set to its first's and last's.
        assert_eq!(lca(&["/w/x/a", "/w/y/b"]).as_deref(), Some(Path::new("/w")));
        assert_eq!(lca(&["/w/a/x", "/w/a/y", "/w/b"]).as_deref(), Some(Path::new("/w")));
        // A member every other is under is the LCA itself.
        assert_eq!(lca(&["/w/a/b", "/w"]).as_deref(), Some(Path::new("/w")));
    }

    #[test]
    fn path_set_lca_of_one_is_itself_of_none_is_none() {
        // The dominant single-file-edit case: a lone path is its own LCA, returned without
        // reallocating — pinned via pointer identity.
        let only: Arc<Path> = Arc::from(Path::new("/w/deep/file.rs"));
        let mut set = PathSet::new();
        set.insert(Arc::clone(&only));
        let lca = set.lca().expect("non-empty");
        assert!(Arc::ptr_eq(&lca, &only), "a lone path is returned, not reallocated");

        assert!(PathSet::new().lca().is_none(), "empty ⇒ None");
    }

    fn batching_burst(timer: TimerId, deadline: TimerId) -> PreFireBurst {
        unit_pre(PreFirePhase::Batching { timer }, deadline)
    }

    fn unit_pre(phase: PreFirePhase, deadline: TimerId) -> PreFireBurst {
        let born = std::time::Instant::now();
        PreFireBurst::new(deadline, phase, BurstIntent::Standard, PathSet::new(), None, born, false)
    }

    /// Settle on Batching returns the carried token.
    #[test]
    fn timer_token_settle_on_batching_returns_its_timer() {
        let pre = batching_burst(tid(7), tid(99));
        assert_eq!(pre.timer_token(TimerKind::Settle), Some(tid(7)));
    }

    /// BurstDeadline on any pre-fire phase returns the burst's deadline while it is armed, and
    /// nothing once it is reached.
    #[test]
    fn timer_token_burst_deadline_lives_on_every_prefire_phase_until_reached() {
        let mut tree = Tree::new();
        let r = tree.ensure_root("anchor", ResourceRole::User);
        let sent = std::time::Instant::now();
        for phase in [
            PreFirePhase::Batching { timer: tid(1) },
            PreFirePhase::Verifying { slot: ProbeSlot::empty(), target: r, sent },
            PreFirePhase::Draining,
        ] {
            let mut pre = unit_pre(phase, tid(42));
            assert_eq!(pre.timer_token(TimerKind::BurstDeadline), Some(tid(42)));
            pre.deadline = Deadline::Reached;
            assert_eq!(pre.timer_token(TimerKind::BurstDeadline), None);
        }
    }

    /// Settle on non-Batching pre-fire phases returns None — the field is structurally absent.
    #[test]
    fn timer_token_settle_is_none_on_verifying_or_draining() {
        let mut tree = Tree::new();
        let r = tree.ensure_root("anchor", ResourceRole::User);
        for phase in [
            PreFirePhase::Verifying {
                slot: ProbeSlot::empty(),
                target: r,
                sent: std::time::Instant::now(),
            },
            PreFirePhase::Draining,
        ] {
            let pre = unit_pre(phase, tid(42));
            assert!(pre.timer_token(TimerKind::Settle).is_none());
        }
    }

    /// AwaitGateDeadline is type-impossible on pre-fire — returns None.
    #[test]
    fn timer_token_await_gate_is_none_on_prefire() {
        let pre = batching_burst(tid(1), tid(2));
        assert!(pre.timer_token(TimerKind::AwaitGateDeadline).is_none());
    }

    /// AwaitGateDeadline on Awaiting returns the carried token.
    #[test]
    fn timer_token_await_gate_on_awaiting_returns_gate_deadline() {
        let post = PostFireBurst::new(
            BurstIntent::Standard,
            PostFirePhase::Awaiting { run: run(1, 1), gate_deadline: tid(55) },
            PathSet::new(),
        );
        assert_eq!(post.timer_token(TimerKind::AwaitGateDeadline), Some(tid(55)));
    }

    /// AwaitGateDeadline on Rebasing returns None — the field doesn't exist on that variant.
    #[test]
    fn timer_token_await_gate_is_none_on_rebasing() {
        let post = PostFireBurst::new(
            BurstIntent::Standard,
            PostFirePhase::Rebasing(ProbeSlot::empty()),
            PathSet::new(),
        );
        assert!(post.timer_token(TimerKind::AwaitGateDeadline).is_none());
    }

    /// Settle / BurstDeadline are type-impossible on post-fire — None for both phases.
    #[test]
    fn timer_token_settle_and_burst_deadline_are_none_on_postfire() {
        for phase in [
            PostFirePhase::Awaiting { run: run(1, 1), gate_deadline: tid(99) },
            PostFirePhase::Rebasing(ProbeSlot::empty()),
            PostFirePhase::Settling { settle_timer: tid(77) },
        ] {
            let post = PostFireBurst::new(BurstIntent::Standard, phase, PathSet::new());
            assert!(post.timer_token(TimerKind::Settle).is_none());
            assert!(post.timer_token(TimerKind::BurstDeadline).is_none());
        }
    }

    /// `PostFireSettle` is the post-fire `Settle`: it lives only on `Settling`'s `settle_timer`,
    /// `None` on the other phases.
    #[test]
    fn timer_token_post_fire_settle_lives_only_on_settling() {
        let settling = PostFireBurst::new(
            BurstIntent::Standard,
            PostFirePhase::Settling { settle_timer: tid(31) },
            PathSet::new(),
        );
        assert_eq!(settling.timer_token(TimerKind::PostFireSettle), Some(tid(31)));

        for phase in [
            PostFirePhase::Awaiting { run: run(1, 1), gate_deadline: tid(1) },
            PostFirePhase::Rebasing(ProbeSlot::empty()),
        ] {
            let post = PostFireBurst::new(BurstIntent::Standard, phase, PathSet::new());
            assert!(post.timer_token(TimerKind::PostFireSettle).is_none());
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
        let (armed, reached) = (Deadline::Armed(tid(1)), Deadline::Reached);
        let open = Window::Open(Unsettled::Surprise);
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
            QuiescenceVerdict::Stable(StableReason::Forced(Unsettled::Surprise)),
        );
    }

    /// ActiveBurst delegates to the held inner type.
    #[test]
    fn active_burst_timer_token_dispatches_by_lifecycle() {
        let pre = ActiveBurst::PreFire(batching_burst(tid(3), tid(4)));
        assert_eq!(pre.timer_token(TimerKind::Settle), Some(tid(3)));
        assert_eq!(pre.timer_token(TimerKind::BurstDeadline), Some(tid(4)));
        assert!(pre.timer_token(TimerKind::AwaitGateDeadline).is_none());

        let post = ActiveBurst::PostFire(PostFireBurst::new(
            BurstIntent::Standard,
            PostFirePhase::Awaiting { run: run(1, 1), gate_deadline: tid(9) },
            PathSet::new(),
        ));
        assert_eq!(post.timer_token(TimerKind::AwaitGateDeadline), Some(tid(9)));
        assert!(post.timer_token(TimerKind::Settle).is_none());
        assert!(post.timer_token(TimerKind::BurstDeadline).is_none());
    }

    fn awaiting_post(run: Run) -> PostFireBurst {
        PostFireBurst::new(
            BurstIntent::Standard,
            PostFirePhase::Awaiting { run, gate_deadline: tid(9) },
            PathSet::new(),
        )
    }

    /// A run counts its own Effects' completions down to its last. Any other — minted before its
    /// first or after its last, or one of its own once all have completed — counts nothing.
    #[test]
    fn note_effect_completion_counts_only_its_own_run() {
        let c = CorrelationId::from;
        let mut post = awaiting_post(run(5, 3));
        assert_eq!(post.note_effect_completion(c(4)), AwaitVerdict::Unawaited, "before its first");
        assert_eq!(post.note_effect_completion(c(8)), AwaitVerdict::Unawaited, "after its last");
        assert_eq!(post.note_effect_completion(c(6)), AwaitVerdict::Decremented);
        assert_eq!(post.note_effect_completion(c(5)), AwaitVerdict::Decremented);
        assert_eq!(post.note_effect_completion(c(7)), AwaitVerdict::LastReached);
        assert_eq!(post.note_effect_completion(c(7)), AwaitVerdict::Unawaited, "all completed");
    }

    /// `Rebasing` awaits no run, so a completion there counts nothing.
    #[test]
    fn note_effect_completion_on_rebasing_is_unawaited() {
        let mut post = PostFireBurst::new(
            BurstIntent::Standard,
            PostFirePhase::Rebasing(ProbeSlot::empty()),
            PathSet::new(),
        );
        assert_eq!(post.note_effect_completion(CorrelationId::from(1)), AwaitVerdict::Unawaited);
    }

    fn rebasing_post(intent: BurstIntent, residual: PathSet) -> PostFireBurst {
        PostFireBurst::new(intent, PostFirePhase::Rebasing(ProbeSlot::empty()), residual)
    }

    /// The residual provenance seeds the restart: the typed move re-arms a fresh `Batching` Standard
    /// burst with the engine-minted timers and the anchor placeholder, carries the captured paths
    /// over whole (so the restarted burst's first verify obligates over them), and opens a fresh
    /// quiescence sequence — the restarted burst is constructed by
    /// [`PostFireBurst::into_pre_fire_residual`] from scratch, so any sample-sequence bookkeeping
    /// on the prior pre-fire burst does not survive the move.
    #[test]
    fn into_pre_fire_residual_seeds_a_fresh_batching_burst() {
        let residual = path_set(&["/w/c1", "/w/c2"]);
        let now = std::time::Instant::now();

        let pre = rebasing_post(BurstIntent::Standard, residual).into_pre_fire_residual(
            PathSet::new(),
            tid(7),
            tid(8),
            now,
            false,
        );

        assert_eq!(pre.deadline, Deadline::Armed(tid(7)));
        assert!(matches!(pre.phase, PreFirePhase::Batching { timer } if timer == tid(8)));
        assert_eq!(pre.intent, BurstIntent::Standard);
        assert_eq!(
            held(&pre.dirty),
            [Path::new("/w/c1"), Path::new("/w/c2")],
            "the move preserves the residual's captured paths",
        );
        assert_eq!(pre.opened, Some(Opened { at: now, by: Unsettled::Event }));
    }

    /// A Seed-origin residual restarts just as a Standard one does: the move is origin-agnostic and
    /// *sets* `intent: Standard` (a restarted debounce burst is Standard by definition). This is
    /// the closed Seed-residual event-loss — a Seed drift → fire → rebase with absorbed events
    /// rejoins the Standard debounce lifecycle instead of being dropped. No origin gate, no panic;
    /// the reconfirm is a fresh query, so there is no per-origin balance to keep.
    #[test]
    fn into_pre_fire_residual_seed_origin_restarts_as_standard() {
        let residual = path_set(&["/w/c1"]);
        let pre = rebasing_post(BurstIntent::Seed, residual).into_pre_fire_residual(
            PathSet::new(),
            tid(1),
            tid(2),
            std::time::Instant::now(),
            false,
        );
        assert_eq!(
            pre.intent,
            BurstIntent::Standard,
            "Seed origin is rewritten to Standard — a restarted debounce burst is Standard",
        );
        assert!(matches!(pre.phase, PreFirePhase::Batching { timer } if timer == tid(2)));
        assert_eq!(pre.deadline, Deadline::Armed(tid(1)));
        assert_eq!(
            held(&pre.dirty),
            [Path::new("/w/c1")],
            "the move preserves the residual's captured path across origins",
        );
    }

    /// An empty residual is a misuse — the restart would have no seed and would mask a caller that
    /// failed to gate on a non-empty fire-tail.
    #[test]
    #[should_panic(expected = "empty residual")]
    fn into_pre_fire_residual_empty_residual_trips_assert() {
        let _ = rebasing_post(BurstIntent::Standard, PathSet::new()).into_pre_fire_residual(
            PathSet::new(),
            tid(1),
            tid(2),
            std::time::Instant::now(),
            false,
        );
    }

    /// The pre-fire N=2 sample carrier drops by omission at the fire boundary:
    /// `PreFireBurst::into_post_fire` constructs a fresh `PostFireBurst::new` whose
    /// `last_certified_hash` is `None`, regardless of any prior pre-fire sample sequence. Pinning
    /// this structurally guards a future refactor that might accidentally thread the pre-fire carrier
    /// across the boundary — the post-fire rebase loop samples a different tree (post-command, not
    /// pre-), so cross-carrying a hash would be a category error.
    #[test]
    fn pre_fire_carrier_drops_at_into_post_fire() {
        let mut pre = batching_burst(tid(7), tid(99));
        assert_eq!(
            pre.advance_certified_sample(0xCAFE_F00D_u128),
            None,
            "first sample on a fresh burst returns None",
        );

        // The carrier is sealed (`pub(crate)` newtype) — assert the drop behaviorally: a surviving
        // carrier would make the post-fire burst's first advance return `Some(0xCAFE_F00D)`.
        let mut post = pre.into_post_fire(run(1, 1), tid(55));
        assert_eq!(
            post.advance_certified_sample(0x1234_u128),
            None,
            "the typed fire move drops the pre-fire carrier by omission — \
             the post-fire rebase loop opens its own fresh sample sequence",
        );
    }

    /// The post-fire N=2 sample carrier drops by omission at the fire-tail restart:
    /// `PostFireBurst::into_pre_fire_residual` constructs a fresh `PreFireBurst` whose
    /// `last_certified_hash` is `None`, regardless of any prior post-fire sample sequence. The
    /// restarted Standard burst samples a third tree (post-rebase, re-debounced) and opens its own
    /// fresh quiescence sequence.
    #[test]
    fn post_fire_carrier_drops_at_into_pre_fire_residual() {
        let residual = path_set(&["/w/c1"]);

        let mut post = rebasing_post(BurstIntent::Standard, residual);
        assert_eq!(
            post.advance_certified_sample(0xDEAD_BEEF_u128),
            None,
            "first sample on a fresh burst returns None",
        );

        // Sealed carrier — assert the drop behaviorally: a surviving carrier would make the restarted
        // burst's first advance return `Some(0xDEAD_BEEF)`.
        let mut pre = post.into_pre_fire_residual(
            PathSet::new(),
            tid(1),
            tid(2),
            std::time::Instant::now(),
            false,
        );
        assert_eq!(
            pre.advance_certified_sample(0x5678_u128),
            None,
            "the typed fire-tail restart drops the post-fire carrier by omission — \
             the restarted pre-fire burst opens its own fresh sample sequence",
        );
    }

    /// A fold *replaces* the fire, so a latched pre-fire burst must never reach the fire move.
    /// `into_post_fire`'s entry `debug_assert` is the structural dual of the verdict-time
    /// `AbsorbFold` override — reaching it means a classify-routing bug let a latched burst cross
    /// the fire boundary. Debug-only: the assert is compiled out in release.
    #[test]
    #[cfg_attr(not(debug_assertions), ignore = "debug_assert! is compiled out in release")]
    #[should_panic(expected = "fold-latched burst must not fire")]
    fn into_post_fire_panics_on_latched_burst_in_debug() {
        let mut pre = batching_burst(tid(7), tid(99));
        pre.latch_fold();
        let _ = pre.into_post_fire(run(1, 1), tid(55));
    }

    /// The fire-tail restart **threads** `fold_latched`, unlike the carriers it drops — a still-live
    /// absorb window's latch survives the move so the restarted Standard burst keeps folding.
    /// Complements `post_fire_carrier_drops_at_into_pre_fire_residual`, which threads `false`.
    #[test]
    fn into_pre_fire_residual_threads_fold_latched() {
        let residual = path_set(&["/w/c1"]);

        let pre = rebasing_post(BurstIntent::Standard, residual).into_pre_fire_residual(
            PathSet::new(),
            tid(1),
            tid(2),
            std::time::Instant::now(),
            true,
        );
        assert!(
            pre.fold_latched.is_latched(),
            "the restart threads the latch — a live absorb window keeps folding the restarted burst",
        );
    }

    /// The fire-tail restart begins from the caller's drained standing obligation: parked paths merge
    /// *under* the residual, so the restarted burst's first verify obligates over both the
    /// final-window-race events and any evidence a prior non-consuming terminal parked.
    #[test]
    fn into_pre_fire_residual_unions_parked_under_residual() {
        let parked = path_set(&["/w/c1"]);
        let residual = path_set(&["/w/c2"]);

        let pre = rebasing_post(BurstIntent::Standard, residual).into_pre_fire_residual(
            parked,
            tid(1),
            tid(2),
            std::time::Instant::now(),
            false,
        );
        assert_eq!(
            held(&pre.dirty),
            [Path::new("/w/c1"), Path::new("/w/c2")],
            "the restarted burst's provenance unions the parked set with the residual",
        );
    }
}
