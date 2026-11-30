//! One fire cycle of a Profile: its two sides across the fire, their phases and timers, and the
//! verdict a walk's answer folds to.

use crate::ids::{CorrelationId, ResourceId, TimerId};
use crate::op::ProofAuthority;
use crate::probe::ProbeSlot;
use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

/// One fire cycle, split by the fire-transition boundary.
///
/// A burst lives `Idle → Active(ActiveBurst) → Idle`. The fire transition (`Verifying → Awaiting`)
/// is a typed state-machine move from [`PreFireBurst`] to [`PostFireBurst`]: the two sides have
/// disjoint valid mutators, valid timers, valid probe responses, and accumulator semantics. Encoding
/// the split at the type level means a field that has no post-fire consumer (e.g. `forced`,
/// `last_event_time`) cannot leak across the boundary by construction.
///
/// **Pre-fire** (`Batching | Verifying | Draining`): event-driven debounce window, in-flight verify
/// or self-stable / descendants-pending idle. Carries the event-provenance accumulator (`dirty`)
/// and the settle-deadline source of truth (`last_event_time`). Quiescence is folded by
/// [`quiescence_verdict`] at the dispatch — the engine's two observation channels (walker authority
/// C1, event-quiet witness C2, the `forced` bit) determine the verdict at the floor, so the burst
/// carries no per-sample fold state.
///
/// **Post-fire** (`Awaiting | Rebasing | Settling`): the actuator gate, then the *structural mirror*
/// of the pre-fire loop — `Settling ⇄ Rebasing` is `Batching ⇄ Verifying`, bounded by its own
/// [`CeilingState`] lifecycle (pre-fire's `(burst_deadline, forced)` analogue, collapsed into a sum),
/// over the *post-command* tree. The same fold floor ([`quiescence_verdict`]) computes the post-fire
/// verdict from the rebase response's `(authority, forced)` pair — `forced` projected from
/// [`CeilingState::Reached`] at the `profile_probe_gate` read — and no prior sample carries across
/// the fire. The pre-fire fields that encode a fire decision do not cross the boundary — the typed
/// [`PreFireBurst::into_post_fire`] move drops them, and the `BurstDeadline` timer becomes
/// structurally irrelevant ([`PostFireBurst::timer_token`] folds it to `None` for post-fire phases,
/// so the engine's stale-drain lazily collects the heap entry). Its one fresh accumulator is the
/// post-fire `dirty`, which `absorb_event_into_fire_tail` feeds; it is not a proof-obligation source
/// (the `WholeSubtree` walk observes everything regardless), only the fire-tail residual restart
/// seed, reset at every `Rebasing` re-entry so a `Stable` terminal restarts only on the genuine
/// final-window race.
#[derive(Debug)]
pub enum ActiveBurst {
    PreFire(PreFireBurst),
    PostFire(PostFireBurst),
}

/// Event provenance accumulated across a burst's pre-fire life (and, for the post-fire fire-tail,
/// the residual restart seed).
///
/// Key = the live engine slot the event named. Value = that slot's path, `Arc::clone`d at ingest
/// from the already-resolved live `&Resource` (the `watch_demand > 0` gate proved the slot live).
/// Where an event landed is a *historical fact* — immutable from the instant of ingest and immune
/// to the slot later being reaped (delete-recreate at the same path). A reaped key never invalidates
/// its captured path.
///
/// The Standard pre-fire proof obligation derives from the **values**, never the keys:
/// [`Self::chains`] is the dirty root→leaf chains the walker must freshly observe, and
/// [`Self::lca_path`] is their component-wise lowest common ancestor — the tightest directory the
/// probe can root at without excluding a chain. Sourcing both from the captured paths is what makes
/// an empty `Chains` over a fully reaped-id set unconstructable: liveness never filters the
/// projection.
///
/// The map is keyed by the slot, not reduced to a bare path set, for two reasons: per-slot
/// **last-writer-wins** dedup (a slot firing N events contributes one entry, not N — see
/// [`Self::note`]), and retaining the live-slot id as the cheap basis for any future caller needing
/// *current* liveness rather than history (today none on the Standard pre-fire path — the projection
/// reads only the values). No public setter — the accumulator edges are [`Self::note`] (one event)
/// and [`Self::absorb`] (wholesale union, the standing-obligation park/drain merge).
#[derive(Debug, Default)]
pub struct DirtyProvenance(BTreeMap<ResourceId, Arc<Path>>);

impl DirtyProvenance {
    /// An empty accumulator. `const` for the `burst.rs` constructors and the typed post-fire move.
    #[must_use]
    pub const fn new() -> Self {
        Self(BTreeMap::new())
    }

    /// Record that an `FsEvent` named `id` at `path`. The single-event accumulator edge. `path` is
    /// an `Arc::clone` of the live `&Resource`'s materialised path captured at the ingest site —
    /// total by construction (the `watch_demand > 0` gate proved the slot live), so no fallible
    /// `path_of`, no `Option`. Last-writer -wins per id; ids are stable, so a repeat event for one
    /// slot re-stores the identical path.
    pub fn note(&mut self, id: ResourceId, path: Arc<Path>) {
        self.0.insert(id, path);
    }

    /// Union `other`'s captured events into this accumulator — the wholesale merge edge for the
    /// standing-obligation lifecycle (consecutive parks union onto the parked set; a burst
    /// constructor unions the drained set into the newborn burst's `dirty`). Per-id last-writer-wins
    /// with `other` as the later writer, the same dedup [`Self::note`] applies per event: ids are
    /// stable, so a duplicate id re-stores the identical path and merge order is immaterial today.
    /// Callers still merge older-evidence-first so the liveliest writer lands last if that contract
    /// ever loosens.
    pub fn absorb(&mut self, other: Self) {
        self.0.extend(other.0);
    }

    /// No event recorded yet. The Seed first-fire witness (`seed_owes_first_fire`) and the fire-tail
    /// residual restart gate read this; a Standard pre-fire burst is non-empty by construction (its
    /// constructor notes the trigger).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Drop every recorded event. Crate-private — the asymmetric clear is the post-fire side's
    /// privilege and is owned by the typed edge-method [`PostFireBurst::reset_residual`]; the `pub`
    /// mutator surface on [`Self`] ([`Self::note`], [`Self::is_empty`], [`Self::chains`],
    /// [`Self::lca_path`]) is symmetric across pre-fire and post-fire and stays shared.
    pub(crate) fn clear(&mut self) {
        self.0.clear();
    }

    /// The dirty root→leaf chains for [`crate::ProofObligation::Chains`]: every captured path,
    /// `BTreeSet`-ordered for deterministic replay. Every captured path is at-or-under the burst's
    /// probe target by construction (the target is a directory on the way to [`Self::lca_path`], an
    /// ancestor-or-equal of every value), so no "intersect with the target subtree" filter is needed:
    /// it would be a tautology. Never empty for a Standard pre-fire burst.
    #[must_use]
    pub fn chains(&self) -> BTreeSet<Arc<Path>> {
        self.0.values().map(Arc::clone).collect()
    }

    /// The component-wise lowest common ancestor of every captured path — the tightest directory
    /// the walker can root at without excluding a chain. `None` iff empty.
    ///
    /// Component-wise (not byte-prefix) is load-bearing: `/a` must not match `/ab`. Sound because
    /// v1 forbids symlinks / cross-filesystem, so a shared component prefix is genuine Tree ancestry.
    /// A lone captured path (the dominant single-file-edit case) returns itself with no allocation;
    /// the engine roots the walk at the deepest directory its snapshot lists on the way to the
    /// result.
    #[must_use]
    pub fn lca_path(&self) -> Option<Arc<Path>> {
        let mut values = self.0.values();
        let first = values.next()?;
        let mut lca: &Path = first;
        for p in values {
            lca = common_prefix(lca, p);
        }
        if lca == first.as_ref() { Some(Arc::clone(first)) } else { Some(Arc::from(lca)) }
    }
}

/// Longest shared **component** prefix of two paths, borrowed from `a`. Walks `Path::components` in
/// lockstep, then strips `a`'s trailing components past the divergence via `Path::parent` (each step
/// a sub-slice of `a`, so the result keeps `a`'s lifetime). Component -wise, so `/a` is never a
/// prefix of `/ab`. Both inputs are absolute (materialised from the root chain) and share at least
/// the root, so the result is never empty.
fn common_prefix<'a>(a: &'a Path, b: &Path) -> &'a Path {
    let shared = a.components().zip(b.components()).take_while(|(x, y)| x == y).count();
    let total = a.components().count();
    let mut prefix = a;
    for _ in shared..total {
        prefix = prefix.parent().unwrap_or(prefix);
    }
    prefix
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
/// silent quiescence regression. Mirrors [`DirtyProvenance`]'s `pub(crate)`-clear seal.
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
/// Fields are split across three roles:
/// - **Burst-scoped invariants** (`intent`, `forced`, `burst_deadline`): survive every pre-fire phase
///   transition.
/// - **Pre-fire event state** (`dirty`, `last_event_time`): populated by `event_drives_batching` on
///   every `FsEvent`, for both intents (both burst constructors are Batching-first). `dirty`'s
///   captured paths are the obligation + scope basis re-projected at each `transition_to_verifying`
///   for a Standard burst, and live-but-inert for a Seed (anchor target + `WholeSubtree`);
///   `last_event_time` is the settle deadline's source of truth for both.
/// - **Phase-resident facts** ([`PreFirePhase::Verifying`]'s `target`): the probe's resource target
///   lives on the variant's payload, so it exists exactly when a probe does. No placeholder field
///   carries across `Batching` / `Draining` where no probe is in flight.
///
/// `dirty` is preserved across the burst's pre-fire lifetime because the obligation + scope are
/// re-projected from it at every reconfirm (`Draining → Verifying`) — the *projection* mutates, the
/// captured -path *basis* doesn't.
///
/// Quiescence is folded at the dispatch by [`quiescence_verdict`] — a pure projection of
/// `ProofAuthority` (the walker certificate) and the burst's `forced` flag (the bounded
/// ceiling-bypass). Any per-burst inputs the fold consumes home on this struct, so they survive the
/// in-place phase swaps of the pre-fire lifetime; struct-local fields can't leak across the typed
/// move to [`PostFireBurst`] at the fire boundary.
///
/// `last_event_time` is the source of truth for the settle deadline: the settle timer is scheduled
/// once on Batching entry and reschedules on expiry only when `last_event_time` has advanced since.
/// Event arrivals while already in Batching update this field but do **not** re-insert a fresh heap
/// entry — heap inserts are bounded to one per `last_event_time + settle` boundary, regardless of
/// event density. Seeded `Some(burst-start)` by *both* burst constructors (both are Batching-first);
/// the `Option` survives only because `on_settle_expired` reads it defensively and folds a `None`
/// straight to the `Verifying` transition.
#[derive(Debug)]
pub struct PreFireBurst {
    pub burst_deadline: TimerId,
    pub phase: PreFirePhase,
    pub intent: BurstIntent,
    pub forced: bool,
    /// Event provenance — every `FsEvent` that drove (or is driving) this burst, captured `(slot,
    /// path)` at ingest. Constructed with the trigger by *both* `start_standard_burst` (always —
    /// its trigger is mandatory) and `start_seed_burst` (iff the Seed has a triggering `FsEvent`;
    /// empty otherwise), then `event_drives_batching` notes each later FsEvent during the pre-fire
    /// phases (`Batching | Verifying | Draining`), for *both* intents.
    ///
    /// **Two intent-specific consumers.**
    /// - *Standard* projects the captured **paths** to the `ProofObligation::Chains` and their
    ///   component-LCA (resolved to a live id by `pre_fire_target`) to the probe target — both immune
    ///   to slot reaping because they read history, not current liveness.
    /// - *Seed* targets the anchor and carries `ProofObligation::WholeSubtree` unconditionally, so
    ///   this is **not** its probe-target / obligation source; instead its *non-emptiness is the
    ///   first-fire witness*. A fresh, never-fired Seed fires its `SubtreeRoot` Subs iff it observed
    ///   activity (`!dirty.is_empty()`, the engine's `seed_owes_first_fire` gate); empty ⇔ no
    ///   activity ⇔ restart-safe silent pin (a daemon restart over a static tree must not re-fire —
    ///   Specter persists no baseline, so every restart is a fresh Seed). A recovery Seed
    ///   (`any_fired`) ignores this and uses the drift oracle instead.
    pub dirty: DirtyProvenance,
    /// Wall-clock instant of the most recent `FsEvent` that drove this burst. The **source of truth**
    /// for the Batching settle deadline: the live settle timer's heap entry pins to a fixed deadline
    /// (`burst-start + settle`, or `prior_last_event + settle` after a reschedule), but the deadline
    /// the burst is *waiting for* is `last_event_time + settle`. The on-expiry reschedule check
    /// reconciles the two — if `now − last_event_time < settle` the expiry handler reschedules a
    /// fresh entry at `last_event_time + settle` and stays in Batching; otherwise it transitions to
    /// Verifying.
    ///
    /// **Three construction states.** `Option<Instant>` is genuinely 2D — `None` is a first-class
    /// burst-start shape on the cold path, not a defensive fallback only `on_settle_expired` reads:
    ///
    /// - `Some(now)` from `start_standard_burst` — the burst-start `FsEvent` is the first event and
    ///   seeds the field.
    /// - `Some(now)` from `start_seed_burst(Some(trigger))` — a triggering `FsEvent` drove the
    ///   re-Seed (the `drive_burst` Idle+!baseline path). `seed_owes_first_fire` reads the non-empty
    ///   `dirty` as the activity witness; the burst-start instant seeds the settle deadline exactly
    ///   as Standard.
    /// - `None` from `start_seed_burst(None)` — cold attach. No driving event drove this burst; no
    ///   `Batching` phase exists at construction (the cold path is Verifying-at-construction), so
    ///   there is no settle deadline to source. An `FsEvent` arriving during the cold walk routes
    ///   through `event_drives_batching`, which Cancels the verify slot, writes `last_event_time =
    ///   Some(now)`, schedules a fresh settle_timer, and re-enters `Batching` — the field becomes
    ///   meaningful exactly when a deadline exists to source.
    ///
    /// **Updaters.**
    /// - `event_drives_batching` on every event (`Some(now)`).
    /// - `retry_drives_batching` **pins to `Some(now)`** — the verify just responded, and pinning
    ///   the timestamp removes the `Instant` monotonicity dependency from the reschedule correctness
    ///   argument.
    /// - **Preserved** across `transition_to_verifying` (the reconfirm path) and
    ///   `transition_to_draining` — phase swaps without semantic resets.
    pub last_event_time: Option<Instant>,
    /// Consecutive *motion-observing* [`QuiescenceVerdict::Retry`] re-entries (hash-channel
    /// disagreement, `observed_motion: true`) with no intervening driving event. Born `0`;
    /// `retry_drives_batching` increments only when the Retry observed motion — a transient walker
    /// refusal or probe failure observed *nothing* and holds the streak — and `event_drives_batching`
    /// zeroes on every driving `FsEvent` (a delivered in-mask event explains the observed motion
    /// and breaks the streak). A surviving streak therefore witnesses event-*silent* windows that
    /// each *hashed differently*: the disagreement-denominated count the hint floor was calibrated
    /// against. Read once, at the forced-ceiling terminal with the disagreement bit set: a streak
    /// at-or-above the engine's hint floor upgrades the generic despite-change diagnostic to
    /// [`crate::Diagnostic::ChangeOutsideEventMask`] (the proof object is moving via change classes
    /// outside the Profile's `events` mask). Dropped by omission at [`Self::into_post_fire`]: the
    /// rebase loop counts its own windows over the post-command tree
    /// ([`PostFireBurst::retry_streak`]).
    pub retry_streak: u32,
    /// Pre-fire N=2 sample carrier — see [`CertifiedSample`] for the sealed single-writer contract.
    /// Engaged (read at the verdict floor) only when the burst owes quiescence proof (Standard,
    /// triggered Seed, post-recovery Seed) AND [`crate::Profile::events_witness_quiescence`] is
    /// `false`; otherwise born fresh and never advanced — the fold consumes
    /// [`QuiescenceWitness::EventsReliable`] instead. Dropped by omission at
    /// [`Self::into_post_fire`]: the post-fire side opens its own
    /// [`PostFireBurst::last_certified_hash`] sequence over the post-command tree.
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
/// `Batching` carries its own correlation token (`settle_timer: TimerId`) because timer correlation
/// is per-Burst and has no peer slot to live on. `Verifying` carries a [`ProbeSlot`] and the probe's
/// resource target: the pre-fire stability probe's liveness, identity, *and* scope all live on the
/// phase, so a verify in flight without a correlation or without a target is unconstructable and I5
/// ("at most one outstanding probe") is a representability property of the single slot. `Draining`
/// carries no correlation token of its own: its exit is driven by a fresh query over the live tree
/// ([`crate::ProfileState::in_active_standard_burst`]), swept at every `finish_burst_to_idle` — no
/// per-phase token, no cached counter.
#[derive(Debug)]
pub enum PreFirePhase {
    /// Activity-gap detection. `settle_timer` is the armed debounce timer; an `FsEvent` reschedules
    /// it (`event_drives_batching`), timer expiry advances to `Verifying`
    /// (`transition_to_verifying`).
    Batching { settle_timer: TimerId },
    /// Pre-fire stability probe.
    ///
    /// `slot` is armed with the correlation the response must echo while the probe is in flight; it
    /// is empty only for the transient post-Cancel window before the burst re-arms `Batching`
    /// (`event_drives_batching`). Consuming the response disarms the slot exactly once — the
    /// structural consume-once guarantee.
    ///
    /// `target` is the resource id the probe was scoped to, computed at construction by
    /// `pre_fire_target` and immutable for the variant's lifetime. For events-complete Standard
    /// bursts ([`crate::Profile::event_chains_prove_quiescence`]): the deepest directory on the way
    /// to the component-LCA of `dirty`'s captured paths that the Profile's `current` lists. For Seed
    /// bursts (triggered or cold-walk) and events-incomplete Standard bursts: the Profile's anchor.
    /// The Verifying response reads this for the post-fire snapshot-commit target.
    ///
    /// Constructing the variant *requires* both fields, so a verify phase without a correlation or
    /// without a target cannot exist:
    ///
    /// ```compile_fail
    /// use specter_core::{PreFirePhase, ProbeSlot};
    /// // Missing `target` — the struct literal is incomplete.
    /// let _ = PreFirePhase::Verifying { slot: ProbeSlot::empty() };
    /// ```
    ///
    /// ```
    /// use specter_core::{PreFirePhase, ProbeSlot, ResourceId};
    /// let _ = PreFirePhase::Verifying {
    ///     slot: ProbeSlot::empty(),
    ///     target: ResourceId::default(),
    /// };
    /// ```
    Verifying { slot: ProbeSlot, target: ResourceId },
    /// Self-stable; descendants pending. The stable snapshot lives on `Profile.current` —
    /// `fire_or_seal` commits `current` to the stable response immediately before classification,
    /// so the tree-reconcile / Watch side keeps a faithful baseline. The reconfirm probe (Draining
    /// → Verifying, fired by the `finish_burst_to_idle` sweep once no covered descendant is still
    /// in an Active Standard burst) folds its verdict through [`quiescence_verdict`] over the fresh
    /// `(authority, forced)` pair — never against `Profile.current` — so the verdict does not depend
    /// on the splice-mutated snapshot. Holding a duplicate `TreeSnapshot` on the variant would only
    /// invite drift between the two references.
    Draining,
}

/// Post-fire lifecycle — the structural mirror of [`PreFireBurst`].
///
/// Post-fire runs its own quiescence loop over the *post-command* tree, so it mirrors the pre-fire
/// shape: a loop bound ([`CeilingState`], the post-fire analogue of pre-fire's `burst_deadline` +
/// `forced` pair) and a `last_event_time` (mirror of the pre-fire field of the same name), captured
/// by `absorb_event_into_fire_tail` on every absorbed FsEvent. The pre-fire fields that encode a
/// *fire decision* do not cross the boundary, dropped by leaving them out of
/// [`PreFireBurst::into_post_fire`]:
/// - `forced`: the pre-fire `forced` bit decided the pre-burst fire over the pre-command tree; the
///   post-fire ceiling latch ([`CeilingState::Reached`]) is a disjoint decision over the post-command
///   tree. The two decisions don't carry across, and the post-fire side opens a fresh
///   [`CeilingState::NotStarted`].
/// - No `burst_deadline`: the pre-fire ceiling; the post-fire one is carried by
///   [`CeilingState::Armed`]. The stale pre-fire timer lazy-drops via
///   [`PostFireBurst::timer_token`]'s `Settle | BurstDeadline` arm.
/// - No probe target on the post-fire side: Rebasing always targets the Profile's anchor (the variant
///   carries the `ProbeSlot` only).
///
/// The pre-fire `dirty` (the captured-path basis) also does not cross; the post-fire
/// `final_window_residual` is a *distinct, freshly-empty* provenance accumulator, not the pre-fire
/// one carried over. `last_event_time` likewise opens fresh (`None`) — the absorb tail reckons from
/// its own first absorbed event.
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
    /// Rebasing | Settling`), captured `(slot, path)` by `absorb_event_into_fire_tail` in
    /// `drive_burst`'s post-fire arm. Single-purpose: when the rebase loop terminates `Stable(_)` —
    /// natural or ceiling-forced; both run the identical final-round-trip race window — on a
    /// `ReturnToIdle` burst with a non-empty residual, restart a fresh debounced Standard burst
    /// seeded from it (`into_pre_fire_residual` moves the whole provenance, so the restarted burst's
    /// first verify has its captured paths intact). The non-committing terminals (`Abandon`, a
    /// ceiling-forced transient probe failure) park it into [`crate::Profile::park_burst_evidence`]'s
    /// standing obligation instead, for the next burst to re-prove. A zombie (`Reap`) burst or an
    /// empty residual drops it at `finish_burst_to_idle`. The restarted burst's settle window reckons
    /// from the rebase-response instant, not the absorbed events', a bounded ≤ one-`settle` extra
    /// re-fire latency.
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
    pub final_window_residual: DirtyProvenance,
    /// Wall-clock instant of the most recent `FsEvent` absorbed into this post-fire burst by
    /// `absorb_event_into_fire_tail` (or the `Rebasing → Settling` transition instant via
    /// `transition_to_settling` — the HashChannel spacing window's deadline source of truth). The
    /// post-fire mirror of [`PreFireBurst::last_event_time`]; born `None` (the absorb tail reckons
    /// from its own first absorbed event, not from the fire instant).
    ///
    /// **Writers** (cat-a, both `engine/burst.rs`):
    /// - `absorb_event_into_fire_tail` — on every absorbed event, exactly mirroring
    ///   `event_drives_batching`'s pre-fire write.
    /// - `transition_to_settling` — at the sole Settling entry (`Rebasing → Settling` undischarged
    ///   loop-back), pinning `Some(now)` so the spacing window's quiet-check is anchored on the
    ///   transition instant rather than a stale absorb instant.
    ///
    /// **Reader.** `handle_post_fire_settle_expired` consumes the timestamp to decide reschedule vs
    /// transition, mirroring `on_settle_expired`'s pre-fire fork.
    pub last_event_time: Option<Instant>,
    /// Consecutive *motion-observing* rebase-loop [`QuiescenceVerdict::Retry`] re-entries
    /// (hash-channel disagreement, `observed_motion: true`) with no intervening absorbed event —
    /// the post-fire mirror of [`PreFireBurst::retry_streak`], counting this loop's own windows over
    /// the post-command tree. Born `0`; `transition_to_settling` increments only when the Retry
    /// observed motion (a transient refusal or probe failure holds the streak),
    /// `absorb_event_into_fire_tail` zeroes on every absorbed `FsEvent`. Read once, at the
    /// `RebaseCeiling` forced terminal with the disagreement bit set, for the same
    /// [`crate::Diagnostic::ChangeOutsideEventMask`] upgrade. Dropped by omission at
    /// [`Self::into_pre_fire_residual`].
    pub retry_streak: u32,
    /// The rebase-loop ceiling lifecycle — the post-fire mirror of [`PreFireBurst::forced`] + the
    /// pre-fire `burst_deadline` pair, collapsed into a single sum type. See [`CeilingState`] for
    /// the three valid states and the algorithmic-edge writers.
    ///
    /// Folded into [`quiescence_verdict`] at the dispatch as `forced = matches!(self.ceiling,
    /// CeilingState::Reached)`. The fold is the only response-path consumer; the
    /// [`Self::timer_token`] projection for [`TimerKind::RebaseCeiling`] reads the
    /// [`CeilingState::Armed`] payload.
    pub ceiling: CeilingState,
    /// Post-fire N=2 sample carrier — see [`CertifiedSample`] — for the rebase loop's `WholeSubtree`
    /// samples. A rebase commits a new baseline and can never commit a mid-write state, so the
    /// post-fire loop always owes quiescence proof: [`crate::Profile::events_witness_quiescence`]
    /// `== false` is the *sole* engagement gate (for events-reliable Profiles the field is born fresh
    /// and never advanced; the fold consumes [`QuiescenceWitness::EventsReliable`] instead). Dropped
    /// by omission at [`Self::into_pre_fire_residual`] — the restarted pre-fire burst opens its own
    /// sequence over the post-rebase tree.
    pub(crate) last_certified_hash: CertifiedSample,
}

/// Post-fire phase discriminator — the structural mirror of [`PreFirePhase`].
///
/// `Awaiting` has no pre-fire peer (the actuator gate); `Settling ⇄ Rebasing` is the post-fire
/// `Batching ⇄ Verifying` loop, bounded by [`PostFireBurst::ceiling`].
///
/// `Awaiting { run, gate_deadline }`: the fire's Effects are out, and each completion its [`Run`]
/// holds counts down; the last advances to `Rebasing` (or, when the burst carries
/// [`crate::BurstFinish::Reap`], finishes the burst). `gate_deadline` is the recovery timer for an
/// actuator that never reports completion: its expiry forces the burst into `Rebasing`, or a zombie
/// burst straight into [`crate::ProfileState::Idle`] via reap.
///
/// `Rebasing` carries a [`ProbeSlot`]: the post-fire baseline-capture probe's liveness *and* identity
/// live on the phase, so a rebase in flight without its correlation is unconstructable. The rebase
/// response folds through [`quiescence_verdict`]; a [`QuiescenceVerdict::Stable`] verdict rebases
/// `baseline := current` and finishes (or restarts on a non-empty residual), a
/// [`QuiescenceVerdict::Retry`] verdict loops back through `Settling`.
///
/// `Settling { settle_timer }`: settle-sized spacing wait between rebase samples — the `Rebasing ⇄
/// Settling` retry loop, entered only on a [`QuiescenceVerdict::Retry`]. The post-fire mirror of
/// [`PreFirePhase::Batching`] in its retry-spacing role (the natural rebase entry is probe-first,
/// so `Settling` debounces only the retry loop, not the command's own event tail). No [`ProbeSlot`]:
/// no probe is in flight during the spacing window (the slot lives on `Rebasing`), only the settle
/// timer. `absorb_event_into_fire_tail` updates [`PostFireBurst::last_event_time`] on every absorbed
/// `FsEvent`; `handle_post_fire_settle_expired` reads the same field on expiry and either reschedules
/// (events arrived since the timer was scheduled) or transitions to `Rebasing`. `settle_timer` is
/// the phase's correlation token, exactly as `Batching`'s is.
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
    /// entered only on a [`QuiescenceVerdict::Retry`]) — the post-fire mirror of
    /// [`PreFirePhase::Batching`] in its retry-spacing role. `settle_timer` is the live settle
    /// deadline; absorbed `FsEvent`s update [`PostFireBurst::last_event_time`], and on expiry
    /// `handle_post_fire_settle_expired` reschedules if events arrived since, otherwise drives
    /// `Settling → Rebasing` for the next sample. No [`ProbeSlot`]: a stray `EffectComplete` / probe
    /// response here is a late, untracked arrival (folded to the same routing as `Rebasing`).
    Settling {
        settle_timer: TimerId,
    },
}

/// The rebase-loop ceiling lifecycle — three valid states.
///
/// The `(Armed + Reached)` pair the prior two-field shape (`forced: bool` + `rebase_ceiling:
/// Option<TimerId>`) flagged as algorithmically unreachable is now unrepresentable.
///
/// The post-fire analogue of pre-fire's `(burst_deadline: TimerId, forced: bool)` pair: a single
/// in-life timer reference held while the ceiling is armed, then a terminal latch the next probe
/// response folds through [`quiescence_verdict`] over `(authority, forced = true)`.
///
/// **Two writers, one edge each.** Both cat-a in `engine/burst.rs`:
/// - `Engine::arm_rebase_loop_ceiling` — [`Self::NotStarted`] → [`Self::Armed`] at the natural
///   `Awaiting → Rebasing` entry. Single caller: `on_effect_complete::LastReached + ReturnToIdle`.
/// - `Engine::force_pending_post_fire` — [`Self::Armed`] → [`Self::Reached`] (natural ceiling expiry;
///   the prior timer reference is dropped at the same write) or [`Self::NotStarted`] →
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
    /// Ceiling fired (`handle_rebase_ceiling`'s `force_pending_post_fire` call, from [`Self::Armed`])
    /// OR gate-deadline-recovery latched the ceiling without arming a timer (`handle_gate_deadline`'s
    /// non-zombie arm, from [`Self::NotStarted`]). Both routes land here; the next probe response
    /// folds through [`quiescence_verdict`] over `(authority, forced = true)`.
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

/// The quiescence-proof channel that applies to one certified probe response.
///
/// Parallel to [`ProofAuthority`] (which proves *accuracy* of the snapshot): the witness encodes
/// *which* of the two safety channels discharges quiescence at the verdict floor.
///
/// - [`Self::EventsReliable`] — settle-window silence alone discharges quiescence; the hash channel
///   is bypassed structurally (no carrier read, no comparison). This variant deliberately *doubles*
///   over two epistemically distinct situations that fold identically, so no dispatch consumer
///   distinguishes them — collapsing them is the over-discrimination axiom in force, not an
///   oversight:
///   - the Profile's `events_union` covers in-place writes (see
///     [`crate::Profile::events_witness_quiescence`]), so the stream is a sufficient witness and
///     silence *proves* quiescence; or
///   - the burst's consequence owes no quiescence proof at all (cold-Seed `SilentPin`) — nothing to
///     prove, so any witness trivially suffices.
/// - [`Self::HashChannel`] — events-incomplete fire-bearing burst. Quiescence requires two
///   consecutive Authoritative samples to agree on `leaf_hash` / `dir_hash`. `prior` is the
///   burst-resident carrier read (`None` on first sample); `response` is the current observation's
///   hash. Equality `Some(prior) == response` is the stability witness; disagreement (including
///   `prior = None`) routes the verdict to [`QuiescenceVerdict::Retry`].
///
/// Constructed at the verdict choke (`certify_probe_response`); consumed by [`quiescence_verdict`].
/// The two paths are explicit at the call site — `Option<HashChannel>`-like alternatives would elide
/// the meaning behind anonymous wrapping.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum QuiescenceWitness {
    /// Settle-window silence is sufficient — no hash channel engaged. Doubles as "no proof owed"
    /// (cold-Seed `SilentPin`) and "stream is a sufficient witness"; both meanings fold identically.
    EventsReliable,
    /// Hash-equality channel: `Stable` iff `prior == Some(response)`.
    HashChannel { prior: Option<u128>, response: u128 },
}

impl QuiescenceWitness {
    /// True iff the channel was active AND observed concrete sample-to-sample motion: `prior =
    /// Some(p)` with `p != response`. `EventsReliable` and the first-sample `prior = None` both
    /// answer `false` — there is no observed disagreement, only the absence of confirmation.
    ///
    /// The one witness test behind both motion-shaped verdict bits, so they cannot drift apart:
    /// [`StableReason::Forced`]'s `hash_channel_disagreed` (the forced-ceiling diagnostic selector)
    /// and [`QuiescenceVerdict::Retry`]'s `observed_motion` (the streak-counting fork).
    const fn observed_disagreement(self) -> bool {
        matches!(
            self,
            Self::HashChannel { prior: Some(p), response } if p != response,
        )
    }
}

/// The fire-path arm of [`QuiescenceVerdict::Stable`] — natural fire vs. bounded-ceiling fallback.
///
/// Pulled out as a sub-enum (not two `bool`s on `Stable`) so the impossible state `(forced=false,
/// hash_channel_disagreed=true)` is unrepresentable at the type level — that combination produces
/// [`QuiescenceVerdict::Retry`] at the fold, never a `Stable`.
///
/// - [`Self::Natural`] — settle-window silence held (the [`QuiescenceWitness::EventsReliable`] path)
///   OR the hash channel agreed on its current sample (`prior == Some(response)`). No ceiling
///   diagnostic owed.
/// - [`Self::Forced`] — `BurstDeadline` / `RebaseCeiling` fallback fired. Fire / rebase anyway
///   against the freshest observation. The dispatch maps `hash_channel_disagreed` to a diagnostic
///   asymmetrically: post-fire always emits a forced-ceiling diagnostic — the generic
///   [`crate::Diagnostic::RebaseCeilingForced`] carrying the bit as `observed_change` (loud on both
///   — no `Effect` records the forced fallback downstream); pre-fire diagnoses only on `true` and
///   stays silent on `false` because `forced` already propagates onto `Effect.forced`. On either
///   side, a `true` bit at the tail of a persistent event-silent retry streak (the burst's
///   `retry_streak` at-or-above the engine's hint floor) upgrades the generic diagnostic to
///   [`crate::Diagnostic::ChangeOutsideEventMask`].
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum StableReason {
    /// Settle witness held — natural fire/pin/rebase path. No ceiling diagnostic owed.
    Natural,
    /// Bounded `max_settle` / `RebaseCeiling` fallback. Fire / rebase against the freshest
    /// observation; `hash_channel_disagreed` selects the diagnostic at the dispatch.
    Forced { hash_channel_disagreed: bool },
}

/// Verdict of one certified probe response: [`quiescence_verdict`]'s projection of `(ProofAuthority
/// × forced × QuiescenceWitness)`, and built nowhere else.
///
/// - [`Self::Stable`] — the walk read what it had cause to read, and quiescence is proven or the
///   ceiling forced it.
/// - [`Self::Retry`] — not yet, and nothing commits: the hash channel saw the tree move, or the walk
///   could not read a directory it had cause to read and the ceiling has not fired.
/// - [`Self::Abandon`] — the ceiling fired and the walk still could not read a directory it had cause
///   to read. Nothing commits: an unread region must never become the dedup / Seed baseline.
///
/// **Over-discrimination axiom.** Every variant and every field has a dispatch consumer that tells
/// it from its siblings; one with none collapses into the next-coarser variant. So `Retry` subsumes
/// the unstable case and names no directory — only `Abandon`'s is read — and `observed_motion` earns
/// its place because a dispatch counts the mask-blindspot streak on it.
#[derive(Debug, Clone, Eq, PartialEq)]
pub enum QuiescenceVerdict {
    /// Fire / pin / rebase against the freshest observation; [`StableReason`] says whether the
    /// ceiling forced it.
    Stable(StableReason),
    /// Sample again after another settle window. `observed_motion` is `true` only on a concrete
    /// channel disagreement (`prior = Some(p)`, `p != response`): a walk that could not read, and a
    /// first sample, observed none.
    Retry { observed_motion: bool },
    /// `first_unread` is the first directory, in path order, the walk had cause to read and could
    /// not.
    Abandon { first_unread: Arc<Path> },
}

/// Fold the verdict-floor inputs into a [`QuiescenceVerdict`]. Total and pure.
///
/// A walk that could not read what it had cause to blocks the verdict whatever the witness says: it
/// retries until the ceiling, then abandons. Otherwise the ceiling forces `Stable`, and before it
/// the witness decides. One witness test (`QuiescenceWitness::observed_disagreement`) sets both
/// motion bits, so `Forced`'s `hash_channel_disagreed` and `Retry`'s `observed_motion` cannot drift
/// apart.
#[must_use]
pub fn quiescence_verdict(
    authority: ProofAuthority, forced: bool, witness: QuiescenceWitness,
) -> QuiescenceVerdict {
    match authority {
        ProofAuthority::Undischarged { denied } if forced => {
            QuiescenceVerdict::Abandon { first_unread: Arc::clone(denied.first()) }
        }
        // The walk observed nothing, so the streak holds.
        ProofAuthority::Undischarged { .. } => QuiescenceVerdict::Retry { observed_motion: false },
        ProofAuthority::Authoritative if forced => {
            // Ceiling bypass: fire / rebase against freshest observation. The diagnostic-selection
            // bit is the shared witness test — see `QuiescenceWitness::observed_disagreement`.
            QuiescenceVerdict::Stable(StableReason::Forced {
                hash_channel_disagreed: witness.observed_disagreement(),
            })
        }
        ProofAuthority::Authoritative => match witness {
            QuiescenceWitness::EventsReliable => QuiescenceVerdict::Stable(StableReason::Natural),
            QuiescenceWitness::HashChannel { prior: Some(p), response } if p == response => {
                QuiescenceVerdict::Stable(StableReason::Natural)
            }
            // The unforced twin of the Forced arm's bit, computed by the same shared test: a concrete
            // `Some(prior) != response` is observed motion; the first-sample `None` is absence of
            // confirmation (the agree case was consumed by the arm above).
            w @ QuiescenceWitness::HashChannel { .. } => {
                QuiescenceVerdict::Retry { observed_motion: w.observed_disagreement() }
            }
        },
    }
}

impl PreFireBurst {
    /// The `TimerId` armed on this burst for `kind`, or `None` if the pre-fire shape doesn't carry
    /// a slot for `kind`.
    ///
    /// Pre-fire owns:
    /// - [`TimerKind::Settle`] — lives on [`PreFirePhase::Batching`] only; the field is absent in
    ///   `Verifying`/`Draining` and the arm returns `None`.
    /// - [`TimerKind::BurstDeadline`] — non-Optional on [`PreFireBurst`]; always
    ///   `Some(self.burst_deadline)`.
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
                PreFirePhase::Batching { settle_timer } => Some(*settle_timer),
                PreFirePhase::Verifying { .. } | PreFirePhase::Draining => None,
            },
            TimerKind::BurstDeadline => Some(self.burst_deadline),
            TimerKind::AwaitGateDeadline | TimerKind::PostFireSettle | TimerKind::RebaseCeiling => {
                None
            }
        }
    }

    /// Construct a pre-fire burst — the single construction seam.
    ///
    /// Born fresh, always: `forced` is `false` (the force-fire flag flips in-life only on
    /// `BurstDeadline` expiry, via the engine's cat-a `force_pending`), `last_certified_hash` opens
    /// `CertifiedSample::fresh` (sole in-life writer: the cat-(b)
    /// [`Self::advance_certified_sample`]), and `retry_streak` opens `0` (cat-a writers only:
    /// `retry_drives_batching` increments, `event_drives_batching` zeroes). Those invariant-bearing
    /// fields take no parameter precisely because *no* construction path may seed them — the
    /// no-bypass discipline applied to construction, mirroring [`PostFireBurst::new`].
    ///
    /// `fold_latched` *is* a parameter — the operator's birth consult
    /// ([`crate::Profile::absorb_window_live`] at the burst's birth instant), a computed construction
    /// value like `intent`; its only in-life writer is the reverse-race retro-latch
    /// [`Self::latch_fold`].
    ///
    /// Production callers: the engine's `start_seed_burst` / `start_standard_burst`, and
    /// [`PostFireBurst::into_pre_fire_residual`] (the typed residual restart, which threads its own
    /// birth consult).
    #[must_use]
    pub const fn new(
        burst_deadline: TimerId, phase: PreFirePhase, intent: BurstIntent, dirty: DirtyProvenance,
        last_event_time: Option<Instant>, fold_latched: bool,
    ) -> Self {
        Self {
            burst_deadline,
            phase,
            intent,
            forced: false,
            dirty,
            last_event_time,
            retry_streak: 0,
            last_certified_hash: CertifiedSample::fresh(),
            fold_latched: FoldLatch::born(fold_latched),
        }
    }

    /// Advance the pre-fire N=2 sample carrier — the sole in-life mutator of
    /// `Self::last_certified_hash`. Records `hash` as the current Authoritative sample and returns
    /// the prior value (`None` on first sample). The returned prior threads through the cat-(b)
    /// cascade to the verdict choke as the [`QuiescenceWitness::HashChannel`] `prior` input.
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
    /// - `burst_deadline` — lazy-dropped by [`PostFireBurst::timer_token`]'s `None` arm once it
    ///   expires post-fire; the post-fire loop has its own ceiling.
    /// - `forced` — the pre-fire `forced` bit decided the pre-burst fire. The post-fire side opens
    ///   its own `forced: false`; the rebase-loop ceiling latch ([`PostFireBurst::ceiling`]) is a
    ///   disjoint decision over the post-command tree.
    /// - Pre-fire probe target — homed on [`PreFirePhase::Verifying`]'s payload, so it dies with
    ///   the pre-fire phase. Rebasing always targets the anchor.
    /// - `dirty` — pre-fire-only event state. Post-fire opens a *fresh, empty*
    ///   `final_window_residual` (the fire-tail residual), not the pre-fire captured-path provenance.
    /// - `last_event_time` — the pre-fire settle-deadline source. Post-fire opens its own
    ///   `last_event_time = None`; the absorb tail reckons from its own first absorbed event, not
    ///   the fire instant.
    /// - `last_certified_hash` — the pre-fire N=2 sample carrier. Post-fire opens its own
    ///   `PostFireBurst::last_certified_hash` `= None` for an independent rebase-loop sample sequence
    ///   over the post-command tree (a different tree than the one the pre-fire carrier sampled, so
    ///   cross-carrying a hash would be a category error).
    /// - `retry_streak` — counts pre-fire event-silent windows over the pre-command tree; the rebase
    ///   loop opens its own `0` for the same cross-tree reason as the sample carrier.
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
            DirtyProvenance::new(),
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
    /// mutations are the cat-a engine helpers (`arm_rebase_loop_ceiling`, `force_pending_post_fire`,
    /// `transition_to_settling`, `absorb_event_into_fire_tail` — each documented at its production
    /// writer) plus the cat-(b) carrier writer ([`crate::Profile::advance_certified_sample`]), the
    /// no-bypass discipline applied to construction.
    ///
    /// Sole production caller: [`PreFireBurst::into_post_fire`] (the typed fire move).
    #[must_use]
    pub const fn new(
        intent: BurstIntent, phase: PostFirePhase, final_window_residual: DirtyProvenance,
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

    /// Reset the fire-tail residual — the typed edge-method on the owner for the sole asymmetric
    /// clear of `DirtyProvenance::clear`. Cross-crate callers reach the operation only through this
    /// method; the underlying `clear` is `pub(crate)`, and [`PreFireBurst`] exposes no analogue, so
    /// the "drop a fire-bearing burst's captured paths" footgun is structurally unrepresentable on
    /// the pre-fire side.
    ///
    /// **Sole caller.** `Engine::transition_to_rebasing` at every `Rebasing` entry (the per-entry
    /// residual reset documented at the caller — under `WholeSubtree` the residual is only the
    /// final-window restart seed, so clearing per entry keeps a `Stable` terminal from spuriously
    /// restarting on every tree-touching command).
    pub fn reset_residual(&mut self) {
        self.final_window_residual.clear();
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
    /// `last_event_time` reckons from `now` — the rebase-response instant, not the absorbed events'
    /// (those timestamps are discarded at absorb). The restarted burst's settle window therefore
    /// carries a bounded ≤ one-`settle` extra re-fire latency in exchange for never losing the
    /// residual. The restart lands in `Batching`, so no probe is in flight; the next
    /// `transition_to_verifying` constructs a [`PreFirePhase::Verifying`] with a freshly computed
    /// target, exactly as in a fresh `start_standard_burst`. The post-fire `forced` ceiling latch,
    /// `rebase_ceiling` timer lifecycle, `last_certified_hash` N=2 sample carrier, and `retry_streak`
    /// window counter are dropped by omission — all four are post-fire-only and tied to the
    /// now-discarded post-fire sample sequence; the restarted pre-fire burst opens its own fresh
    /// `burst_deadline`, fresh `last_certified_hash: None`, and fresh `retry_streak: 0`, exactly as
    /// a fresh `start_standard_burst`.
    ///
    /// `fold_latched` is **threaded, not dropped** — it is a fresh birth consult (a construction
    /// param like `burst_deadline` / `settle_timer` / `now`), because the restart *is* the next
    /// pre-fire burst's birth. This is what lets an operator arm a window during post-fire and have
    /// it apply to the residual restart that carries the final-window-race events: the caller passes
    /// the live window's birth consult for the restart instant.
    ///
    /// `parked` is the caller's drained standing obligation
    /// ([`crate::Profile::take_standing_obligation`]) — every pre-fire burst birth begins from the
    /// drained set, this one included. It merges *under* the residual (older evidence first), so
    /// the residual's events — the liveliest writers — land last under [`DirtyProvenance::absorb`]'s
    /// per-id last-writer-wins. Parks pair with burst finishes, so in every current sequence the
    /// set is empty by the time a live post-fire burst restarts; draining it here regardless keeps
    /// the birth rule uniform across the three constructors, and a future park edge cannot strand
    /// evidence.
    ///
    /// Sole production caller: `restart_burst_from_fire_tail_residual` in `burst.rs`.
    #[must_use]
    pub fn into_pre_fire_residual(
        self, parked: DirtyProvenance, burst_deadline: TimerId, settle_timer: TimerId,
        now: Instant, fold_latched: bool,
    ) -> PreFireBurst {
        debug_assert!(
            !self.final_window_residual.is_empty(),
            "into_pre_fire_residual: empty residual — the restart has no \
             seed; the caller must gate on a non-empty fire-tail residual",
        );
        let mut dirty = parked;
        dirty.absorb(self.final_window_residual);
        PreFireBurst::new(
            burst_deadline,
            PreFirePhase::Batching { settle_timer },
            BurstIntent::Standard,
            dirty,
            Some(now),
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
    pub(crate) fn take_evidence(&mut self) -> DirtyProvenance {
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
/// `Settle` — debounce timer armed during [`PreFirePhase::Batching`]. Expiry drives Batching →
/// Verifying. `BurstDeadline` — Burst-level max-settle timer armed at Burst start. Expiry sets
/// `PreFireBurst.forced = true` and dispatches by current phase. The timer is carried on
/// [`PreFireBurst`] and is structurally invalid in post-fire phases; once the burst crosses
/// [`PreFireBurst::into_post_fire`] the timer is dropped from the type's field set, and a stale fire
/// is filtered out by the [`PostFireBurst::timer_token`] projection (the engine's stale-drain
/// consumes the projection through [`crate::ProfileState::timer_token`]). `AwaitGateDeadline` —
/// recovery timer armed at [`PostFirePhase::Awaiting`] entry. Expiry indicates the actuator is taking
/// longer than expected (likely a hung child); the engine force-transitions to `Rebasing` to
/// re-establish a baseline against disk reality. `PostFireSettle` — the post-fire mirror of `Settle`:
/// the re-sample spacing wait armed during [`PostFirePhase::Settling`]. On expiry,
/// `Engine::handle_post_fire_settle_expired` decides whether to reschedule (events arrived since
/// the timer was scheduled) or drive `Settling → Rebasing` for the next sample — the post-fire
/// analogue of pre-fire's `on_settle_expired`. Carried on [`PostFireBurst`]; structurally `None` on
/// pre-fire (the post-fire analogue of how `Settle` is `None` on `Verifying`/`Draining`).
/// `RebaseCeiling` — the post-fire mirror of `BurstDeadline`: the rebase loop's max bound, armed
/// once at the natural `Awaiting → Settling` entry and tracked on the `rebase_ceiling` lifecycle.
/// Expiry latches the loop's terminal, applied with the verdict in hand at the next `Rebasing`
/// response (the forced-mirror of `BurstDeadline → forced`). Like `BurstDeadline`, it is filtered
/// to `None` once consumed (here: once `Reached`), so the stale entry lazy-drops.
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
        ActiveBurst, AwaitVerdict, BurstIntent, DirtyProvenance, PostFireBurst, PostFirePhase,
        PreFireBurst, PreFirePhase, QuiescenceVerdict, QuiescenceWitness, Run, StableReason,
        TimerKind, quiescence_verdict,
    };
    use crate::ids::{CorrelationId, ResourceId, TimerId};
    use crate::op::ProofAuthority;
    use crate::probe::ProbeSlot;
    use crate::resource::ResourceRole;
    use crate::tree::Tree;
    use std::collections::BTreeSet;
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

    /// Inline twin of `testkit::dirty_provenance` — the `testkit` feature is off for `cargo nextest
    /// run -p specter-core`, so the canonical fixture is unreachable from this module's build.
    /// Mirrors the production ingest contract exactly: each pair is one [`DirtyProvenance::note`]
    /// in slice order (a repeated `ResourceId` is last-writer-wins), paths must be absolute (the
    /// component-LCA relies on every value sharing the root) — a relative path is a fixture bug,
    /// caught loudly in dev/CI and inert in release.
    fn dirty_prov(entries: &[(ResourceId, &str)]) -> DirtyProvenance {
        let mut dirty = DirtyProvenance::new();
        for &(id, path) in entries {
            debug_assert!(path.starts_with('/'), "dirty_prov: '{path}' must be an absolute path");
            dirty.note(id, Arc::from(Path::new(path)));
        }
        dirty
    }

    /// The captured-path set a [`DirtyProvenance`] built from `entries` projects to
    /// (`DirtyProvenance::chains`) — the observable the migrated residual / mutation tests assert
    /// against now that the provenance has no `PartialEq` and no field peek.
    fn expected_chains(entries: &[&str]) -> BTreeSet<Arc<Path>> {
        entries.iter().map(|p| Arc::from(Path::new(*p))).collect()
    }

    /// `n` distinct `ResourceId`s from a throwaway slotmap — core has no `Tree`, and these tests
    /// only need the keys to differ.
    fn rids(n: usize) -> Vec<ResourceId> {
        let mut sm = slotmap::SlotMap::<ResourceId, ()>::with_key();
        (0..n).map(|_| sm.insert(())).collect()
    }

    // `DirtyProvenance`'s own contract. The engine's `pre_fire_target` / emission tests exercise it
    // transitively; these pin the type directly — above all the component-wise LCA the path-LCA scope
    // rests on.

    #[test]
    fn dirty_provenance_lca_path_is_component_wise_not_byte_prefix() {
        // `/w/a` is NOT a prefix of `/w/ab`: a byte-prefix LCA would wrongly root the probe at `/w/a`
        // and clip `/w/ab`. Component-wise, the only shared ancestor is `/w`.
        let r = rids(2);
        let dp = dirty_prov(&[(r[0], "/w/a"), (r[1], "/w/ab")]);
        assert_eq!(dp.lca_path().as_deref(), Some(Path::new("/w")));

        // A genuinely divergent pair reduces to its real ancestor.
        let dp = dirty_prov(&[(r[0], "/w/x/a"), (r[1], "/w/y/b")]);
        assert_eq!(dp.lca_path().as_deref(), Some(Path::new("/w")));
    }

    #[test]
    fn dirty_provenance_lca_path_single_entry_is_identity_empty_is_none() {
        // The dominant single-file-edit case: a lone captured path is its own LCA, returned without
        // reallocating (the `Arc::clone(first)` fast path) — pinned via pointer identity.
        let r = rids(1);
        let only: Arc<Path> = Arc::from(Path::new("/w/deep/file.rs"));
        let mut dp = DirtyProvenance::new();
        dp.note(r[0], Arc::clone(&only));
        let lca = dp.lca_path().expect("non-empty");
        assert!(Arc::ptr_eq(&lca, &only), "a lone path is returned, not reallocated");

        assert!(DirtyProvenance::new().lca_path().is_none(), "empty ⇒ None");
    }

    #[test]
    fn dirty_provenance_notes_key_by_slot_last_writer_wins() {
        // `note` is keyed by slot: a repeat event for one slot overwrites (last-writer-wins, one
        // chain); distinct slots each contribute one chain; `chains()` is exactly the captured set.
        let r = rids(2);
        let mut dp = DirtyProvenance::new();
        assert!(dp.is_empty());
        dp.note(r[0], Arc::from(Path::new("/w/a")));
        dp.note(r[0], Arc::from(Path::new("/w/a2"))); // same slot, later event
        dp.note(r[1], Arc::from(Path::new("/w/b")));
        assert!(!dp.is_empty());
        assert_eq!(dp.chains(), expected_chains(&["/w/a2", "/w/b"]));
        dp.clear();
        assert!(dp.is_empty() && dp.lca_path().is_none());
    }

    #[test]
    fn dirty_provenance_chains_non_empty_iff_dirty_non_empty() {
        // Probe-choke post-condition: `chains()` is empty exactly when `dirty` is empty (and
        // conversely, non-empty when `dirty` is non-empty). The engine's probe choke wraps the result
        // with `NonEmptyPathSet::new(...)`; the `None` arm degrades to `WholeSubtree`. For a Standard
        // burst with a recorded trigger (`!dirty.is_empty()`), the projection must yield a non-empty
        // chain set or the engine would silently re-walk the whole subtree under `WholeSubtree`.
        // Forward-defensive: if a future change to `chains()` (a filter, a guard) could leave it
        // empty while `dirty` still carries values, this test catches it before the probe-choke
        // regression lands.
        let r = rids(1);
        let mut dp = DirtyProvenance::new();
        assert!(dp.chains().is_empty(), "empty dirty ⇒ empty chains");

        dp.note(r[0], Arc::from(Path::new("/w/a")));
        assert!(!dp.is_empty());
        assert!(!dp.chains().is_empty(), "non-empty dirty must project to a non-empty chain set");

        dp.clear();
        assert!(dp.chains().is_empty(), "cleared dirty ⇒ empty chains");
    }

    fn batching_burst(settle: TimerId, deadline: TimerId) -> PreFireBurst {
        PreFireBurst::new(
            deadline,
            PreFirePhase::Batching { settle_timer: settle },
            BurstIntent::Standard,
            DirtyProvenance::new(),
            None,
            false,
        )
    }

    fn unit_pre(phase: PreFirePhase, deadline: TimerId) -> PreFireBurst {
        PreFireBurst::new(
            deadline,
            phase,
            BurstIntent::Standard,
            DirtyProvenance::new(),
            None,
            false,
        )
    }

    /// Settle on Batching returns the carried token.
    #[test]
    fn timer_token_settle_on_batching_returns_settle_timer() {
        let pre = batching_burst(tid(7), tid(99));
        assert_eq!(pre.timer_token(TimerKind::Settle), Some(tid(7)));
    }

    /// BurstDeadline on any pre-fire phase returns the burst's deadline, non-Optional by
    /// construction.
    #[test]
    fn timer_token_burst_deadline_lives_on_every_prefire_phase() {
        let mut tree = Tree::new();
        let r = tree.ensure_root("anchor", ResourceRole::User);
        for phase in [
            PreFirePhase::Batching { settle_timer: tid(1) },
            PreFirePhase::Verifying { slot: ProbeSlot::empty(), target: r },
            PreFirePhase::Draining,
        ] {
            let pre = unit_pre(phase, tid(42));
            assert_eq!(pre.timer_token(TimerKind::BurstDeadline), Some(tid(42)));
        }
    }

    /// Settle on non-Batching pre-fire phases returns None — the field is structurally absent.
    #[test]
    fn timer_token_settle_is_none_on_verifying_or_draining() {
        let mut tree = Tree::new();
        let r = tree.ensure_root("anchor", ResourceRole::User);
        for phase in [
            PreFirePhase::Verifying { slot: ProbeSlot::empty(), target: r },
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
            DirtyProvenance::new(),
        );
        assert_eq!(post.timer_token(TimerKind::AwaitGateDeadline), Some(tid(55)));
    }

    /// AwaitGateDeadline on Rebasing returns None — the field doesn't exist on that variant.
    #[test]
    fn timer_token_await_gate_is_none_on_rebasing() {
        let post = PostFireBurst::new(
            BurstIntent::Standard,
            PostFirePhase::Rebasing(ProbeSlot::empty()),
            DirtyProvenance::new(),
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
            let post = PostFireBurst::new(BurstIntent::Standard, phase, DirtyProvenance::new());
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
            DirtyProvenance::new(),
        );
        assert_eq!(settling.timer_token(TimerKind::PostFireSettle), Some(tid(31)));

        for phase in [
            PostFirePhase::Awaiting { run: run(1, 1), gate_deadline: tid(1) },
            PostFirePhase::Rebasing(ProbeSlot::empty()),
        ] {
            let post = PostFireBurst::new(BurstIntent::Standard, phase, DirtyProvenance::new());
            assert!(post.timer_token(TimerKind::PostFireSettle).is_none());
        }
    }

    /// The verdict-fold floor [`quiescence_verdict`] projects three axes — `(authority × forced ×
    /// witness)` — onto three variants (`Stable(Natural | Forced)`, `Retry`, `Abandon`). Total, pure,
    /// side-effect-free.
    ///
    /// Cases covered: all reachable shapes; the `Authoritative + !forced +
    /// HashChannel(prior≠response)` row produces `Retry`, ruling out the would-be `Stable(Natural)`
    /// mistake. `Retry.observed_motion` is `true` only on the concrete-disagreement row — the
    /// first-sample `prior=None` and a walk that could not read both observed nothing, so they fold
    /// `false` (the streak holds, it does not inflate).
    ///
    /// - Authoritative × !forced × EventsReliable          → Stable(Natural)
    /// - Authoritative × !forced × HashChannel(prior=None) → Retry { observed_motion: false }
    /// - Authoritative × !forced × HashChannel(p==r)       → Stable(Natural)
    /// - Authoritative × !forced × HashChannel(p≠r)        → Retry { observed_motion: true }
    /// - Authoritative ×  forced × EventsReliable          → Stable(Forced{disagreed=false})
    /// - Authoritative ×  forced × HashChannel(prior=None) → Stable(Forced{disagreed=false})
    /// - Authoritative ×  forced × HashChannel(p==r)       → Stable(Forced{disagreed=false})
    /// - Authoritative ×  forced × HashChannel(p≠r)        → Stable(Forced{disagreed=true})
    /// - Undischarged   × !forced × *                      → Retry { observed_motion: false }
    /// - Undischarged   ×  forced × *                      → Abandon { the first denied directory }
    #[test]
    fn quiescence_verdict_folds_three_axes() {
        let undischarged = || {
            ProofAuthority::certify(
                ["b/denied", "a/denied"]
                    .into_iter()
                    .map(|p| std::sync::Arc::from(std::path::Path::new(p)))
                    .collect(),
            )
        };
        let er = QuiescenceWitness::EventsReliable;
        let first = QuiescenceWitness::HashChannel { prior: None, response: 1 };
        let eq = QuiescenceWitness::HashChannel { prior: Some(7), response: 7 };
        let neq = QuiescenceWitness::HashChannel { prior: Some(7), response: 8 };

        // Authoritative + !forced — witness selects Stable vs Retry; on Retry, only a concrete
        // disagreement reports observed motion.
        assert_eq!(
            quiescence_verdict(ProofAuthority::Authoritative, false, er),
            QuiescenceVerdict::Stable(StableReason::Natural),
        );
        assert_eq!(
            quiescence_verdict(ProofAuthority::Authoritative, false, first),
            QuiescenceVerdict::Retry { observed_motion: false },
            "first-sample hash channel (prior=None) ⇒ Retry, not Natural; \
             absence of confirmation is not observed motion",
        );
        assert_eq!(
            quiescence_verdict(ProofAuthority::Authoritative, false, eq),
            QuiescenceVerdict::Stable(StableReason::Natural),
        );
        assert_eq!(
            quiescence_verdict(ProofAuthority::Authoritative, false, neq),
            QuiescenceVerdict::Retry { observed_motion: true },
        );

        // Authoritative + forced — ceiling bypass. Disagreement bit reads the witness: `true` only
        // on Some(p) != response.
        assert_eq!(
            quiescence_verdict(ProofAuthority::Authoritative, true, er),
            QuiescenceVerdict::Stable(StableReason::Forced { hash_channel_disagreed: false }),
        );
        assert_eq!(
            quiescence_verdict(ProofAuthority::Authoritative, true, first),
            QuiescenceVerdict::Stable(StableReason::Forced { hash_channel_disagreed: false }),
            "first-sample channel on forced fold ⇒ absence of confirmation, not observed disagreement",
        );
        assert_eq!(
            quiescence_verdict(ProofAuthority::Authoritative, true, eq),
            QuiescenceVerdict::Stable(StableReason::Forced { hash_channel_disagreed: false }),
        );
        assert_eq!(
            quiescence_verdict(ProofAuthority::Authoritative, true, neq),
            QuiescenceVerdict::Stable(StableReason::Forced { hash_channel_disagreed: true }),
        );

        // Undischarged — witness ignored; forced selects Retry vs Abandon. A walk that could not
        // read observed nothing, so it never reports motion; the abandon names the first directory
        // in path order.
        assert_eq!(
            quiescence_verdict(undischarged(), false, er),
            QuiescenceVerdict::Retry { observed_motion: false },
            "Undischarged + !forced ⇒ Retry (no motion observed)",
        );
        let v = quiescence_verdict(undischarged(), true, neq);
        assert!(
            matches!(&v, QuiescenceVerdict::Abandon { first_unread }
                if first_unread.as_ref() == std::path::Path::new("a/denied")),
            "Undischarged + forced ⇒ Abandon naming the first denied directory; got {v:?}",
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
            DirtyProvenance::new(),
        ));
        assert_eq!(post.timer_token(TimerKind::AwaitGateDeadline), Some(tid(9)));
        assert!(post.timer_token(TimerKind::Settle).is_none());
        assert!(post.timer_token(TimerKind::BurstDeadline).is_none());
    }

    fn awaiting_post(run: Run) -> PostFireBurst {
        PostFireBurst::new(
            BurstIntent::Standard,
            PostFirePhase::Awaiting { run, gate_deadline: tid(9) },
            DirtyProvenance::new(),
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
            DirtyProvenance::new(),
        );
        assert_eq!(post.note_effect_completion(CorrelationId::from(1)), AwaitVerdict::Unawaited);
    }

    fn rebasing_post(intent: BurstIntent, residual: DirtyProvenance) -> PostFireBurst {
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
        let mut tree = Tree::new();
        let anchor = tree.ensure_root("anchor", ResourceRole::User);
        let c1 = tree.ensure_child(anchor, "c1", ResourceRole::User).expect("live");
        let c2 = tree.ensure_child(anchor, "c2", ResourceRole::User).expect("live");
        let residual = dirty_prov(&[(c1, "/w/c1"), (c2, "/w/c2")]);
        let now = std::time::Instant::now();

        let pre = rebasing_post(BurstIntent::Standard, residual).into_pre_fire_residual(
            DirtyProvenance::new(),
            tid(7),
            tid(8),
            now,
            false,
        );

        assert_eq!(pre.burst_deadline, tid(7));
        assert!(matches!(
            pre.phase,
            PreFirePhase::Batching { settle_timer } if settle_timer == tid(8)
        ));
        assert_eq!(pre.intent, BurstIntent::Standard);
        assert!(!pre.forced);
        assert_eq!(
            pre.dirty.chains(),
            expected_chains(&["/w/c1", "/w/c2"]),
            "the move preserves the residual's captured paths",
        );
        assert_eq!(pre.last_event_time, Some(now));
    }

    /// A Seed-origin residual restarts just as a Standard one does: the move is origin-agnostic and
    /// *sets* `intent: Standard` (a restarted debounce burst is Standard by definition). This is
    /// the closed Seed-residual event-loss — a Seed drift → fire → rebase with absorbed events
    /// rejoins the Standard debounce lifecycle instead of being dropped. No origin gate, no panic;
    /// the reconfirm is a fresh query, so there is no per-origin balance to keep.
    #[test]
    fn into_pre_fire_residual_seed_origin_restarts_as_standard() {
        let mut tree = Tree::new();
        let anchor = tree.ensure_root("anchor", ResourceRole::User);
        let c1 = tree.ensure_child(anchor, "c1", ResourceRole::User).expect("live");
        let residual = dirty_prov(&[(c1, "/w/c1")]);
        let pre = rebasing_post(BurstIntent::Seed, residual).into_pre_fire_residual(
            DirtyProvenance::new(),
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
        assert!(matches!(
            pre.phase,
            PreFirePhase::Batching { settle_timer } if settle_timer == tid(2)
        ));
        assert_eq!(pre.burst_deadline, tid(1));
        assert_eq!(
            pre.dirty.chains(),
            expected_chains(&["/w/c1"]),
            "the move preserves the residual's captured path across origins",
        );
    }

    /// An empty residual is a misuse — the restart would have no seed and would mask a caller that
    /// failed to gate on a non-empty fire-tail.
    #[test]
    #[should_panic(expected = "empty residual")]
    fn into_pre_fire_residual_empty_residual_trips_assert() {
        let _ = rebasing_post(BurstIntent::Standard, DirtyProvenance::new())
            .into_pre_fire_residual(
                DirtyProvenance::new(),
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
        let mut tree = Tree::new();
        let anchor = tree.ensure_root("anchor", ResourceRole::User);
        let c1 = tree.ensure_child(anchor, "c1", ResourceRole::User).expect("live");
        let residual = dirty_prov(&[(c1, "/w/c1")]);

        let mut post = rebasing_post(BurstIntent::Standard, residual);
        assert_eq!(
            post.advance_certified_sample(0xDEAD_BEEF_u128),
            None,
            "first sample on a fresh burst returns None",
        );

        // Sealed carrier — assert the drop behaviorally: a surviving carrier would make the restarted
        // burst's first advance return `Some(0xDEAD_BEEF)`.
        let mut pre = post.into_pre_fire_residual(
            DirtyProvenance::new(),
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
        let mut tree = Tree::new();
        let anchor = tree.ensure_root("anchor", ResourceRole::User);
        let c1 = tree.ensure_child(anchor, "c1", ResourceRole::User).expect("live");
        let residual = dirty_prov(&[(c1, "/w/c1")]);

        let pre = rebasing_post(BurstIntent::Standard, residual).into_pre_fire_residual(
            DirtyProvenance::new(),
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
        let mut tree = Tree::new();
        let anchor = tree.ensure_root("anchor", ResourceRole::User);
        let c1 = tree.ensure_child(anchor, "c1", ResourceRole::User).expect("live");
        let c2 = tree.ensure_child(anchor, "c2", ResourceRole::User).expect("live");
        let parked = dirty_prov(&[(c1, "/w/c1")]);
        let residual = dirty_prov(&[(c2, "/w/c2")]);

        let pre = rebasing_post(BurstIntent::Standard, residual).into_pre_fire_residual(
            parked,
            tid(1),
            tid(2),
            std::time::Instant::now(),
            false,
        );
        assert_eq!(
            pre.dirty.chains(),
            expected_chains(&["/w/c1", "/w/c2"]),
            "the restarted burst's provenance unions the parked set with the residual",
        );
    }
}
