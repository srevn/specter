//! `Profile`, `ProfileMap`, and the state machine a Profile runs.
//!
//! `Profile.config_hash` is sealed onto the [`ProfileIdentity`] at its construction (one fold over
//! `(config, max_settle, events)`) and is the lifetime-stable identity of the Profile. A Profile is
//! one per `(resource, config_hash)`, the pair its anchor's slot records ([`Tree::find_profile`]):
//! `ProfileMap::attach` and `ProfileMap::detach` are that record's only writers.

use crate::burst::{
    ActiveBurst, AwaitVerdict, PathScope, PostFireBurst, PostFirePhase, PreFireBurst, PreFirePhase,
    Residual, TimerKind,
};
use crate::diff::Diff;
use crate::effect::Termination;
use crate::ids::{CorrelationId, ProbeCorrelation, ProfileId, ResourceId, TimerId};
use crate::probe::ProbeSlot;
use crate::resource::{ResourceKind, UnwatchableKind};
use crate::scan::{ProfileIdentity, ScanConfig};
use crate::snapshot::TreeSnapshot;
use crate::sub::ClassSet;
use crate::tree::Tree;
use compact_str::CompactString;
use slotmap::SlotMap;
use std::borrow::Cow;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// What the Profile does when its burst finishes.
///
/// It means something only while a burst runs, so it rides beside the burst in
/// [`ProfileState::Active`], where no idle Profile can carry one, and holds across every phase of
/// the burst and its fire.
#[derive(Debug, Default, Copy, Clone, Eq, PartialEq)]
pub enum BurstFinish {
    /// The Profile rests at [`ProfileState::Idle`].
    #[default]
    ReturnToIdle,
    /// The burst's last Sub left while it ran: the burst runs to its end, so the Draining sweep at
    /// its finish runs before the Profile leaves the map, and the Profile is then reaped, unless a
    /// Sub joins first ([`ProfileState::clear_deferred_reap`]). `settle` is the departed Sub's: the
    /// floor the burst's windows open for, with no Sub on the Profile to fold one from.
    Reap { settle: Duration },
}

/// Where should a Profile land when its last Sub detaches?
///
/// Computed by [`ProfileState::detach_lifecycle`] at the moment the last Sub is removed. The two
/// arms encode the only paths that preserve the burst-end drain ordering:
///
/// - [`Self::ReapNow`]: the Profile is [`ProfileState::Idle`] or [`ProfileState::Pending`] — there
///   is no burst to drain. `reap_profile` runs immediately, releasing the descent prefix (Pending)
///   or the anchor contribution (Idle / materialized).
/// - [`Self::DeferToBurstEnd`]: the Profile is [`ProfileState::Active`] — a burst is in flight whose
///   burst-end Draining-sweep reconfirm must run before reap. The caller flips [`BurstFinish::Reap`]
///   (via [`ProfileState::mark_deferred_reap`]) so `finish_burst_to_idle` routes through
///   `reap_profile` once the burst converges.
///
/// Lives in core (not in the engine) because the classification is a projection over [`ProfileState`]
/// — the state knows what its last-Sub-detached outcome must be.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum DetachLifecycle {
    /// Profile has no burst — reap synchronously.
    ReapNow,
    /// Profile has an Active burst — mark for reap, drain runs first.
    DeferToBurstEnd,
}

/// Trigger that drove a Profile's reap, threaded into [`crate::Diagnostic::ProfileReaped`]. Two paths
/// converge on the same `reap_profile` machinery:
///
/// - [`Self::Immediate`]: `detach_sub` on an Idle/Pending Profile whose last Sub just detached. No
///   burst to wait on, so reap runs inline.
/// - [`Self::DeferredFromBurst`]: `finish_burst_to_idle` honouring the [`BurstFinish::Reap`]
///   directive at burst-end. The Profile spent time as a zombie burst before reaching reap.
///
/// Operators distinguish the two for incident triage: a flood of `DeferredFromBurst` reaps signals
/// churn on Active Profiles, whereas `Immediate` is the steady-state detach path.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum ReapTrigger {
    /// Reap runs inline at refcount→0 — no burst to drain.
    Immediate,
    /// Reap runs at burst-end via [`BurstFinish::Reap`] honour.
    DeferredFromBurst,
}

/// Profile state machine.
///
/// Four lifecycle states, mutually exclusive by construction:
/// - `Idle`: healthy rest — anchor claim held (possibly pre-first-pin), no probe in flight, no burst,
///   no descent. Reads/writes baseline and view as-is.
/// - `Parked`: anchorless rest — the anchor was lost in a way the engine could not immediately heal
///   (a path-fatal probe failure, a kernel watch rejection, a descent-prefix purge, an observed loss
///   with no recovery parent). No claim, no snapshots, no probe slot. Exits *only* through a recovery
///   descent (a parent / anchor-slot event, a sensor overflow, an operator re-attach) — never
///   directly into a Seed; the descent terminus is the single re-bootstrap path. A unit variant:
///   the recovery channel is `Profile.watch_root_parent` and what the return is measured against is
///   `Profile.baseline`, so a payload here would only duplicate facts that must outlive the variant
///   anyway. The variant's job is to force match arms, not carry data.
/// - `Pending(DescentState)`: anchor doesn't yet exist on disk; the engine is probing the deepest
///   existing prefix and advancing one path component per response. The anchor's `Profile.resource`
///   slot is `DescentScaffold`-roled and carries no `watch_demand` from this Profile (the prefix
///   carries the `+1`). See `DescentState` invariants.
/// - `Active(ActiveBurst, BurstFinish)`: anchor is materialized; a stability burst is in flight.
///   The second payload is the post-burst directive ([`BurstFinish`]). Default
///   ([`BurstFinish::ReturnToIdle`]) returns the Profile to Idle at burst-end; [`BurstFinish::Reap`]
///   dispatches `reap_profile` instead. Carrying the reap directive on the `Active` payload (rather
///   than a Profile-level boolean) structurally bans the illegal "reap-pending while Idle"
///   combination.
///
/// At most one outstanding probe per Profile is a **representability** property: the in-flight
/// probe's liveness *and* identity live on the state itself, in the single [`ProbeSlot`] of whichever
/// carrier the Profile currently is — the `Pending` descent slot, the `Active(PreFire(Verifying))`
/// slot, or the `Active(PostFire(Rebasing))` slot. One Profile is exactly one of these carriers, so
/// it holds exactly one slot and two simultaneous probes are unconstructable. The response handler
/// routes by state, gates on [`Self::probe_correlation`], and consumes by disarming that slot once
/// via [`Self::take_probe`] — the structural consume-once guarantee, with no separate side-table to
/// drift against.
#[derive(Debug, Default)]
pub enum ProfileState {
    #[default]
    Idle,
    /// Anchorless rest — awaiting recovery or operator action. Entered only through the engine's
    /// `park_profile` coordinator (the loss wrappers and the descent-prefix purge); exits only
    /// through a recovery descent (`Parked → Pending`) or detach-reap. Holds no probe slot
    /// structurally (unit variant).
    Parked,
    /// Pending-path descent in flight. The anchor (`Profile.resource`) is `DescentScaffold`-roled
    /// and carries no `watch_demand` from this Profile; `DescentState.current_prefix` does. When
    /// the anchor materializes (descent's last component arrives) the engine transitions Pending →
    /// Idle (releasing the prefix's contribution and bumping the anchor's), then immediately Idle →
    /// `Active(PreFire(Seed), …)` via `start_seed_burst`.
    Pending(DescentState),
    /// Stability burst in flight, with a post-burst directive. See [`BurstFinish`] for the
    /// directive's semantics; the default ([`BurstFinish::ReturnToIdle`]) is set at burst-launch
    /// and the engine flips to [`BurstFinish::Reap`] via [`Self::mark_deferred_reap`] when the
    /// Profile loses its last Sub mid-burst.
    Active(ActiveBurst, BurstFinish),
}

impl ProfileState {
    /// Variant-tag projection used by diagnostics that need to name "what state was the Profile
    /// actually in" without copying the payload. The five discriminants line up with the routing
    /// classes burst helpers care about: `Idle` (pre-burst), `Parked` (anchorless rest), `Pending`
    /// (descent in flight), `ActivePreFire` (batching / verifying / draining), `ActivePostFire`
    /// (awaiting / rebasing). The fire transition (`PreFire → PostFire`) is the only edge that
    /// crosses the pre-vs-post-fire discriminator, which is exactly the same boundary the
    /// [`ActiveBurst`] type split enforces.
    ///
    /// [`BurstFinish`] is intentionally collapsed at this projection — zombie and live bursts share
    /// routing class because every burst-helper that consults the discriminant routes identically
    /// for both. Readers that need to distinguish call [`Self::burst_finish`]; readers that need
    /// the *phase* (operator display vs routing) call [`Self::label`].
    #[must_use]
    pub const fn discriminant(&self) -> ProfileStateDiscriminant {
        match self {
            Self::Idle => ProfileStateDiscriminant::Idle,
            Self::Parked => ProfileStateDiscriminant::Parked,
            Self::Pending(_) => ProfileStateDiscriminant::Pending,
            Self::Active(ActiveBurst::PreFire(_), _) => ProfileStateDiscriminant::ActivePreFire,
            Self::Active(ActiveBurst::PostFire(_), _) => ProfileStateDiscriminant::ActivePostFire,
        }
    }

    /// Operator-display projection — one [`StateLabel`] per visible phase. Distinct from
    /// [`Self::discriminant`]: the discriminant names the *routing classes* the burst helpers branch
    /// on (collapsing `Batching | Verifying | Draining` to `ActivePreFire` and `Awaiting | Rebasing`
    /// to `ActivePostFire`), whereas this projection names the eight *phases* an operator reading
    /// `specter status` / `specter list` would expect to see — every leaf of the [`PreFirePhase`] /
    /// [`PostFirePhase`] split, plus `Idle`, `Parked`, and `Pending`.
    ///
    /// [`BurstFinish`] is collapsed (a zombie burst displays the same label as a live one — the
    /// directive is operationally irrelevant to the phase name).
    #[must_use]
    pub const fn label(&self) -> StateLabel {
        match self {
            Self::Idle => StateLabel::Idle,
            Self::Parked => StateLabel::Parked,
            Self::Pending(_) => StateLabel::Pending,
            Self::Active(ActiveBurst::PreFire(burst), _) => match &burst.phase {
                PreFirePhase::Batching { .. } => StateLabel::Batching,
                PreFirePhase::Verifying { .. } => StateLabel::Verifying,
                PreFirePhase::Draining => StateLabel::Draining,
            },
            Self::Active(ActiveBurst::PostFire(burst), _) => match &burst.phase {
                PostFirePhase::Awaiting { .. } => StateLabel::Awaiting,
                PostFirePhase::Rebasing { .. } => StateLabel::Rebasing,
            },
        }
    }

    /// Read the burst-finish directive. `Some(_)` only when the Profile is in an Active burst; `None`
    /// for Idle, Parked, and Pending (where the directive is structurally meaningless).
    #[must_use]
    pub const fn burst_finish(&self) -> Option<BurstFinish> {
        match self {
            Self::Active(_, finish) => Some(*finish),
            Self::Idle | Self::Parked | Self::Pending(_) => None,
        }
    }

    /// Classify the reap path when a Profile's last Sub detaches. Called by `detach_sub` once no
    /// Subs remain on the Profile — the result chooses between immediate `reap_profile` and
    /// deferred-to-burst-end via [`Self::mark_deferred_reap`].
    ///
    /// Lives on [`ProfileState`] because the choice is a pure projection over the variant — the
    /// engine has no other input that influences the decision.
    #[must_use]
    pub const fn detach_lifecycle(&self) -> DetachLifecycle {
        match self {
            // A parked Profile reaps synchronously alongside Idle / Pending: detaching the last Sub
            // ends the park (and its nonsteady pin) — there is no burst to drain.
            Self::Idle | Self::Parked | Self::Pending(_) => DetachLifecycle::ReapNow,
            Self::Active(_, _) => DetachLifecycle::DeferToBurstEnd,
        }
    }

    /// Mark the Active burst its last Sub left, `settle` being that Sub's ([`BurstFinish::Reap`]).
    /// Returns `true` iff the state was [`Self::Active`]: the caller has established that it is (via
    /// [`Self::detach_lifecycle`]), and the `bool` lets it `debug_assert!` against a routing breach.
    #[must_use]
    pub const fn mark_deferred_reap(&mut self, settle: Duration) -> bool {
        if let Self::Active(_, finish) = self {
            *finish = BurstFinish::Reap { settle };
            true
        } else {
            false
        }
    }

    /// Flip an Active burst's [`BurstFinish`] back from [`BurstFinish::Reap`] to
    /// [`BurstFinish::ReturnToIdle`]: a Sub joined the zombie, whose floor is its Subs' again.
    /// Returns `true` iff a zombie was revived, so a revival alone narrates
    /// [`crate::Diagnostic::ReapPendingCancelled`]; a normal join, Idle and Pending are `false`.
    #[must_use]
    pub const fn clear_deferred_reap(&mut self) -> bool {
        if let Self::Active(_, finish @ BurstFinish::Reap { .. }) = self {
            *finish = BurstFinish::ReturnToIdle;
            true
        } else {
            false
        }
    }

    /// The live `TimerId` for the requested `kind` slot, or `None` if the state owns no timer of
    /// that kind right now.
    ///
    /// Only [`Self::Active`] Profiles schedule timers — [`Self::Idle`], [`Self::Parked`], and
    /// [`Self::Pending`] (descent) own none and return `None` for every kind. The `Active` arm
    /// delegates to [`ActiveBurst::timer_token`], which in turn routes to whichever burst-side type
    /// ([`PreFireBurst`] or [`PostFireBurst`]) actually carries the field. Each layer only enumerates
    /// the kinds its data shape can carry, so type-impossible pairs fold to `None` at the leaf
    /// without an explicit wildcard arm.
    ///
    /// Consumed by the engine's `pop_expired` and `on_timer_expired` gates to distinguish a live
    /// timer from a stale heap orphan (cancelled because the Profile's burst was reset between
    /// `schedule` and pop).
    #[must_use]
    pub const fn timer_token(&self, kind: TimerKind) -> Option<TimerId> {
        match self {
            Self::Active(burst, _) => burst.timer_token(kind),
            Self::Idle | Self::Parked | Self::Pending(_) => None,
        }
    }

    /// Delegate to the active burst's post-fire run; `Idle` / `Parked` / `Pending` own none and fold
    /// to [`AwaitVerdict::Unawaited`]. Same layered, wildcard-free delegation as
    /// [`Self::timer_token`].
    #[must_use]
    pub fn note_effect_completion(
        &mut self, correlation: CorrelationId, failure: Option<(Termination, PathScope)>,
    ) -> AwaitVerdict {
        match self {
            Self::Active(burst, _) => burst.note_effect_completion(correlation, failure),
            Self::Idle | Self::Parked | Self::Pending(_) => AwaitVerdict::Unawaited,
        }
    }

    /// Take the live burst's evidence store — the state layer of the park cascade
    /// ([`Profile::park_burst_evidence`]). `Active ⇒` delegate to [`ActiveBurst::take_evidence`];
    /// `Idle | Parked | Pending ⇒` an empty take (no burst, no evidence — the "nothing to park"
    /// shape). Wildcard-free, same layered shape as the other burst-carrier delegates.
    #[must_use]
    pub(crate) fn take_burst_evidence(&mut self) -> PathScope {
        match self {
            Self::Active(burst, _) => burst.take_evidence(),
            Self::Idle | Self::Parked | Self::Pending(_) => PathScope::default(),
        }
    }

    /// Take what the live burst leaves the burst it restarts — the state layer of the end's cascade
    /// ([`Profile::take_burst_residual`]). `Active ⇒` delegate to [`ActiveBurst::take_residual`];
    /// `Idle | Parked | Pending ⇒` an empty take. Wildcard-free, as [`Self::take_burst_evidence`] is.
    #[must_use]
    pub(crate) fn take_burst_residual(&mut self) -> Residual {
        match self {
            Self::Active(burst, _) => burst.take_residual(),
            Self::Idle | Self::Parked | Self::Pending(_) => Residual::default(),
        }
    }

    /// Drive the fold latch onto an in-flight pre-fire burst — the state layer of the retro-latch
    /// cascade, the entry [`Profile::arm_absorb`] calls. `Active ⇒` delegate to
    /// [`ActiveBurst::latch_fold`] (itself a PreFire-set / PostFire-no-op); `Idle | Parked | Pending
    /// ⇒` no-op — there is no burst whose terminal consequence the window could override, so an arm
    /// in those states only sets the window for the *next* burst's birth consult. Wildcard-free,
    /// same layered shape as [`Self::note_effect_completion`].
    pub const fn latch_fold(&mut self) {
        match self {
            Self::Active(burst, _) => burst.latch_fold(),
            Self::Idle | Self::Parked | Self::Pending(_) => {}
        }
    }

    /// True iff the state is `Active(PreFire(Draining))`. The reconfirm cascade (the `Draining →
    /// Verifying` re-probe) keys off this predicate: at every `finish_burst_to_idle` the engine
    /// sweeps the Draining Profiles and reconfirms each whose covered-descendant query has gone
    /// false. `Idle`, `Parked`, and `Pending` are structurally not-Draining; the post-fire arm and
    /// the other pre-fire phases (Batching, Verifying) also return `false`.
    #[must_use]
    pub const fn is_draining(&self) -> bool {
        match self {
            Self::Active(ActiveBurst::PreFire(burst), _) => {
                matches!(burst.phase, PreFirePhase::Draining)
            }
            Self::Idle
            | Self::Parked
            | Self::Pending(_)
            | Self::Active(ActiveBurst::PostFire(_), _) => false,
        }
    }

    /// True iff the state holds a burst past its conclusion: one held in `Draining`, which concluded
    /// and holds its fire back, or one past its fire.
    #[must_use]
    pub const fn has_concluded(&self) -> bool {
        match self {
            Self::Active(ActiveBurst::PreFire(burst), _) => {
                matches!(burst.phase, PreFirePhase::Draining)
            }
            Self::Active(ActiveBurst::PostFire(_), _) => true,
            Self::Idle | Self::Parked | Self::Pending(_) => false,
        }
    }

    /// True iff the live pre-fire burst carries the fold latch — the read side of the cascade, the
    /// engine's verdict-time override consult (`PreFireBurst::fold_latched`). Read via `.state()`,
    /// exactly as [`Self::is_draining`] (no `Profile` delegate — the accessor convention is
    /// `.state().<predicate>()`).
    ///
    /// `Active(PreFire) ⇒` the burst's latch; every other state ⇒ `false`. The latch lives on
    /// [`PreFireBurst`] only, so post-fire folds to `false` structurally — and the sole consult site
    /// (`Engine::conclude`) only ever resolves this on `Active(PreFire(Verifying))`, a probe response
    /// having just arrived. Wildcard-free: a future variant is a compile error, not a silent `false`.
    #[must_use]
    pub const fn is_fold_latched(&self) -> bool {
        match self {
            Self::Active(ActiveBurst::PreFire(burst), _) => burst.fold_latched.is_latched(),
            Self::Idle
            | Self::Parked
            | Self::Pending(_)
            | Self::Active(ActiveBurst::PostFire(_), _) => false,
        }
    }

    /// Borrow the descent payload if the state is currently [`Self::Pending`]. `None` for
    /// [`Self::Idle`], [`Self::Parked`], and [`Self::Active`] — the descent payload only lives in
    /// the `Pending` variant.
    #[must_use]
    pub const fn descent_state(&self) -> Option<&DescentState> {
        match self {
            Self::Pending(d) => Some(d),
            Self::Idle | Self::Parked | Self::Active(_, _) => None,
        }
    }

    /// Mutable counterpart to [`Self::descent_state`].
    pub const fn descent_state_mut(&mut self) -> Option<&mut DescentState> {
        match self {
            Self::Pending(d) => Some(d),
            Self::Idle | Self::Parked | Self::Active(_, _) => None,
        }
    }

    /// The correlation of this state's in-flight probe, or `None` if the carrier holds none. A total
    /// projection over the state space: the three probe-bearing carriers — a `Pending` descent, an
    /// `Active(PreFire(Verifying))`, an `Active(PostFire(Rebasing))` — answer from their armed slot;
    /// every other state (including a disarmed slot) yields `None`.
    #[must_use]
    pub const fn probe_correlation(&self) -> Option<ProbeCorrelation> {
        match self {
            Self::Active(ActiveBurst::PreFire(burst), _) => match &burst.phase {
                PreFirePhase::Verifying { slot, .. } => slot.correlation(),
                PreFirePhase::Batching { .. } | PreFirePhase::Draining => None,
            },
            Self::Active(ActiveBurst::PostFire(burst), _) => match &burst.phase {
                PostFirePhase::Rebasing { slot, .. } => slot.correlation(),
                PostFirePhase::Awaiting { .. } => None,
            },
            Self::Pending(d) => d.probe_correlation(),
            Self::Idle | Self::Parked => None,
        }
    }

    /// Disarm whichever probe-bearing carrier this state holds and return the prior correlation —
    /// the single state-level consume. Total: the three probe-bearing carriers (`Pending` descent,
    /// `Active(PreFire(Verifying))`, `Active(PostFire(Rebasing))`) disarm their slot; every other
    /// state (including an already-disarmed slot) is a `None` no-op. The disarm leaves the carrier's
    /// variant intact — only the slot empties — so a route computed before this call stays valid
    /// after it.
    #[must_use]
    pub const fn take_probe(&mut self) -> Option<ProbeCorrelation> {
        match self {
            Self::Active(ActiveBurst::PreFire(burst), _) => match &mut burst.phase {
                PreFirePhase::Verifying { slot, .. } => slot.disarm(),
                PreFirePhase::Batching { .. } | PreFirePhase::Draining => None,
            },
            Self::Active(ActiveBurst::PostFire(burst), _) => match &mut burst.phase {
                PostFirePhase::Rebasing { slot, .. } => slot.disarm(),
                PostFirePhase::Awaiting { .. } => None,
            },
            Self::Pending(d) => d.disarm_probe(),
            Self::Idle | Self::Parked => None,
        }
    }
}

/// Variant tag for [`ProfileState`], carried on diagnostics that report state-machine routing
/// breaches without copying the payload.
///
/// The five variants match the routing classes the engine's burst helpers branch on. They are coarser
/// than the full state enum (`Active(PreFire(Batching{settle_timer}))` collapses to `ActivePreFire`)
/// — for diagnostic triage; see [`StateLabel`] for operator display. Stable against future phase
/// additions.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ProfileStateDiscriminant {
    /// [`ProfileState::Idle`].
    Idle,
    /// [`ProfileState::Parked`].
    Parked,
    /// [`ProfileState::Pending`].
    Pending,
    /// [`ProfileState::Active`] with [`ActiveBurst::PreFire`].
    ActivePreFire,
    /// [`ProfileState::Active`] with [`ActiveBurst::PostFire`].
    ActivePostFire,
}

/// Operator-display label for a [`ProfileState`] — the eight visible phases an operator reading
/// `specter status` / `specter list` would expect to see.
///
/// Distinct from [`ProfileStateDiscriminant`]: the discriminant names the *routing classes* the
/// engine's burst helpers branch on, whereas this enum names the *phases* the state can occupy. Two
/// enums, two consumers — diagnostics keep their stable `ActivePreFire` / `ActivePostFire` tag,
/// operator surfaces print the phase (`Batching` / `Verifying` / `Draining` / `Awaiting` /
/// `Rebasing`).
///
/// Constructed via [`ProfileState::label`]; the projection is exhaustive over the type space, so a
/// future phase addition is a compile error rather than a silently-collapsing display.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum StateLabel {
    /// [`ProfileState::Idle`] — no burst in flight.
    Idle,
    /// [`ProfileState::Parked`] — anchorless; awaiting recovery (a parent / anchor-slot event, an
    /// overflow, a re-attach) or operator action. The honest operator row for the state that used
    /// to display as a healthy `Idle`.
    Parked,
    /// [`ProfileState::Pending`] — anchor path descent in flight.
    Pending,
    /// [`PreFirePhase::Batching`] — activity-gap settle wait.
    Batching,
    /// [`PreFirePhase::Verifying`] — pre-fire stability probe in flight.
    Verifying,
    /// [`PreFirePhase::Draining`] — self-stable, descendants still active.
    Draining,
    /// [`PostFirePhase::Awaiting`] — Effects emitted, their completions counted down.
    Awaiting,
    /// [`PostFirePhase::Rebasing`] — the run's one read.
    Rebasing,
}

/// Why a descent began ([`DescentState::entry`]); its witness starts from it ([`DescentState::new`]).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DescentEntry {
    /// A watch attached through a path the tree does not hold.
    Attach,
    /// The anchor was seen to go.
    Loss,
    /// A parked watch tries its anchor again.
    Park,
}

/// What a descent has observed of its anchor's appearance ([`DescentState::witness`]).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DescentWitness {
    /// No probe has seen the anchor's path incomplete: what a terminus finds may have been there
    /// all along, so its Seed pins cold.
    Unobserved,
    /// A probe saw the path incomplete, or the prefix's own departure did; one finding the awaited
    /// segment present completes the witness.
    Absent,
    /// The anchor's appearance was observed — an absence, then a presence; or the loss that entered
    /// the descent, which is the absence half itself. The terminus's Seed owes a fire.
    Appeared,
}

/// State for a Profile undergoing pending-path descent.
///
/// Lives inline on `ProfileState::Pending` for the duration of descent.
///
/// Invariants:
/// - `current_prefix` carries a `+1` `watch_demand` contribution from this Profile (added at descent
///   registration / advancement; dropped at descent end or rewind).
/// - [`DescentRemaining`] is non-empty by type construction — the anchor itself is the last
///   component, and descent transitions Pending → Idle on materialization rather than emptying the
///   path.
///
/// At most one outstanding probe per descent is a representability property: the descent probe's
/// liveness *and* identity live in `probe`, a single [`ProbeSlot`] on this payload. An armed slot
/// is a probe in flight; an empty slot is descent awaiting the next structural event with nothing
/// out. One descent holds exactly one slot, so two simultaneous descent probes are unconstructable.
#[derive(Debug)]
pub struct DescentState {
    /// Deepest existing ancestor currently Watched. The Profile contributes `+1` to this Resource's
    /// `watch_demand`. Module-private: read via [`Self::current_prefix`], moved via
    /// [`Self::advance_to`].
    current_prefix: ResourceId,
    /// Path components from `current_prefix` (exclusive) down to the anchor (inclusive). Non-empty
    /// by type construction; single-component segments (no `/`). Module-private: reached via
    /// [`Self::remaining_segments`] / [`Self::remaining_segments_mut`].
    remaining_segments: DescentRemaining,
    /// The descent probe slot — a linear [`ProbeSlot`]. Armed while a probe is in flight at
    /// `current_prefix` (carrying the correlation the response must echo); empty while descent awaits
    /// the next structural event. Module-private: the linear protocol is the only access path —
    /// [`Self::arm_probe`] (mint), [`Self::probe_correlation`] (read), [`Self::disarm_probe`]
    /// (consume). It cannot be cloned, so it is consumed where it lives.
    probe: ProbeSlot,
    /// Why the descent began, which its terminus says beside the witness.
    entry: DescentEntry,
    /// What the last look found at the anchor's own name that no watch is put on — a symlink or a
    /// special file; `None` where it found nothing there, or looked short of the anchor.
    unwatchable: Option<UnwatchableKind>,
    /// What the descent has observed of its anchor's appearance — the latch its terminus reads into
    /// the Seed's witness. It moves on the probes' own observations alone, toward
    /// [`DescentWitness::Appeared`], and never back: rewinds and forward advances mutate the sibling
    /// fields in place.
    ///
    /// An event writes it only as the prefix's own departure, which is the observation a probe's
    /// vanished prefix is. A directory event at a descent prefix carries no segment name on either
    /// backend, so event adjacency cannot distinguish the awaited segment from sibling churn entirely
    /// outside the Sub's scope — moving it on one would measure against absence an anchor that sat
    /// unchanged on disk the whole time, and run on all it holds. Such events drive re-probes
    /// (mechanism); the probes' own observations move the witness (verdict).
    witness: DescentWitness,
    /// Epoch debt: a signal (a `structure` change at the prefix, or a sensor overflow) arrived while
    /// this descent's probe was in flight. "In flight" at the engine means only that the response
    /// is unprocessed — the walk behind it may have completed *before* the signal, so it cannot
    /// witness the signal's change. The correlation gate fences out *superseded* probes, but a probe
    /// whose walk merely predates a dropped signal was never superseded: its response would pass
    /// the gate, park the descent, and the signal (often the awaited segment's own creation) would
    /// never re-arrive — a permanent wedge.
    ///
    /// The latch closes that hole. A signal arriving mid-flight sets it ([`Self::note_reprobe_owed`])
    /// instead of being dropped; the descent response dispatch repays the debt
    /// ([`Self::take_reprobe_owed`]) by emitting a probe that postdates every latched signal by
    /// construction. A `bool` suffices: the descent needs to know only *whether* a signal raced the
    /// probe, not how many, so any number of mid-flight signals collapse to one repay (idempotent
    /// set, single consume). The repay preserves the in-flight observation — the park arm still
    /// records the absence half of the appearance witness, so the postdating probe can complete it
    /// with presence — which is why descent latches rather than dropping the in-flight answer (a
    /// point-in-time absence is half a witness).
    ///
    /// Dies with the descent: terminal materialization, contract-violation abandon, and every cancel
    /// / teardown drop [`DescentState`] wholesale, so a latched-but-never-repaid debt cannot leak
    /// past the descent it belongs to (a materialized descent's Seed `WholeSubtree` probe postdates
    /// everything; an abandoned descent must not auto-re-probe a buggy walker).
    reprobe_owed: bool,
    /// Signal-bearing retry budget. A *signal-bearing* descent probe is one emitted by
    /// `engine::descent::try_emit_descent_probe` — the single choke for the two cases where a probe
    /// is the only observer of a structural signal that will not re-arrive on its own: a prefix's
    /// `structure` change / overflow re-trigger, and the re-probe-owed repay of a signal that raced
    /// an earlier probe. (The descent-entry, forward-advance, and rewind probes go through
    /// `emit_owner_probe` directly and are *not* signal-bearing — they re-trigger through their own
    /// channels, so one that fails for want of a resource merely parks the descent for the next
    /// event.)
    ///
    /// `None` while the outstanding / last descent probe is not signal-bearing, or once a
    /// signal-bearing probe reached a terminal fate. `Some(n)` while a signal-bearing probe is
    /// outstanding (or has just failed), having already spent `n` of its retry budget.
    ///
    /// **Why a budget.** If a signal-bearing probe fails for want of a resource (an EMFILE-class
    /// [`ProbeFailure::Pressure`](crate::ProbeFailure::Pressure) the walk couldn't observe past),
    /// dropping it wedges the descent: the awaited segment's own creation was the signal, and the
    /// kernel never re-announces an entry that already exists. The engine re-latches `reprobe_owed`
    /// so the response dispatch emits a fresh postdating probe — bounded by a small budget so a
    /// *persistently*-failing prefix cannot spin a tight re-probe loop. The count rides here on
    /// [`DescentState`] because the repay that re-arms the next probe runs before that probe's fate
    /// is known; the failure being dispatched is always the *previous* probe's, so the signal-bearing
    /// fact and its spent budget must outlive a single dispatch.
    ///
    /// Cleared on **either** terminal fate — a successful observation (the signal's effect is seen)
    /// or the budget being spent (the chain gives up). Both reset to `None`, so a later prefix event
    /// re-marks a fresh `Some(0)` and earns a fresh budget; there is no stale count to starve a
    /// genuinely new signal. Dies with the descent like the other carriers.
    signal_retries: Option<u8>,
}

impl DescentState {
    /// Construct a fresh descent payload. Sole producer pattern used by `materialize_path` (Profile
    /// pending arm) and the recovery / rewind flows in `engine::descent` that re-enter `Pending`
    /// after an anchor-terminal event.
    ///
    /// Field-private; callers route through this constructor so the invariants on `current_prefix`
    /// (Watched, refcounted), `remaining_segments` (non-empty by [`DescentRemaining`]'s own
    /// constructor), and `probe` (the descent's single in-flight slot) are pinned at a single
    /// boundary. Every fresh descent entry mints a correlation and emits a probe, so an honest
    /// constructor takes the `probe` slot — typically [`ProbeSlot::armed`] with the just-minted
    /// correlation. The engine's refcount setup runs around this constructor (the contribution at
    /// `current_prefix` is installed by `claim_watch` separately).
    ///
    /// `entry` is why the descent begins, and its witness starts from it: a loss is the absence half
    /// of an appearance; an attach has seen nothing, so an anchor its first probe finds may have
    /// been there all along; and a park's trigger may be churn outside its scope, or no observation
    /// at all.
    #[must_use]
    pub const fn new(
        current_prefix: ResourceId, remaining_segments: DescentRemaining, probe: ProbeSlot,
        entry: DescentEntry,
    ) -> Self {
        Self {
            current_prefix,
            remaining_segments,
            probe,
            entry,
            unwatchable: None,
            witness: match entry {
                DescentEntry::Loss => DescentWitness::Appeared,
                DescentEntry::Attach | DescentEntry::Park => DescentWitness::Unobserved,
            },
            reprobe_owed: false,
            signal_retries: None,
        }
    }

    /// The deepest currently-Watched ancestor on the descent path. Carries this Profile's `+1
    /// STRUCTURE` [`crate::ContribKey::DescentPrefix`] contribution.
    #[must_use]
    pub const fn current_prefix(&self) -> ResourceId {
        self.current_prefix
    }

    /// Read-only handle to the remaining-path-component chain.
    #[must_use]
    pub const fn remaining_segments(&self) -> &DescentRemaining {
        &self.remaining_segments
    }

    /// Mutable handle to the remaining-path-component chain. Sole callers are the engine's descent
    /// dispatcher (`engine::descent::advance_descent` consumes the head via
    /// [`DescentRemaining::advance`]) and the rewind path (`dispatch_descent_vanished` re-injects
    /// the prefix's segment via [`DescentRemaining::prepend`]).
    pub const fn remaining_segments_mut(&mut self) -> &mut DescentRemaining {
        &mut self.remaining_segments
    }

    /// Why the descent began.
    #[must_use]
    pub const fn entry(&self) -> DescentEntry {
        self.entry
    }

    /// What the descent has observed of its anchor's appearance — see the field doc.
    #[must_use]
    pub const fn witness(&self) -> DescentWitness {
        self.witness
    }

    /// What the last look found at the anchor's own name that no watch is put on.
    #[must_use]
    pub const fn unwatchable(&self) -> Option<UnwatchableKind> {
        self.unwatchable
    }

    /// Record a first-hand observation that the anchor's path is incomplete — a probe observed the
    /// awaited segment absent under the prefix, or holding `unwatchable` at the anchor's own name;
    /// or the prefix itself vanished. An absent intermediate segment implies the anchor absent (a
    /// path cannot complete through a missing directory), so one observation serves every descent
    /// depth. An appearance already witnessed stays witnessed.
    pub const fn note_observed_absent(&mut self, unwatchable: Option<UnwatchableKind>) {
        self.unwatchable = unwatchable;
        if matches!(self.witness, DescentWitness::Unobserved) {
            self.witness = DescentWitness::Absent;
        }
    }

    /// Record that a probe found the awaited segment present. After an observed absence this is an
    /// appearance — the descent saw the anchor's path go from broken to complete, whichever event
    /// (or overflow reseed) triggered the probe. Otherwise it changes nothing: a first observation
    /// finding the segment present cannot tell it from a segment there all along, and claiming an
    /// appearance there would fire on attach-over-existing (restart-safe doctrine).
    pub const fn note_observed_present(&mut self) {
        if matches!(self.witness, DescentWitness::Absent) {
            self.witness = DescentWitness::Appeared;
        }
    }

    /// Record that a signal raced this descent's in-flight probe — set the re-probe-owed latch. The
    /// engine calls this from `on_descent_event` when a prefix event or sensor overflow arrives while
    /// a probe is already outstanding: the in-flight walk may predate the signal, so its response
    /// cannot witness the signal's change. Idempotent — any number of mid-flight signals collapse
    /// to one owed re-probe (the consume is `bool`-valued). See the field doc for why the debt is
    /// latched rather than the signal dropped.
    pub const fn note_reprobe_owed(&mut self) {
        self.reprobe_owed = true;
    }

    /// Consume the re-probe-owed latch, returning whether a debt was outstanding (and clearing it).
    /// The engine calls this once per descent response dispatch: a `true` return means a signal raced
    /// the just-consumed probe and is owed a fresh, postdating probe. The clear is unconditional so
    /// a descent that re-armed inline (advance / rewind already postdate the signal) drops the debt
    /// without a redundant re-probe.
    #[must_use]
    pub const fn take_reprobe_owed(&mut self) -> bool {
        let owed = self.reprobe_owed;
        self.reprobe_owed = false;
        owed
    }

    /// Flag the just-emitted descent probe as signal-bearing — its failure for want of a resource
    /// must re-latch a fresh postdating probe rather than park the descent. The engine calls this
    /// from the single signal-bearing emission choke (`try_emit_descent_probe`). Idempotent on the
    /// count: a repay re-emission while the budget is mid-spend (`Some(n)`) preserves `n` — only a
    /// fresh emission from `None` starts a new budget at `Some(0)`. See the [`Self::signal_retries`]
    /// field doc.
    pub const fn mark_signal_probe(&mut self) {
        if self.signal_retries.is_none() {
            self.signal_retries = Some(0);
        }
    }

    /// Retry budget already spent by the outstanding / last signal-bearing probe, or `None` if that
    /// probe is not signal-bearing. The engine compares it against its retry ceiling to decide
    /// between a bounded re-latch and giving up.
    #[must_use]
    pub const fn signal_retries(&self) -> Option<u8> {
        self.signal_retries
    }

    /// Spend one unit of the signal-bearing retry budget — the engine calls this when it re-latches
    /// `reprobe_owed` for a signal-bearing probe that failed for want of a resource. No-op when not
    /// signal-bearing (the engine only reaches here under a `Some` budget; the guard is pure
    /// defense). Saturating — the engine's ceiling stops the chain long before `u8` overflow.
    pub const fn bump_signal_retry(&mut self) {
        if let Some(retries) = self.signal_retries {
            self.signal_retries = Some(retries.saturating_add(1));
        }
    }

    /// Clear the signal-bearing marker and its spent budget — the outstanding signal-bearing probe
    /// reached a terminal fate (it observed, so the signal's effect is seen; or its retries were
    /// spent and the chain gave up). The next signal-bearing emission earns a fresh `Some(0)`.
    pub const fn clear_signal_probe(&mut self) {
        self.signal_retries = None;
    }

    /// Rewrite the descent's current prefix. Used by the engine's descent dispatcher on forward
    /// advance (the prior prefix's `Ok` response routes here with the newly-Watched child) and by
    /// the rewind path (`Vanished` on the prefix routes here with the parent that just took over
    /// the descent's watch).
    ///
    /// Pairs with the engine's `claim_watch` / `release_watch` calls that maintain the `+1 STRUCTURE`
    /// contribution at the new and old prefixes respectively; the typed mutator pins that the field
    /// only moves under refcount-aware control.
    pub const fn advance_to(&mut self, new_prefix: ResourceId) {
        self.current_prefix = new_prefix;
    }

    /// Arm the descent's single probe slot with a freshly-minted correlation — the **mint** edge of
    /// the descent's linear-probe protocol. The engine calls this when re-probing in place (forward
    /// advance, rewind, event re-trigger); fresh-descent entry instead constructs the slot armed
    /// via [`Self::new`]. Asserts the slot was empty (the response handler or cancel path disarmed
    /// it first) — a double-arm would orphan the prior correlation.
    pub fn arm_probe(&mut self, correlation: ProbeCorrelation) {
        self.probe.arm(correlation);
    }

    /// Identity of the descent's in-flight probe, or `None` if idle — the **read** edge of the
    /// linear-probe protocol. [`crate::ProfileState::probe_correlation`] delegates here for its
    /// descent carrier rather than reaching the private slot.
    #[must_use]
    pub(crate) const fn probe_correlation(&self) -> Option<ProbeCorrelation> {
        self.probe.correlation()
    }

    /// Consume the descent's probe: disarm the slot and return the prior correlation (`None` if
    /// already idle) — the **consume** edge of the linear-probe protocol, dual of
    /// [`Self::arm_probe`].
    ///
    /// Crate-internal by design. The engine-facing "single consume per owner" law remains the `pub`
    /// [`crate::ProfileState::take_probe`], which delegates its descent arm here, so the consume
    /// routes through the typed protocol instead of a raw field and `probe` stays module-private.
    /// Routing-once is unaffected — the engine still sees exactly one consume entry point per owner.
    #[must_use]
    pub(crate) const fn disarm_probe(&mut self) -> Option<ProbeCorrelation> {
        self.probe.disarm()
    }
}

/// Path-component chain from a descent's `current_prefix` down to the anchor.
///
/// Non-emptiness is a type-level invariant: the sole constructor [`DescentRemaining::from_vec`]
/// rejects empty inputs, and the two mutators ([`advance`](Self::advance) and
/// [`prepend`](Self::prepend)) preserve non-emptiness by construction. `CompactString` keeps
/// typical-length names (≤24 bytes) inline, so the per-element advance / rewind avoids the heap for
/// the common path.
///
/// **API discipline.**
/// - [`head`](Self::head) is the next segment under consideration — always present by invariant.
/// - [`is_terminal`](Self::is_terminal) is `true` when only the head remains; the descent dispatcher
///   routes through anchor materialization on this edge and never calls [`advance`](Self::advance).
/// - [`advance`](Self::advance) consumes the head and is debug-asserted non-terminal at call time.
///   The terminal arm has already routed through anchor materialization in production, which ends
///   the `Pending` lifecycle; advance is structurally never reachable there.
/// - [`prepend`](Self::prepend) is the rewind path's mutator: a `Vanished` response on
///   `current_prefix` re-injects the prefix's own segment as the new head while the prefix shifts
///   up one level.
///
/// **Representation.** Components are stored *reverse* of descent order: the logical head (next to
/// consume) is the `Vec`'s last element. The only mutated end is therefore the `Vec`'s O(1) tail —
/// [`advance`](Self::advance) is a `pop`, [`prepend`](Self::prepend) a `push` — instead of the O(N)
/// front shifts a forward-order `Vec` forces (`advance` runs every forward descent step). The
/// reversal is an internal detail: every accessor keeps its logical-order signature and semantics;
/// [`iter`](Self::iter) and the [`Debug`] impl present descent order so diagnostics and tests are
/// unaffected.
#[derive(Eq, PartialEq)]
pub struct DescentRemaining {
    /// Reversed: `inner.last()` is the logical head. Never empty.
    inner: Vec<CompactString>,
}

impl DescentRemaining {
    /// Construct from a `Vec` in descent order. Returns `None` iff `segments` is empty — nothing is
    /// left to descend — preserving the non-empty invariant. The one-time reverse into storage order
    /// is O(depth) on the cold descent-registration path.
    #[must_use]
    pub fn from_vec(segments: Vec<CompactString>) -> Option<Self> {
        if segments.is_empty() {
            None
        } else {
            let mut inner = segments;
            inner.reverse();
            Some(Self { inner })
        }
    }

    /// First (next-to-consume) segment. Always present by invariant.
    #[must_use]
    pub fn head(&self) -> &CompactString {
        // Index the tail (the logical head under the reversed representation) rather than
        // `last().unwrap()` to encode the invariant at the access site — a future maintainer can't
        // weaken `head` to a defensive `Option` without also adjusting the type's construction
        // discipline.
        &self.inner[self.inner.len() - 1]
    }

    /// True iff only the head remains. The descent dispatcher's terminal arm consumes the head via
    /// anchor materialization on this edge and never calls [`Self::advance`].
    #[must_use]
    pub const fn is_terminal(&self) -> bool {
        self.inner.len() == 1
    }

    /// Consume the logical head (pop the reversed `Vec`'s tail). Preserves the non-empty invariant
    /// by debug-asserting non-terminal at entry; release builds clamp on terminal (no-op) rather
    /// than violating the invariant.
    ///
    /// Production callers (`advance_descent` in `specter-engine::descent`) guard the call with
    /// [`is_terminal`](Self::is_terminal) — `dispatch_descent_ok` routes the terminal edge through
    /// anchor materialization, which replaces the `Pending` lifecycle before this method would ever
    /// be reachable on a single-element remaining.
    pub fn advance(&mut self) {
        debug_assert!(
            self.inner.len() >= 2,
            "DescentRemaining::advance called at terminal — caller must \
             check is_terminal() and route to materialization instead",
        );
        if self.inner.len() >= 2 {
            self.inner.pop();
        }
    }

    /// Rewind by one segment: re-inject `segment` as the new logical head (push onto the reversed
    /// `Vec`'s tail). Used by `dispatch_descent_vanished`'s rewind branch, where a `Vanished`
    /// response on `current_prefix` shifts the descent up one level and the vanished prefix's own
    /// segment becomes the next-to-consume component on the way back down.
    pub fn prepend(&mut self, segment: CompactString) {
        self.inner.push(segment);
    }

    /// Iterate the components in descent (logical) order. For test assertions and diagnostics only
    /// — production code uses [`head`](Self::head) / [`is_terminal`](Self::is_terminal).
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = &CompactString> {
        self.inner.iter().rev()
    }
}

impl std::fmt::Debug for DescentRemaining {
    /// Descent (logical) order, hiding the reversed internal storage so diagnostics read the way
    /// the path is consumed.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

/// Lifecycle of a Profile's anchor `watch_demand` contribution.
///
/// Two-state machine:
/// - [`Self::None`] — Profile holds no anchor contribution. Reachable when the Profile is `Pending`
///   (descent prefix carries the STRUCTURE watch instead), `Purged` (a refused watch op purged the
///   claim), or freshly constructed pre-attach.
/// - [`Self::Held`] — Profile contributes `+1` (at its `events` mask) to its anchor's `watch_demand`.
///   Set with that contribution by `Engine::install_anchor_claim` when the anchor goes live (an
///   immediate attach, a descent's terminus); cleared with it on the matching decrement (anchor
///   terminal event, reap, clamp purge).
///
/// Encoded as a sum type so its readers — `release_anchor_claim`, `reap_profile`'s trichotomy, the
/// watch-rejection claim walk — read the lifecycle directly rather than combining a flag with
/// [`ProfileState`]. The trichotomy "materialized / pending / purged" emerges from `(state,
/// anchor_claim)` rather than from a third variant: every release helper treats Purged identically
/// to None (no contribution to drop), so distinguishing them at the type level adds no dispatch
/// information.
#[derive(Debug, Default, Copy, Clone, Eq, PartialEq)]
pub enum AnchorClaim {
    #[default]
    None,
    Held,
}

/// What a burst's view is measured against.
///
/// The tree the last Ok run finished on, its own writes in, or the tree a pin found. The Profile's,
/// not the anchor's: an anchor's loss takes the view and leaves it, so the anchor's return is
/// measured against what it left.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Baseline {
    /// Never read: the watch attached over a tree that was there. Its first view is the baseline
    /// ([`Profile::install_view_dir`]), so a view implies a baseline.
    Unset,
    /// The anchor was seen to appear ([`Profile::note_appeared`]): all its view holds is new.
    Absent,
    /// The tree the last Ok run, or pin, left.
    Snapshot(TreeSnapshot),
}

impl Baseline {
    /// Become `view`, but for `kept`: each path there keeps the state this baseline holds, and the
    /// whole subtree kept leaves it as it is. A file anchor's leaf is kept or not, whole; a
    /// directory's paths are put back by [`crate::keeping`], over this baseline's listing of it.
    fn rebase(&mut self, view: TreeSnapshot, kept: &PathScope, base: &Path) {
        let PathScope::Paths(kept) = kept else {
            return;
        };
        if kept.is_empty() {
            *self = Self::Snapshot(view);
            return;
        }
        // A path is kept where an Effect was handed it, and none is handed before a first view pins.
        if matches!(self, Self::Unset) {
            debug_assert!(false, "a path kept over a baseline never set: {kept:?}");
            return;
        }
        let rebased = match view {
            TreeSnapshot::File(_) if kept.contains(base) => return,
            view @ TreeSnapshot::File(_) => view,
            TreeSnapshot::Dir(listing) => {
                let prior = match &*self {
                    Self::Snapshot(TreeSnapshot::Dir(prior)) => Some(prior),
                    Self::Snapshot(TreeSnapshot::File(_)) | Self::Absent | Self::Unset => None,
                };
                match crate::snapshot::keeping(&listing, prior, kept, base) {
                    Some(listing) => TreeSnapshot::Dir(listing),
                    None => return,
                }
            }
        };
        *self = Self::Snapshot(rebased);
    }
}

/// The anchor's kind and its view, as one sum.
///
/// The discriminant *is* the anchor kind: there is no separately stored `kind` to disagree with the
/// view's variant, and an unclassified anchor holds no view. So the engine's typed probe-dispatch
/// chain is the *only* place kind agreement is decided, and a clear / install sequence cannot leave
/// the pair half-written.
///
/// **`Dir.view` is dual-purpose.** Besides the drift-comparison snapshot, its entries *are* the
/// covered-descendant watch-claim membership set: [`Profile::take_view`] hands the live `Dir`
/// snapshot to the wholesale-deletion walk that releases every per-descendant contribution. A
/// parallel descendant-id collection would duplicate exactly what the snapshot already encodes (and
/// re-introduce the drift surface this sum removes); the live `Dir` snapshot is the single source
/// of that membership.
#[derive(Debug)]
enum AnchorClassification {
    /// Kind not yet known, or cleared at anchor loss.
    Unclassified,
    File {
        view: Option<crate::snapshot::LeafEntry>,
    },
    Dir {
        view: Option<Arc<crate::snapshot::DirSnapshot>>,
    },
}

/// Frozen config identity plus the two caches that are *total functions* of it. Private fields and
/// a sole constructor make "derived once from a frozen identity, never independently writable" a
/// structural property rather than a documented convention. The partition hash is not cached here:
/// the identity arrives already sealed over it ([`ProfileIdentity::config_hash`] is a field read),
/// so a Profile-side mirror would be a second copy of the same key.
///
/// `identity` ([`ProfileIdentity`] = `{config, max_settle, events, hash}`) is the Profile partition
/// key's config half; `exclude_strings` and `has_per_file_fds` are each a pure projection of it,
/// materialised once at [`Self::new`].
#[derive(Debug)]
struct ProfileConfig {
    identity: ProfileIdentity,
    exclude_strings: Arc<[CompactString]>,
    has_per_file_fds: bool,
}

impl ProfileConfig {
    /// Derive both caches from a frozen [`ProfileIdentity`]: `exclude_strings` projects
    /// [`ScanConfig::exclude_globs`](crate::ScanConfig::exclude_globs) in the builder-canonical order
    /// (already sorted by source, so no re-sort; the empty slice for shapes that carry no excludes);
    /// `has_per_file_fds` is true iff the event mask carries CONTENT or METADATA (covered regular
    /// files then need their own FDs).
    fn new(identity: ProfileIdentity) -> Self {
        let has_per_file_fds = identity.events().intersects(ClassSet::CONTENT | ClassSet::METADATA);
        let exclude_strings: Arc<[CompactString]> = identity
            .config()
            .exclude_globs()
            .iter()
            .map(|g| CompactString::from(g.source()))
            .collect();
        Self { identity, exclude_strings, has_per_file_fds }
    }
}

/// The Profile's deferred-release obligations to the Tree refcount aggregate. The pure-step `Tree`
/// has no `Drop` reach, so each obligation is encoded as a cached id/flag here and released
/// explicitly at detach / reap / purge. Drift between this record and the Tree's contribution map
/// is a **Tree refcount leak**, so every write routes through a typed accessor that keeps the cache
/// and the Tree aggregate in lockstep.
///
/// **Scope boundary — do not widen.** This holds *only* the two homeless cached tokens whose sole
/// purpose is deferred release. It deliberately excludes the other two of the four Tree claims, each
/// of which is a side-effect of a primary concern that owns it:
/// - the **descent-prefix** claim *is* `ProfileState::Pending`'s `DescentState::current_prefix`;
///   release routes through the state machine.
/// - the **1-to-N covered-descendant** claims *are* `AnchorClassification::Dir.view`'s entries (the
///   live snapshot is the membership set; [`Profile::take_view`] hands it to the wholesale-deletion
///   walk).
///
/// Co-locating either here would duplicate that state and re-create the exact drift surface this
/// decomposition removes.
#[derive(Debug)]
struct TreeContributions {
    /// "Do I owe `release_watch(resource, ContribKey::Anchor(profile))`?" — the anchor contribution
    /// flag. The reap-time trichotomy (materialized / pending / purged) emerges from `(state,
    /// anchor_claim)`, so this stays orthogonal to the classification sum.
    anchor_claim: AnchorClaim,
    /// Cached parent Resource carrying this Profile's `ContribKey::WatchRootParent` STRUCTURE
    /// contribution. `None` when the anchor is itself a Tree root (root rename detection then
    /// unavailable). Also the anchor-loss recovery channel — deliberately preserved across
    /// `discard_anchor_state`; released only by reap / a refused watch op's purge. A stale cache
    /// here leaks the old parent's `+1`.
    watch_root_parent: Option<ResourceId>,
}

/// How an [`AbsorbWindow`] retires.
///
/// Set by [`Profile::arm_absorb`] from the operator's `absorb` signal: a bare `absorb` (no duration)
/// is [`Self::ConsumeOnFirst`] — a one-shot cover for the single expected replication; `absorb --for
/// <dur>` is [`Self::PersistUntil`] — a time-boxed window covering a run of them.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum AbsorbMode {
    /// Retire on the first *folded fire*. The window clears the moment a would-have-fired burst
    /// folds. A burst whose view equals its baseline would have run nothing, and does **not** consume
    /// it — the window survives for the first burst that would genuinely have fired.
    ConsumeOnFirst,
    /// Persist until `expiry`, folding every fireable burst in between. Untouched by burst completion
    /// — rides across sequential bursts and goes inert by time alone.
    PersistUntil,
}

/// Operator `absorb` window — the per-Profile record of intent that *outlives* individual bursts (a
/// long replication transfer can outlast many settle windows).
///
/// Distinct from the per-burst fold decision (`PreFireBurst::fold_latched`), which is frozen at burst
/// birth and dies with the burst: the window is the *intent*, the latch is one burst's *frozen
/// verdict* of that intent.
///
/// **Plain data.** The lazy-expiry invariant — "a window past its `expiry` is absent" — is enforced
/// by [`Profile`] keeping its `Profile::absorb` field private and live-gating every projection
/// through [`Profile::absorb_window_if_live`] (the lone owner of the `now < expiry` rule, behind
/// both the boolean [`Profile::is_absorb_window_live`] consult and the `show` surface). There is
/// deliberately no `&mut` clear on the inert read: it would break the shared immutable borrow the
/// birth consult takes, and an inert window is harmless (`*_live` is `false`, `show` hides it). No
/// [`crate::TimerId`] backs it — an un-consumed window needs no wake-up to go inert.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct AbsorbWindow {
    /// Wall-clock instant at or past which the window reads inert.
    pub expiry: Instant,
    /// Retirement discipline — see [`AbsorbMode`].
    pub mode: AbsorbMode,
}

/// One stability state machine per `(Resource, ProfileIdentity)`, decomposed into single-concern
/// substructures.
///
/// Every concern is module-private, exposing a typed accessor / transition API — the cross-crate
/// write surface is `Profile`'s `pub fn`s, never a field assignment. The substructures that own a
/// cross-field invariant: `ProfileConfig` (frozen identity ⇒ derived caches), `AnchorClassification`
/// (the kind ⊕ the view), `TreeContributions` (deferred Tree releases — drift = refcount leak). The
/// burst state machine needs no such wrapper: it is the plain module-private [`ProfileState`] field
/// `state`, read via [`Self::state`] and transitioned via [`Self::transition_state`] / the typed-move
/// accessors — its variants (`Idle | Parked | Pending | Active`) and their payloads (`DescentState`,
/// the `ActiveBurst` split) are themselves the single source of every burst invariant. What releases
/// a `Draining` burst is a *fresh query* ([`Self::holds_ancestors`] over the live tree), not a cached
/// counter. A Sub's runs are counted on the Sub ([`crate::FireHistory`]); what a burst decides for
/// every Sub of the Profile — a fold, a conclusion that owed no run — is counted here.
#[derive(Debug)]
pub struct Profile {
    /// The Tree slot this Profile's stability machine anchors at — the slot axis of the `(resource,
    /// config_hash)` partition key.
    ///
    /// **Write-once** at [`Profile::new`]: re-assigning this would desynchronise the anchor slot's
    /// record of the Profile ([`Tree::find_profile`]) and every reader of [`Self::resource`]. The
    /// invariant is held by encapsulation — module-private with no setter — matching the discipline
    /// on [`Self::config`] (`config_hash` is the other half of the partition key, frozen the same
    /// way).
    resource: ResourceId,
    /// Frozen config identity and its derived caches. Read via [`Self::config`] /
    /// [`Self::config_hash`] / [`Self::exclude_strings`] / [`Self::max_settle`] / [`Self::events`]
    /// / [`Self::has_per_file_fds`]; never independently writable (sole constructor
    /// [`ProfileConfig::new`]).
    config: ProfileConfig,
    /// The anchor's kind and its view as one sum; the discriminant *is* the kind, and "no view while
    /// unclassified" holds by construction. `Resource.kind` is a separate Tree-side parallel cache
    /// the engine never consults for the anchor's own kind in any post-attach path.
    anchor: AnchorClassification,
    /// What the view is measured against; it outlives the anchor's loss, which takes the view.
    /// Written by the installs (a first view pins it), [`Self::note_appeared`] and
    /// [`Self::rebase_baseline`].
    baseline: Baseline,
    /// Burst state machine. Module-private; the variant payloads carry every burst invariant by
    /// construction (the [`ActiveBurst`] split type-bans cross-phase field leaks), so no wrapper or
    /// sidecar counter is needed. Read via [`Self::state`], transitioned via
    /// [`Self::transition_state`] / the typed-move accessors. What releases a `Draining` burst is a
    /// fresh query over the live tree ([`Self::holds_ancestors`]), not cached here.
    state: ProfileState,
    /// Deferred-release obligations to the Tree refcount aggregate (`anchor_claim`,
    /// `watch_root_parent`). Drift = refcount leak. Read via [`Self::anchor_claim`] /
    /// [`Self::watch_root_parent`]; written via [`Self::install_anchor_claim_held`] /
    /// [`Self::release_anchor_claim_now`] / [`Self::set_watch_root_parent`] /
    /// [`Self::take_watch_root_parent`].
    contributions: TreeContributions,
    /// Operator `absorb` window, or `None` when no fold is armed. The per-Profile *intent* that
    /// drives each burst's per-burst fold latch: a burst consults it once at birth
    /// ([`Self::is_absorb_window_live`]) to freeze [`PreFireBurst::fold_latched`]. Private — the
    /// lazy-expiry invariant lives here, not on the plain-data [`AbsorbWindow`]. Written only by
    /// [`Self::arm_absorb`] (set + retro-latch the in-flight burst) and [`Self::note_absorb_fold`]
    /// (consume-on-first); read live-gated via [`Self::absorb_window_if_live`] (and its boolean
    /// [`Self::is_absorb_window_live`]), raw via [`Self::absorb_window`].
    absorb: Option<AbsorbWindow>,
    /// Count of folds this Profile has absorbed — the per-Profile mirror of per-Sub fire history
    /// (`Sub::fire_count`). A fold is per-Profile *by construction* (every Sub on a Profile folds
    /// together), so the count lives where its identity is and shares the window's lifetime (both
    /// reset when a config-hash change rebuilds the Profile). Bumped by [`Self::note_absorb_fold`];
    /// read via [`Self::absorb_count`] and projected per-Sub at the `show` boundary.
    absorb_count: u64,
    /// Count of bursts something asked for quiet that concluded on the baseline, owing no run —
    /// `absorb_count`'s twin, the decision being the Profile's as a fold is. Bumped by
    /// [`Self::note_suppressed`]; read via [`Self::suppressed_count`].
    suppressed_count: u64,
    /// What owes a fresh read before the next fire — what a verdict terminal that read nothing
    /// (`Abandon`, a rebase that could not read) parked of what its burst owed a read, surviving
    /// the burst. Without the park, the terminal's evidence dies with the burst and the region it
    /// named mtime-skips against the stale baseline on every later burst: loud once at the terminal,
    /// then silent forever. Written by [`Self::park_burst_evidence`] (consecutive parks union),
    /// drained by [`Self::take_standing_obligation`] at every pre-fire burst birth, which owes it:
    /// every closing read of the next burst reads it, and what that burst is told of it again is
    /// its own announcement. Every park ends its burst and every constructor drains, so it is
    /// non-empty only between a parking terminal and the next burst's birth. Outlives anchor loss
    /// deliberately: what was parked testifies to witnessed-but-unfired activity, so it rightly asks
    /// the recovery Seed for quiet.
    ///
    /// **Recovery rides the next signal, never a poll.** A parked residue still never fires if no
    /// in-mask event ever arrives again — parking converts "lost forever" into "lost until the next
    /// signal". That is the deliberate trade: it is event-driven (no probe drumbeat against a
    /// permanently unreadable region), it preserves the terminal's stop-burning-probes intent, and
    /// it is the architecture's existing posture for [`ProfileState::Parked`] Profiles.
    standing_obligation: PathScope,
}

impl Profile {
    /// Construct a fresh Profile: state `Idle` (no burst-finish directive yet), no view, a baseline
    /// never set, no watch-root parent.
    ///
    /// `identity` ([`ProfileIdentity`] = `{config, max_settle, events, hash}`) is the Profile
    /// partition key's config half, taken by value: it arrives already sealed over its canonical
    /// hash, and `ProfileConfig::new` derives the `exclude_strings` / `has_per_file_fds` projections
    /// from it. There is no path to a Profile with an unset or stale hash.
    ///
    /// `kind` is the anchor's classified shape at construction, projected into the
    /// `AnchorClassification` sum: `None` ⇒ `Unclassified` (a `DescentScaffold` or freshly-`ensure`d
    /// slot; descent materialisation classifies it via [`Self::materialize_anchor`], the first
    /// Seed-Ok via [`Self::install_view_dir`] / [`Self::install_view_file`]); `Some(Dir)` /
    /// `Some(File)` ⇒ a classified anchor with no snapshot or baseline yet (the first probe response
    /// grafts the view). `Some(Unknown)` is defensively dead: `Resource::kind()` maps `Unknown →
    /// None`, so the sole production caller never threads `Some(Unknown)`; the arm is debug-asserted
    /// and degrades to `Unclassified` (the same shape as `None`) in release rather than panicking
    /// or constructing an illegal state.
    #[must_use]
    pub fn new(
        resource: ResourceId, identity: ProfileIdentity, kind: Option<ResourceKind>,
    ) -> Self {
        let anchor = match kind {
            None => AnchorClassification::Unclassified,
            Some(ResourceKind::Dir) => AnchorClassification::Dir { view: None },
            Some(ResourceKind::File) => AnchorClassification::File { view: None },
            Some(ResourceKind::Unknown) => {
                debug_assert!(
                    false,
                    "Profile::new: Resource::kind() yields Unknown→None, never Some(Unknown)",
                );
                AnchorClassification::Unclassified
            }
        };
        Self {
            resource,
            config: ProfileConfig::new(identity),
            anchor,
            baseline: Baseline::Unset,
            state: ProfileState::Idle,
            contributions: TreeContributions {
                anchor_claim: AnchorClaim::None,
                watch_root_parent: None,
            },
            absorb: None,
            absorb_count: 0,
            suppressed_count: 0,
            standing_obligation: PathScope::default(),
        }
    }

    /// Install `snapshot` as the Dir view, classifying an unclassified anchor — the sole writer of
    /// a Dir view. A first view, over a baseline never set, is the baseline too: what the watch
    /// attached over is never run on.
    ///
    /// A `File`-kinded Profile receiving a Dir view is a dispatcher routing breach: the certifier's
    /// kind guard routes it through `lose_anchor` (which clears to `Unclassified`) before any commit,
    /// so the case is dead; `debug_assert!` flags a future bypass, and release builds re-classify
    /// rather than construct an illegal pair.
    pub fn install_view_dir(&mut self, snapshot: Arc<crate::snapshot::DirSnapshot>) {
        debug_assert!(
            !matches!(self.anchor, AnchorClassification::File { .. }),
            "install_view_dir: kind mismatch (File-kinded Profile received a Dir view — \
             dispatcher boundary bypassed)",
        );
        if matches!(self.baseline, Baseline::Unset) {
            self.baseline = Baseline::Snapshot(TreeSnapshot::Dir(Arc::clone(&snapshot)));
        }
        self.anchor = AnchorClassification::Dir { view: Some(snapshot) };
    }

    /// Install `leaf` as the File view — the file twin of [`Self::install_view_dir`], a first view
    /// pinning as the baseline, a `Dir`-kinded Profile the dead dispatcher breach.
    pub fn install_view_file(&mut self, leaf: crate::snapshot::LeafEntry) {
        debug_assert!(
            !matches!(self.anchor, AnchorClassification::Dir { .. }),
            "install_view_file: kind mismatch (Dir-kinded Profile received a File view — \
             dispatcher boundary bypassed)",
        );
        if matches!(self.baseline, Baseline::Unset) {
            self.baseline = Baseline::Snapshot(TreeSnapshot::File(leaf.clone()));
        }
        self.anchor = AnchorClassification::File { view: Some(leaf) };
    }

    /// Move the baseline to the view, but for what the live burst keeps of it: a post-fire burst
    /// keeps what its run failed and, at its rebase's answer, every path its residual holds
    /// ([`PostFireBurst::residual`]), each such path keeping the state the baseline holds there,
    /// and the whole subtree kept leaving the baseline as it is; at any other moment — a pin —
    /// nothing is kept. `base` is the anchor's path, which those paths are read under.
    ///
    /// The anchor holds a view wherever it is called, and it is never called on a looping arm: an
    /// anchor's return keeps what it is measured against until a burst concludes.
    pub fn rebase_baseline(&mut self, base: &Path) {
        let kept = match &self.state {
            ProfileState::Active(ActiveBurst::PostFire(burst), _) => burst.kept(),
            ProfileState::Active(ActiveBurst::PreFire(_), _)
            | ProfileState::Idle
            | ProfileState::Parked
            | ProfileState::Pending(_) => Cow::Owned(PathScope::default()),
        };
        let Some(view) = self.view() else {
            debug_assert!(false, "rebase_baseline: no view to move the baseline to");
            return;
        };
        self.baseline.rebase(view, &kept, base);
    }

    /// The anchor was seen to appear: a baseline never set is absence, so all the anchor holds is
    /// new. Any other stands: an anchor that returns is measured against what it left.
    pub fn note_appeared(&mut self) {
        if matches!(self.baseline, Baseline::Unset) {
            self.baseline = Baseline::Absent;
        }
    }

    /// Clear the anchor's classification at its loss: the kind and the view go, and the baseline
    /// stands, for the return to be measured against. Idempotent. Inverse of
    /// [`Self::materialize_anchor`].
    pub fn clear_anchor_classification(&mut self) {
        self.anchor = AnchorClassification::Unclassified;
    }

    /// Atomically install a descent-materialised anchor: transition `Pending → Idle` and classify
    /// the anchor with the discovered `kind`, holding no view yet; the baseline stands. Reached only
    /// through [`ProfileMap::materialize_anchor`] (which reconciles the carrier count across the
    /// `Pending → Idle` edge). The anchor claim is not written here: the engine installs it together
    /// with its Tree contribution, in the same step, before it launches the Seed burst — the `Idle`
    /// written here is a structural intermediate, never observed. Both writes run under one `&mut
    /// self` so no reader sees a partial one. Inverse of [`Self::clear_anchor_classification`].
    ///
    /// Debug-asserts the fresh-materialisation preconditions (`state == Pending`, no claim, anchor
    /// `Unclassified`); release builds compile the asserts out and still classify atomically.
    pub fn materialize_anchor(&mut self, kind: ResourceKind) {
        debug_assert!(
            matches!(self.state, ProfileState::Pending(_)),
            "materialize_anchor: state must be Pending (was {:?})",
            self.state.discriminant(),
        );
        debug_assert!(
            matches!(self.contributions.anchor_claim, AnchorClaim::None),
            "materialize_anchor: anchor_claim must be None",
        );
        debug_assert!(
            matches!(self.anchor, AnchorClassification::Unclassified),
            "materialize_anchor: anchor must be Unclassified (already classified)",
        );
        self.state = ProfileState::Idle;
        self.anchor = match kind {
            ResourceKind::Dir => AnchorClassification::Dir { view: None },
            ResourceKind::File => AnchorClassification::File { view: None },
            ResourceKind::Unknown => {
                debug_assert!(
                    false,
                    "materialize_anchor: kind Unknown (descent feeds a real dirent kind)",
                );
                AnchorClassification::Unclassified
            }
        };
        self.debug_assert_anchor_coherent();
    }

    /// Debug-time coherence tripwire for the multi-field classification coordinators (this
    /// `materialize_anchor` and the engine's `discard_anchor_state`).
    ///
    /// The snapshot-shape invariant (`kind ⇔ view` variant) is *structural* — no representable
    /// `AnchorClassification` violates it, so there is nothing to check there. What remains is the
    /// cross-axis invariants the type system does not cover, asserted here so a future coordinator
    /// that leaves a `Pending` / `Parked` Profile classified (or holding the anchor claim) trips at
    /// the write site rather than latently at the next dispatch / reap:
    /// - `Pending ⇒ Unclassified` — during descent the anchor is not probed; the descent prefix,
    ///   not the anchor, carries the watch.
    /// - `Pending ⇒ ¬AnchorClaim::Held` — the descent prefix carries the STRUCTURE watch; the anchor
    ///   claim is installed only at materialisation. (`reap_profile`'s trichotomy depends on this.)
    /// - `Parked ⇒ Unclassified ∧ ¬AnchorClaim::Held` — the mirror pair: a park is anchorless rest,
    ///   entered only after `discard_anchor_state` (or from a `Pending` descent, where the pair
    ///   already held), so a classified or claim-holding park is a coordinator regression.
    pub fn debug_assert_anchor_coherent(&self) {
        if matches!(self.state, ProfileState::Pending(_) | ProfileState::Parked) {
            debug_assert!(
                matches!(self.anchor, AnchorClassification::Unclassified),
                "anchor coherence: a {:?} Profile must be Unclassified",
                self.state.discriminant(),
            );
            debug_assert!(
                matches!(self.contributions.anchor_claim, AnchorClaim::None),
                "anchor coherence: a {:?} Profile must not hold the anchor claim",
                self.state.discriminant(),
            );
        }
    }

    /// General-purpose **push** `state` writer: installs the given `new` and returns the prior via
    /// `mem::replace`. Reached (through [`ProfileMap::transition_state`]) by the
    /// install-a-given-state paths — `start_seed_burst` / `start_standard_burst` / descent
    /// materialisation / the claims-ledger Idle reset — which discard the returned prior, relying
    /// only on its drop (the claims reset drops a disarmed `Pending` descent this way). The
    /// **transform** dual — compute `new` from the *consumed* prior, for the typed fire-boundary
    /// moves — is [`Self::map_state`]. Preconditions live at the engine boundary (its `require`
    /// gate), not here.
    ///
    /// [`Self::materialize_anchor`] is the single documented bypass — a two-field atomic `Pending →
    /// (Idle, classified)` write; [`ProfileMap::materialize_anchor`] is its counter-reconciling
    /// wrapper (the bypass is a genuine `Pending → Idle` carrier-count edge).
    pub const fn transition_state(&mut self, new: ProfileState) -> ProfileState {
        std::mem::replace(&mut self.state, new)
    }

    /// Transform `state` in place: extract the prior by value, hand it to `transform`, and install
    /// the [`ProfileState`] `transform` returns (alongside its auxiliary `R`, threaded back out).
    /// The **transform** dual of [`Self::transition_state`]'s **push** — for the callers that must
    /// *consume* the prior to compute the new: the typed fire move [`PreFireBurst::into_post_fire`],
    /// a restart born from what a burst left ([`crate::Residual::into_pre_fire`]) and the burst-end
    /// `finish_burst_to_idle`. `transition_state` cannot serve them — it wants `new` up front, but
    /// `new = transform(prior)` needs `prior` extracted first.
    ///
    /// The `Idle` the `mem::replace` parks while `transform` runs is never observed: the engine step
    /// is synchronous and single-threaded, and `transform`'s returned state overwrites it before
    /// this returns. A panic inside `transform` would leave `state == Idle` with the prior burst
    /// dropped — but in release the typed moves don't panic, and the swap-to-Idle dance this replaces
    /// had the identical property, so no regression and no `catch_unwind`.
    ///
    /// Not `const` — it invokes `transform`, which `const fn` cannot; `transition_state` stays
    /// `const`. Preconditions live at the engine boundary, not here.
    pub fn map_state<R>(&mut self, transform: impl FnOnce(ProfileState) -> (ProfileState, R)) -> R {
        let prior = std::mem::replace(&mut self.state, ProfileState::Idle);
        let (new, auxiliary) = transform(prior);
        self.state = new;
        auxiliary
    }

    /// Install the anchor claim — the one writer of [`AnchorClaim::Held`]. Idempotent against `Held`.
    /// Production caller: `Engine::install_anchor_claim`, which writes the claim's Tree contribution
    /// with it.
    pub const fn install_anchor_claim_held(&mut self) {
        self.contributions.anchor_claim = AnchorClaim::Held;
    }

    /// Release the anchor claim. Idempotent against `None`. Production caller:
    /// `Engine::release_anchor_claim`, which wraps this with the Tree-side `release_watch`.
    pub const fn release_anchor_claim_now(&mut self) {
        self.contributions.anchor_claim = AnchorClaim::None;
    }

    /// The cached watch-root parent Resource, if this Profile owes a `ContribKey::WatchRootParent`
    /// STRUCTURE contribution there. `None` for a root anchor. Read seam over the release-ledger
    /// field; `Engine::install_watch_root_parent_claim` uses it for its idempotence check,
    /// `classify_event_carriers` for the anchor-recovery channel.
    #[must_use]
    pub const fn watch_root_parent(&self) -> Option<ResourceId> {
        self.contributions.watch_root_parent
    }

    /// Cache the watch-root parent id. The single write seam, wrapped by
    /// `Engine::install_watch_root_parent_claim` (which also installs the Tree-side contribution).
    /// Plain set — idempotence is the engine wrapper's concern, not duplicated here.
    pub const fn set_watch_root_parent(&mut self, parent: ResourceId) {
        self.contributions.watch_root_parent = Some(parent);
    }

    /// Take the cached watch-root parent, clearing it — the symmetric deferred-release primitive
    /// (`Engine::release_watch_root_parent_claim` keys the `release_watch` removal off the returned
    /// id). Idempotent: a second call returns `None`.
    pub const fn take_watch_root_parent(&mut self) -> Option<ResourceId> {
        self.contributions.watch_root_parent.take()
    }

    /// Borrow the pre-fire burst payload iff `state == Active(PreFire(_), _)` — the `&self` mirror
    /// of [`Self::pre_fire_burst_mut`]. A read of the state's structural shape, never a transition;
    /// the engine's pre-fire dispatch reads (the [`PreFirePhase::Verifying`] target, the window a
    /// conclusion counts by) route through this instead of re-matching `state()` inline.
    #[must_use]
    pub const fn pre_fire_burst(&self) -> Option<&PreFireBurst> {
        match &self.state {
            ProfileState::Active(ActiveBurst::PreFire(burst), _) => Some(burst),
            _ => None,
        }
    }

    /// Borrow the pre-fire burst payload iff `state == Active(PreFire(_), _)` — a read of the state's
    /// structural shape, *not* a variant transition (the variant-level move still routes through
    /// [`Self::transition_state`]). Sole production caller surface: `burst.rs` named helpers — the
    /// single-source-of-mutation rule for `Active(_)` phase fields, inherited by the symmetric
    /// [`Self::post_fire_burst_mut`].
    pub const fn pre_fire_burst_mut(&mut self) -> Option<&mut PreFireBurst> {
        match &mut self.state {
            ProfileState::Active(ActiveBurst::PreFire(burst), _) => Some(burst),
            _ => None,
        }
    }

    /// Borrow the post-fire burst payload iff `state == Active(PostFire(_), _)` — the `&self` mirror
    /// of [`Self::post_fire_burst_mut`], symmetric with [`Self::pre_fire_burst`].
    #[must_use]
    pub const fn post_fire_burst(&self) -> Option<&PostFireBurst> {
        match &self.state {
            ProfileState::Active(ActiveBurst::PostFire(burst), _) => Some(burst),
            _ => None,
        }
    }

    /// Symmetric with [`Self::pre_fire_burst_mut`] for the post-fire payload.
    pub const fn post_fire_burst_mut(&mut self) -> Option<&mut PostFireBurst> {
        match &mut self.state {
            ProfileState::Active(ActiveBurst::PostFire(burst), _) => Some(burst),
            _ => None,
        }
    }

    /// Borrow the state machine. The universal read path — every `&self` [`ProfileState`] projection
    /// (`discriminant`, `burst_finish`, `detach_lifecycle`, `timer_token`, `is_draining`,
    /// `descent_state`) routes through this.
    #[must_use]
    pub const fn state(&self) -> &ProfileState {
        &self.state
    }

    /// Whether this Profile holds its covering ancestors' fire back: its burst runs a command, or
    /// may. Past its fire it does, whatever fired it, until the burst ends; a restart is in place,
    /// so the hold carries into it. Before its fire it does where something asked it for quiet
    /// ([`PreFireBurst::opened`]), unless nothing it concludes can run one: a pattern's burst
    /// reconciles its matches, a zombie's ([`BurstFinish::Reap`]) has no Sub, and one born under
    /// `absorb` ([`ProfileState::is_fold_latched`]) folds.
    ///
    /// A hold that drops before its burst ends — its last Sub detached, or `absorb` armed while it
    /// settles — is swept by nothing: an ancestor already draining for it is released at that burst's
    /// end, as while it held.
    #[must_use]
    pub fn holds_ancestors(&self) -> bool {
        match &self.state {
            ProfileState::Active(ActiveBurst::PostFire(_), _) => true,
            ProfileState::Active(ActiveBurst::PreFire(burst), BurstFinish::ReturnToIdle) => {
                burst.opened.is_some()
                    && !burst.fold_latched.is_latched()
                    && self.config().match_chain().is_none()
            }
            ProfileState::Active(ActiveBurst::PreFire(_), BurstFinish::Reap { .. })
            | ProfileState::Idle
            | ProfileState::Parked
            | ProfileState::Pending(_) => false,
        }
    }

    #[must_use]
    pub const fn anchor_claim(&self) -> AnchorClaim {
        self.contributions.anchor_claim
    }

    /// Anchor kind discriminant — the sum's variant projected back to the engine's
    /// `Option<ResourceKind>` shape. `Unclassified ⇒ None`; `File ⇒ Some(File)`; `Dir ⇒ Some(Dir)`.
    #[must_use]
    pub const fn kind(&self) -> Option<ResourceKind> {
        match &self.anchor {
            AnchorClassification::Unclassified => None,
            AnchorClassification::File { .. } => Some(ResourceKind::File),
            AnchorClassification::Dir { .. } => Some(ResourceKind::Dir),
        }
    }

    /// The Profile's user-declared event-class mask. Invariant for the Profile's lifetime (folds
    /// into `config_hash`). Stable read seam over the frozen identity.
    #[must_use]
    pub const fn events(&self) -> ClassSet {
        self.config.identity.events()
    }

    /// The frozen [`ScanConfig`] half of the Profile identity. Borrow for the named scope predicates
    /// (`accepts*` / `descends_into` coverage reads, the witness-class requirement) — consumers never
    /// destructure the shape. Not `const`: the read derefs through the identity's `Arc`. The probe
    /// wire takes the sharing handle via [`Self::config_shared`] instead.
    #[must_use]
    pub fn config(&self) -> &ScanConfig {
        self.config.identity.config()
    }

    /// The same frozen [`ScanConfig`] behind its sharing handle — for the probe-emission choke, which
    /// ships the config cross-thread on `ProbeRequest::Subtree` as a refcount bump. Every in-engine
    /// reader borrows through [`Self::config`] instead.
    #[must_use]
    pub const fn config_shared(&self) -> &Arc<ScanConfig> {
        self.config.identity.config_shared()
    }

    /// The Tree slot this Profile anchors at — the slot axis of the `(resource, config_hash)`
    /// partition key. Write-once at [`Self::new`]; see the field rustdoc for the load-bearing
    /// invariant.
    #[must_use]
    pub const fn resource(&self) -> ResourceId {
        self.resource
    }

    /// The lifetime-stable canonical config hash — the config axis of the `(resource, config_hash)`
    /// partition key. A read through the frozen identity, which seals the hash when it is built.
    #[must_use]
    pub const fn config_hash(&self) -> u64 {
        self.config.identity.config_hash()
    }

    /// The settle-deadline ceiling — the identity half of the burst timings (folds into
    /// `config_hash`; invariant for the Profile's lifetime, in deliberate contrast to the mutable
    /// `settle`).
    #[must_use]
    pub const fn max_settle(&self) -> Duration {
        self.config.identity.max_settle()
    }

    /// True iff covered Leaves need their own FDs (the event mask carries CONTENT or METADATA).
    /// Invariant for the Profile's lifetime — the reconciler reads it to decide per-file watch
    /// installation.
    #[must_use]
    pub const fn has_per_file_fds(&self) -> bool {
        self.config.has_per_file_fds
    }

    /// The classes of the shape's proof object ([`ScanConfig::proof_classes`]) the events mask does
    /// not announce: none where a watch speaks for each entry it is on. In each it holds, no watch
    /// speaks for any entry — every leaf, without `content`; every listing, without `structure`.
    /// The composition of the two frozen identity halves; it holds no shape knowledge itself. Not
    /// `const`: reads the shape through [`Self::config`]'s `Arc` deref.
    #[must_use]
    pub fn unannounced(&self) -> ClassSet {
        self.config().proof_classes() - self.events()
    }

    /// The substitution-side projection of `ScanConfig.exclude` (source strings, builder-canonical
    /// order). Returned by reference so the effect emitter `Arc::clone`s it rather than rebuilding.
    #[must_use]
    pub const fn exclude_strings(&self) -> &Arc<[CompactString]> {
        &self.config.exclude_strings
    }

    /// The baseline ([`Baseline`]).
    #[must_use]
    pub const fn baseline(&self) -> &Baseline {
        &self.baseline
    }

    /// Borrow the baseline's listing where it is a directory's — discovery's prior, symmetric with
    /// [`Self::view_dir`].
    #[must_use]
    pub const fn baseline_dir(&self) -> Option<&Arc<crate::snapshot::DirSnapshot>> {
        match &self.baseline {
            Baseline::Snapshot(TreeSnapshot::Dir(listing)) => Some(listing),
            Baseline::Snapshot(TreeSnapshot::File(_)) | Baseline::Absent | Baseline::Unset => None,
        }
    }

    /// Whether the view differs from the baseline: from absence always, from a tree by hash. A view
    /// implies a baseline, a first view pinning it; with no view nothing differs.
    #[must_use]
    pub fn differs(&self) -> bool {
        match &self.baseline {
            Baseline::Absent => self.has_view(),
            Baseline::Snapshot(tree) => {
                self.view_hash().is_some_and(|view_hash| view_hash != tree.hash())
            }
            Baseline::Unset => false,
        }
    }

    /// The view's diff against the baseline: against a tree, [`crate::diff_tree`]'s; against absence,
    /// every entry the view holds, created. A Profile with no view has nothing to diff.
    #[must_use]
    pub fn net_diff(&self) -> Diff {
        let Some(view) = self.view() else {
            return Diff::default();
        };
        match (&self.baseline, &view) {
            (Baseline::Snapshot(tree), view) => crate::snapshot::diff_tree(tree, view),
            (Baseline::Absent | Baseline::Unset, TreeSnapshot::Dir(listing)) => {
                Diff::all_created(listing)
            }
            (Baseline::Absent | Baseline::Unset, TreeSnapshot::File(leaf)) => {
                crate::snapshot::diff_leaf(None, leaf)
            }
        }
    }

    /// The live view as an owned [`TreeSnapshot`]. Minted on demand (Arc bump for Dir, copy for File)
    /// — the sum cannot lend a `&TreeSnapshot` it does not store in that shape. Hot Dir readers that
    /// only need the inner `Arc` should prefer [`Self::view_dir`] (no re-wrap); presence-only readers
    /// [`Self::has_view`]; hash-only readers [`Self::view_hash`].
    #[must_use]
    pub fn view(&self) -> Option<TreeSnapshot> {
        match &self.anchor {
            AnchorClassification::Unclassified => None,
            AnchorClassification::File { view } => view.clone().map(TreeSnapshot::File),
            AnchorClassification::Dir { view } => view.clone().map(TreeSnapshot::Dir),
        }
    }

    /// Borrow the live Dir view's `Arc` directly — the reconcile / probe hot path that wants
    /// `Arc::clone`, not an owned `TreeSnapshot` re-wrap. `None` for File-kinded, Unclassified, or
    /// view-less anchors.
    #[must_use]
    pub const fn view_dir(&self) -> Option<&Arc<crate::snapshot::DirSnapshot>> {
        match &self.anchor {
            AnchorClassification::Dir { view: Some(listing) } => Some(listing),
            _ => None,
        }
    }

    /// Borrow the live File view — the [`Self::view_dir`] of a file anchor. `None` for Dir-kinded,
    /// Unclassified, or view-less anchors.
    #[must_use]
    pub const fn view_file(&self) -> Option<&crate::snapshot::LeafEntry> {
        match &self.anchor {
            AnchorClassification::File { view: Some(leaf) } => Some(leaf),
            _ => None,
        }
    }

    /// The live view's anchor-rooted hash — the hash-only complement of [`Self::view`] (no
    /// `TreeSnapshot` re-wrap). `Unclassified` and a view-less anchor both yield `None`.
    #[must_use]
    pub fn view_hash(&self) -> Option<u128> {
        match &self.anchor {
            AnchorClassification::Unclassified => None,
            AnchorClassification::File { view } => {
                view.as_ref().map(crate::snapshot::LeafEntry::leaf_hash)
            }
            AnchorClassification::Dir { view } => view.as_ref().map(|listing| listing.dir_hash()),
        }
    }

    /// Whether a live view is present, without minting (or `Arc`-bumping) one. The zero-cost presence
    /// check for readers that branch on "has the anchor been read yet?" rather than consuming the
    /// snapshot.
    #[must_use]
    pub const fn has_view(&self) -> bool {
        matches!(
            &self.anchor,
            AnchorClassification::File { view: Some(_) }
                | AnchorClassification::Dir { view: Some(_) }
        )
    }

    /// Whether this Profile can possibly *carry* an `FsEvent` dispatch responsibility — the
    /// membership predicate of [`ProfileMap`]'s `nonsteady` carrier count, and the single source
    /// both that counter's delta and its debug full-scan tripwire read.
    ///
    /// A carrier is either a `Pending` descent (`current_prefix == R`) or a `Parked` Profile
    /// (recovery via `watch_root_parent == Some(R)` or its own co-claimed anchor slot). This is a
    /// **pure state predicate** over exactly those two variants: every true carrier satisfies it
    /// (soundness — the count-gate never under-counts; a channel-less park is counted too, a sound
    /// over-approximation), and it is *tight* in the dimension that matters — a healthy `Idle`
    /// Profile and a steady `Active` burst are excluded, so a quiet watcher coexisting with a storm
    /// does not pin the count above zero.
    ///
    /// Because the predicate reads only `state`, every edge flows through the [`ProfileMap`]
    /// chokepoints: [`ProfileMap::transition_state`] / [`ProfileMap::map_state`] (the push and
    /// transform writers) and [`ProfileMap::materialize_anchor`] (the wrapper over
    /// [`Profile::materialize_anchor`]'s three-field atomic write, whose `Pending → Idle` move is a
    /// genuine `true → false` counting edge). [`ProfileMap::attach`] / [`ProfileMap::detach`] derive
    /// the membership edges from the predicate directly.
    #[must_use]
    pub const fn is_nonsteady(&self) -> bool {
        matches!(self.state, ProfileState::Pending(_) | ProfileState::Parked)
    }

    /// Mutable descent payload — thin delegator to [`ProfileState::descent_state_mut`].
    pub const fn descent_state_mut(&mut self) -> Option<&mut DescentState> {
        self.state.descent_state_mut()
    }

    /// Disarm this Profile's in-flight probe and return its prior correlation — thin delegator to
    /// [`ProfileState::take_probe`], joining the in-place state-mutator family beside
    /// [`Self::descent_state_mut`] / [`Self::mark_deferred_reap`].
    #[must_use]
    pub const fn take_probe(&mut self) -> Option<ProbeCorrelation> {
        self.state.take_probe()
    }

    /// Mark the Active burst its last Sub left, `settle` being that Sub's. `true` iff the mark landed
    /// (Active). Delegates to [`ProfileState::mark_deferred_reap`].
    #[must_use]
    pub const fn mark_deferred_reap(&mut self, settle: Duration) -> bool {
        self.state.mark_deferred_reap(settle)
    }

    /// Revive a zombie burst (`Reap → ReturnToIdle`). `true` iff a zombie was revived. Delegates to
    /// [`ProfileState::clear_deferred_reap`].
    #[must_use]
    pub const fn clear_deferred_reap(&mut self) -> bool {
        self.state.clear_deferred_reap()
    }

    /// Count the completion of the Effect minted `correlation`, which failed as `failure` says or
    /// exited Ok, toward the run the Profile awaits — pure delegation through the state machine to
    /// the [`PostFireBurst`] whose [`crate::Run`] is the count's one writer.
    #[must_use]
    pub fn note_effect_completion(
        &mut self, correlation: CorrelationId, failure: Option<(Termination, PathScope)>,
    ) -> AwaitVerdict {
        self.state.note_effect_completion(correlation, failure)
    }

    /// Park what the live burst owes a read in the standing obligation, unioned onto what is already
    /// parked; outside an active burst there is none. The cat-(b) edge of the verdict terminals that
    /// read nothing (`Abandon`, a rebase that could not read): the next pre-fire burst drains it
    /// ([`Self::take_standing_obligation`]) and re-proves it.
    pub fn park_burst_evidence(&mut self) {
        let evidence = self.state.take_burst_evidence();
        self.standing_obligation.union(evidence);
    }

    /// Take what the live burst leaves the burst it restarts ([`crate::Residual`]); outside an active
    /// burst there is none. The edge of the end of a burst a walk or a conclusion ended, which
    /// restarts from it or finishes, so the emptied burst feeds no other read.
    #[must_use]
    pub fn take_burst_residual(&mut self) -> Residual {
        self.state.take_burst_residual()
    }

    /// What owes a fresh read before the next fire — see the field doc.
    #[must_use]
    pub const fn standing_obligation(&self) -> &PathScope {
        &self.standing_obligation
    }

    /// Drain the standing obligation, leaving it empty — called at every pre-fire burst birth
    /// (`start_standard_burst`, `start_seed_burst`, a restart), whose burst owes it. Draining into
    /// a Seed is a semantic feature, not defensive padding: what was parked is the witnessed-activity
    /// testimony that opens a post-loss recovery Seed's window at its birth, so it proves quiet
    /// before it concludes — a genuinely cold attach has nothing parked by construction (fresh
    /// Profile).
    #[must_use]
    pub fn take_standing_obligation(&mut self) -> PathScope {
        std::mem::take(&mut self.standing_obligation)
    }

    /// Arm (or re-arm) the operator `absorb` window **and** retro-latch any in-flight pre-fire burst
    /// — one operation for one operator event. Arming while a pre-fire burst is already batching
    /// the replication's events must fold that burst too (the reverse race: events arrive before
    /// the signal), so the set and the retro-latch are inseparable. The latch delegates through
    /// [`ProfileState::latch_fold`] — a no-op unless `Active(PreFire)`, since `Idle` / `Pending` /
    /// post-fire have no pre-fire consequence to override; the window still stands for the next
    /// burst's birth consult.
    ///
    /// **Last-writer-wins, idempotent latch.** A re-arm overwrites the window wholesale and re-drives
    /// the set-only latch; a burst born under the prior window stays latched and folds per the
    /// *current* window's mode at fold time ([`Self::note_absorb_fold`] reads the live mode).
    pub const fn arm_absorb(&mut self, expiry: Instant, mode: AbsorbMode) {
        self.absorb = Some(AbsorbWindow { expiry, mode });
        self.state.latch_fold();
    }

    /// Record one absorbed fold: bump the per-Profile count and, for a live
    /// [`AbsorbMode::ConsumeOnFirst`] window, retire it. One operation for one fold event — the
    /// consolidation mirroring `SubRegistry::record_fired`'s bump-and-stamp.
    ///
    /// The count bumps **unconditionally**: the fold happened, even if the window already went inert
    /// by time between the burst's birth consult and this fold (the latch, frozen at birth, still
    /// folds). The consume guards on a live `ConsumeOnFirst` window and reads the **current** mode,
    /// so a burst born under an old mode retires per the operator's latest intent. Saturating, to
    /// bound at `u64::MAX` rather than wrap.
    pub const fn note_absorb_fold(&mut self) {
        self.absorb_count = self.absorb_count.saturating_add(1);
        if matches!(self.absorb, Some(AbsorbWindow { mode: AbsorbMode::ConsumeOnFirst, .. })) {
            self.absorb = None;
        }
    }

    /// Borrow the armed window **iff it is live** at `now` (`now < expiry`) — the lone owner of the
    /// liveness predicate. Both the burst-birth consult ([`Self::is_absorb_window_live`]) and the
    /// `show` projection derive from this, so `now < expiry` is written in exactly one place, not
    /// re-implemented at the projection site across the crate boundary. An expired window reads
    /// `None` without being cleared — lazy expiry, no `&mut`, so the read composes inside the shared
    /// immutable birth borrow.
    #[must_use]
    pub fn absorb_window_if_live(&self, now: Instant) -> Option<&AbsorbWindow> {
        self.absorb.as_ref().filter(|w| now < w.expiry)
    }

    /// The burst-birth consult: `true` iff a window is live at `now` — the boolean projection of
    /// [`Self::absorb_window_if_live`]. The single read that freezes `PreFireBurst::fold_latched`
    /// at construction.
    #[must_use]
    pub fn is_absorb_window_live(&self, now: Instant) -> bool {
        self.absorb_window_if_live(now).is_some()
    }

    /// Borrow the armed window **without** live-gating — the raw, lossless accessor for tests and
    /// inspection that must tell an inert-but-uncleared window apart from no window. Production
    /// projection live-gates through [`Self::absorb_window_if_live`]; this exposes an expired window
    /// too. `None` iff no window is currently armed.
    #[must_use]
    pub const fn absorb_window(&self) -> Option<&AbsorbWindow> {
        self.absorb.as_ref()
    }

    /// Count of folds this Profile has absorbed — projected per-Sub at the `show` boundary alongside
    /// the per-Sub fire counters.
    #[must_use]
    pub const fn absorb_count(&self) -> u64 {
        self.absorb_count
    }

    /// The live burst concluded on the baseline and ran nothing: where something asked it for quiet
    /// — an event, an appearance, evidence an earlier burst parked — count it. A first read's pin,
    /// a reseed over an unchanged tree and a join asked nothing, and count nothing.
    pub fn note_suppressed(&mut self) {
        if self.pre_fire_burst().is_some_and(|burst| burst.opened.is_some()) {
            self.suppressed_count = self.suppressed_count.saturating_add(1);
        }
    }

    /// Count of bursts that something asked for quiet and that owed no run — projected per-Sub at
    /// the `list` and `show` boundaries, as [`Self::absorb_count`] is.
    #[must_use]
    pub const fn suppressed_count(&self) -> u64 {
        self.suppressed_count
    }

    /// Take the live view, leaving the arm's `view` `None` and the baseline untouched — the
    /// covered-descendant claim-release primitive. The returned `Dir` snapshot's entries *are* the
    /// descendant membership set the caller (`Engine::release_descendant_claim`) walks via wholesale
    /// deletion. Idempotent (a second call finds `None`); `File` has no descendants and
    /// `Unclassified` has no snapshot, both short-circuit to `None`. Not subsumed by
    /// [`Self::clear_anchor_classification`]: it runs first and is also called standalone from the
    /// `dispatch_*_vanished/failed` + `reap_profile` sites.
    pub fn take_view(&mut self) -> Option<TreeSnapshot> {
        match &mut self.anchor {
            AnchorClassification::Dir { view } => view.take().map(TreeSnapshot::Dir),
            AnchorClassification::File { view } => view.take().map(TreeSnapshot::File),
            AnchorClassification::Unclassified => None,
        }
    }
}

#[derive(Debug, Default)]
pub struct ProfileMap {
    profiles: SlotMap<ProfileId, Profile>,
    /// Live count of Profiles satisfying [`Profile::is_nonsteady`] — the O(1) carrier gate the engine
    /// reads before the O(P) `classify_event_carriers` scan. `is_nonsteady` is a pure `state`
    /// predicate (`Pending ∨ Parked`), so it is maintained at exactly the `state` chokepoints:
    /// [`Self::attach`] / [`Self::detach`] (the membership edges), [`Self::transition_state`] and
    /// [`Self::map_state`] (the push and transform `state` writers), and [`Self::materialize_anchor`]
    /// (the wrapper over [`Profile::materialize_anchor`]'s `transition_state` bypass — a true
    /// `Pending → Idle` counting edge). A debug full-scan tripwire in
    /// `Engine::classify_event_carriers` is the desync net: a missed `+` (under-count) would
    /// false-skip a real carrier and is caught there; a missed `−` (over-count) only degrades the
    /// gate to the status-quo scan (perf, never correctness).
    nonsteady: usize,
}

impl ProfileMap {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert a fresh Profile and record it on its anchor's slot, where [`Tree::find_profile`] finds
    /// it. Caller has verified that lookup returns `None` for `(profile.resource,
    /// profile.config_hash)`; a debug-build assertion guards against repeat.
    ///
    /// Panics if `profile.resource` is stale (no live Tree slot). The Engine must construct the
    /// Resource before attaching a Profile to it.
    pub fn attach(&mut self, tree: &mut Tree, profile: Profile) -> ProfileId {
        let resource = profile.resource;
        let config_hash = profile.config_hash();
        // Derived from the actual birth state, not assumed: a fresh `Profile::new` is `Idle` with
        // the anchor absent (nonsteady), but reading the predicate keeps `nonsteady` exact even if
        // a future construction path births a different state.
        let born_nonsteady = profile.is_nonsteady();
        debug_assert!(
            tree.find_profile(resource, config_hash).is_none(),
            "ProfileMap::attach called twice for one (resource, config_hash)",
        );
        let id = self.profiles.insert(profile);
        if born_nonsteady {
            self.nonsteady += 1;
        }
        tree.get_mut(resource)
            .expect("ProfileMap::attach: resource has no live Tree slot")
            .profiles
            .push((config_hash, id));
        id
    }

    /// Remove a Profile and its anchor slot's record of it. The caller is responsible for any
    /// subsequent `tree.try_reap(resource)` once it confirms no other anchors remain.
    pub fn detach(&mut self, tree: &mut Tree, id: ProfileId) -> Option<Profile> {
        let profile = self.profiles.remove(id)?;
        if profile.is_nonsteady() {
            self.nonsteady = self.nonsteady.saturating_sub(1);
        }
        if let Some(resource) = tree.get_mut(profile.resource) {
            resource.profiles.retain(|(_, anchored)| *anchored != id);
        }
        Some(profile)
    }

    /// Live carrier-eligibility count — the O(1) value `Engine::classify_event_carriers` consults
    /// before its O(P) scan. `0` ⟺ no Profile can carry an `FsEvent` dispatch (every Profile is in
    /// a steady `Active` burst or a healthy anchored `Idle`), so the scan is provably empty and
    /// skipped.
    #[must_use]
    pub const fn nonsteady(&self) -> usize {
        self.nonsteady
    }

    /// Apply one [`Profile::is_nonsteady`] edge to [`Self::nonsteady`] — the single source of the
    /// carrier-count arithmetic, shared by the three `state`-edge reconcile paths:
    /// [`Self::transition_state`], [`Self::map_state`], and [`Self::materialize_anchor`]. Saturating
    /// on the `−` side so a (debug-tripwired) missed `+` upstream degrades the gate to the status-quo
    /// scan rather than underflowing.
    const fn apply_nonsteady_edge(&mut self, before: bool, after: bool) {
        match (before, after) {
            (false, true) => self.nonsteady += 1,
            (true, false) => self.nonsteady = self.nonsteady.saturating_sub(1),
            (false, false) | (true, true) => {}
        }
    }

    /// The **push**-shape counter-reconciling path for a Profile **state** edge — the sibling of
    /// [`Self::map_state`] (the **transform** dual). Delegates to [`Profile::transition_state`] (the
    /// core `state` chokepoint, installing the given `new`) and reconciles [`Self::nonsteady`] across
    /// the edge from [`Profile::is_nonsteady`] read before and after the swap.
    ///
    /// Reached by the install-a-given-state callers — `start_seed_burst` / `start_standard_burst` /
    /// descent materialisation / the claims-ledger Idle reset — which discard the returned prior
    /// (relying only on its drop; the claims reset drops a disarmed `Pending` descent this way).
    /// Returns `None` for a stale id, which the callers branch on via `?` or simply discard. A missed
    /// reconcile is perf-only — the debug full-scan tripwire in `Engine::classify_event_carriers`
    /// surfaces a desync in CI.
    pub fn transition_state(&mut self, id: ProfileId, new: ProfileState) -> Option<ProfileState> {
        let profile = self.profiles.get_mut(id)?;
        let before = profile.is_nonsteady();
        let prior = profile.transition_state(new);
        let after = profile.is_nonsteady();
        self.apply_nonsteady_edge(before, after);
        Some(prior)
    }

    /// The counter-reconciling path for a **transform** state edge — the [`Self::transition_state`]
    /// sibling that delegates to [`Profile::map_state`] (consume the prior, install `transform`'s
    /// result) rather than [`Profile::transition_state`] (install a given `new`). Reconciles
    /// [`Self::nonsteady`] across the edge identically: read [`Profile::is_nonsteady`] before and
    /// after the swap, apply the one edge via `Self::apply_nonsteady_edge`. The auxiliary `R` that
    /// `transform` computed from the prior is threaded back out.
    ///
    /// Returns `None` for a stale id — the same `?` short-circuit `transition_state` offers, which
    /// the typed-move callers branch on. A missed reconcile is perf-only, caught by the debug
    /// full-scan tripwire in `Engine::classify_event_carriers`.
    pub fn map_state<R>(
        &mut self, id: ProfileId, transform: impl FnOnce(ProfileState) -> (ProfileState, R),
    ) -> Option<R> {
        let profile = self.profiles.get_mut(id)?;
        let before = profile.is_nonsteady();
        let auxiliary = profile.map_state(transform);
        let after = profile.is_nonsteady();
        self.apply_nonsteady_edge(before, after);
        Some(auxiliary)
    }

    /// The counter-reconciling wrapper over [`Profile::materialize_anchor`]'s two-field atomic
    /// `Pending → (Idle, classified)` write — the chokepoint sibling of [`Self::transition_state`]
    /// / [`Self::map_state`] for the one documented `state` write that bypasses
    /// [`Profile::transition_state`]. Under the pure-state [`Profile::is_nonsteady`] predicate that
    /// bypass is a genuine `true → false` counting edge (`Pending` counted, `Idle` not), so it must
    /// reconcile here or the engine's debug full-recount tripwire fires on the next delivered event.
    ///
    /// Silently no-ops on a stale id — the same policy as `transition_state`'s `None` return; the
    /// sole caller (`Engine::materialize_profile_anchor`, the descent terminus) operates on an owner
    /// the probe gate just proved live.
    pub fn materialize_anchor(&mut self, id: ProfileId, kind: ResourceKind) {
        let Some(profile) = self.profiles.get_mut(id) else {
            return;
        };
        let before = profile.is_nonsteady();
        profile.materialize_anchor(kind);
        let after = profile.is_nonsteady();
        self.apply_nonsteady_edge(before, after);
    }

    #[must_use]
    pub fn get(&self, id: ProfileId) -> Option<&Profile> {
        self.profiles.get(id)
    }

    pub fn get_mut(&mut self, id: ProfileId) -> Option<&mut Profile> {
        self.profiles.get_mut(id)
    }

    pub fn iter(&self) -> impl Iterator<Item = (ProfileId, &Profile)> {
        self.profiles.iter()
    }

    pub fn iter_mut(&mut self) -> impl Iterator<Item = (ProfileId, &mut Profile)> {
        self.profiles.iter_mut()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.profiles.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.profiles.is_empty()
    }

    /// Count of Profiles doing something right now (`Pending ∨ Active`) — the operator-facing "in
    /// flight" count distinct from [`Self::len`] (the total). Disjoint from [`Self::nonsteady`]:
    /// `nonsteady` is the engine's carrier-eligibility predicate (`Pending ∨ Parked`), whereas this
    /// projection is the operator's activity predicate. A healthy `Idle` and a `Parked` Profile are
    /// both at rest and uncounted here (a park is a stuck state awaiting recovery, not in-flight
    /// work — `StateLabel::Parked` is its operator surface); a `Pending` is counted by both; an
    /// `Active` burst is counted here and excluded from `nonsteady` (the burst itself is the dispatch
    /// authority — no recovery channel is needed).
    ///
    /// O(N) over [`Self::iter`], which `specter status` can afford: it is operator-paced (single
    /// request, human latency tolerance). A cached counter would belong on [`ProfileMap`] itself,
    /// not on the projection helper that consumes it.
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.iter()
            .filter(|(_, profile)| {
                matches!(profile.state(), ProfileState::Pending(_) | ProfileState::Active(_, _))
            })
            .count()
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AnchorClassification, Baseline, ClassSet, DescentEntry, DescentRemaining, DescentState,
        Profile, ProfileIdentity, ProfileMap, ProfileState, ScanConfig,
    };
    use crate::ids::{ProfileId, ResourceId};
    use crate::inode::FsIdentity;
    use crate::pattern::PatternSpec;
    use crate::probe::ProbeSlot;
    use crate::resource::{ResourceKind, ResourceRole};
    use crate::scan::hash_config;
    use crate::scan::{GlobPattern, SubtreeScan};
    use crate::snapshot::EntryKind;
    use crate::snapshot::{ChildEntry, DirMetadata, DirSnapshot, LeafEntry, TreeSnapshot};
    use crate::tree::Tree;
    use compact_str::CompactString;
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::time::{Duration, Instant, UNIX_EPOCH};

    const SETTLE: Duration = Duration::from_millis(100);
    const MAX_SETTLE: Duration = Duration::from_secs(6);
    const NO_EVENTS: ClassSet = ClassSet::EMPTY;

    fn scan() -> SubtreeScan {
        SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build()
    }

    fn glob(source: &str) -> GlobPattern {
        GlobPattern::compile(source).expect("test glob compiles")
    }

    /// Folds `(scan, max_settle, events)` into the [`ProfileIdentity`] [`Profile::new`] takes.
    fn make_profile(
        resource: ResourceId, scan: SubtreeScan, max_settle: Duration, events: ClassSet,
        kind: Option<ResourceKind>,
    ) -> Profile {
        Profile::new(resource, ProfileIdentity::new(scan, max_settle, events), kind)
    }

    #[test]
    fn new_profile_starts_idle() {
        let mut tree = Tree::new();
        let resource = tree.ensure_root("anchor", ResourceRole::User);
        let profile = make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS, None);
        assert!(matches!(profile.state(), ProfileState::Idle));
        assert_eq!(profile.baseline(), &Baseline::Unset);
        assert!(!profile.has_view());
        assert_eq!(profile.max_settle(), MAX_SETTLE);
        // Absorb state initialises empty: no window armed, zero folds.
        assert!(profile.absorb_window().is_none(), "fresh Profile has no absorb window");
        assert_eq!(profile.absorb_count(), 0, "fresh Profile has folded nothing");
    }

    /// `has_per_file_fds` defaults to false when `events` excludes both CONTENT and METADATA. The
    /// flag is invariant for the Profile's lifetime — set once at construction from the events mask.
    #[test]
    fn new_profile_initialises_has_per_file_fds_false_for_empty_events() {
        let mut tree = Tree::new();
        let resource = tree.ensure_root("anchor", ResourceRole::User);
        let profile = make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS, None);
        assert!(!profile.has_per_file_fds());
        assert_eq!(profile.events(), ClassSet::EMPTY);
    }

    /// `has_per_file_fds` is true when CONTENT is in the mask (the `subtree-root` default), so
    /// in-place edits surface as events through per-file FDs instead of waiting for a probe.
    #[test]
    fn new_profile_has_per_file_fds_when_content_in_events() {
        let mut tree = Tree::new();
        let resource = tree.ensure_root("anchor", ResourceRole::User);
        let profile = make_profile(resource, scan(), MAX_SETTLE, ClassSet::CONTENT, None);
        assert!(profile.has_per_file_fds());
        assert_eq!(profile.events(), ClassSet::CONTENT);
    }

    /// `has_per_file_fds` is also true when METADATA is in the mask (a metadata-only watch needs
    /// per-file FDs for chmod / nlink signals).
    #[test]
    fn new_profile_has_per_file_fds_when_metadata_in_events() {
        let mut tree = Tree::new();
        let resource = tree.ensure_root("anchor", ResourceRole::User);
        let profile = make_profile(resource, scan(), MAX_SETTLE, ClassSet::METADATA, None);
        assert!(profile.has_per_file_fds());
    }

    /// STRUCTURE-only watch does not flip `has_per_file_fds` — directory entries are observed at
    /// the parent dir's FD, not at per-file FDs.
    #[test]
    fn new_profile_has_per_file_fds_false_for_structure_only() {
        let mut tree = Tree::new();
        let resource = tree.ensure_root("anchor", ResourceRole::User);
        let profile = make_profile(resource, scan(), MAX_SETTLE, ClassSet::STRUCTURE, None);
        assert!(!profile.has_per_file_fds());
    }

    /// For the `Subtree` shape, [`Profile::unannounced`] is what [`ClassSet::SUBTREE_CHANGES`] holds
    /// beyond the mask: `metadata` is no class of the proof. (The shape dispatch — a `MatchChain`
    /// Profile under the identical masks — is pinned by [`unannounced_dispatches_on_scan_shape`].)
    #[test]
    fn unannounced_is_what_the_subtree_proof_holds_beyond_the_mask() {
        let mut tree = Tree::new();
        let resource = tree.ensure_root("anchor", ResourceRole::User);
        let unannounced =
            |events| make_profile(resource, scan(), MAX_SETTLE, events, None).unannounced();

        assert_eq!(unannounced(ClassSet::EMPTY), ClassSet::SUBTREE_CHANGES, "no class announced");
        assert_eq!(
            unannounced(ClassSet::STRUCTURE),
            ClassSet::CONTENT,
            "without content, no watch speaks for a leaf",
        );
        assert_eq!(
            unannounced(ClassSet::CONTENT),
            ClassSet::STRUCTURE,
            "without structure, no watch speaks for a listing",
        );
        assert_eq!(unannounced(ClassSet::CONTENT | ClassSet::METADATA), ClassSet::STRUCTURE);
        assert_eq!(unannounced(ClassSet::STRUCTURE | ClassSet::METADATA), ClassSet::CONTENT);
        assert_eq!(unannounced(ClassSet::SUBTREE_CHANGES), ClassSet::EMPTY);
        assert_eq!(unannounced(ClassSet::SUBTREE_CHANGES | ClassSet::METADATA), ClassSet::EMPTY);
    }

    /// The classes are shape-owned: a `MatchChain` Profile's proof object is the match set, whose
    /// changes are all `structure` — so the STRUCTURE-only mask that leaves `content` unannounced
    /// on a `Subtree` (the sibling test above) is a chain's whole mask, and every watch on it speaks
    /// for the set.
    #[test]
    fn unannounced_dispatches_on_scan_shape() {
        let mut tree = Tree::new();
        let resource = tree.ensure_root("anchor", ResourceRole::User);
        let pattern = PatternSpec::parse("/srv/*/log").expect("test pattern parses");
        let chain = Profile::new(resource, ProfileIdentity::discovery(Arc::new(pattern)), None);
        assert_eq!(
            chain.unannounced(),
            ClassSet::EMPTY,
            "STRUCTURE covers MEMBERSHIP_CHANGES — every watch speaks for the match set",
        );
    }

    #[test]
    fn config_hash_matches_hash_config() {
        let mut tree = Tree::new();
        let resource = tree.ensure_root("anchor", ResourceRole::User);
        let scan = scan();
        let expected = hash_config(&ScanConfig::from(scan.clone()), MAX_SETTLE, NO_EVENTS);
        let profile = make_profile(resource, scan, MAX_SETTLE, NO_EVENTS, None);
        assert_eq!(profile.config_hash(), expected);
    }

    /// Different `events` mask produces different `config_hash` (partition-by-mask).
    #[test]
    fn config_hash_partitions_by_events() {
        let mut tree = Tree::new();
        let resource = tree.ensure_root("anchor", ResourceRole::User);
        let content_profile = make_profile(resource, scan(), MAX_SETTLE, ClassSet::CONTENT, None);
        let metadata_profile = make_profile(resource, scan(), MAX_SETTLE, ClassSet::METADATA, None);
        assert_ne!(content_profile.config_hash(), metadata_profile.config_hash());
    }

    #[test]
    fn attach_records_the_profile_on_its_slot() {
        let mut tree = Tree::new();
        let mut profiles = ProfileMap::new();
        let resource = tree.ensure_root("anchor", ResourceRole::User);
        let unattached = make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS, None);
        let hash = unattached.config_hash();
        let profile = profiles.attach(&mut tree, unattached);

        assert_eq!(tree.find_profile(resource, hash), Some(profile));
        assert!(tree.profiles(resource).eq([profile]));
    }

    #[test]
    fn attach_anchors_resource_against_reap() {
        let mut tree = Tree::new();
        let mut profiles = ProfileMap::new();
        let resource = tree.ensure_root("anchor", ResourceRole::User);
        let _profile =
            profiles.attach(&mut tree, make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS, None));

        assert!(!tree.try_reap(resource), "Profile-anchored resource must not reap");
    }

    #[test]
    fn detach_clears_back_references() {
        let mut tree = Tree::new();
        let mut profiles = ProfileMap::new();
        let resource = tree.ensure_root("anchor", ResourceRole::User);
        let unattached = make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS, None);
        let hash = unattached.config_hash();
        let profile = profiles.attach(&mut tree, unattached);

        let detached = profiles.detach(&mut tree, profile);
        assert!(detached.is_some(), "detach yields the removed Profile");
        assert!(tree.find_profile(resource, hash).is_none());
        assert_eq!(tree.profiles(resource).next(), None);
    }

    #[test]
    fn detach_then_reap_succeeds_when_no_other_anchors() {
        let mut tree = Tree::new();
        let mut profiles = ProfileMap::new();
        let resource = tree.ensure_root("anchor", ResourceRole::User);
        let profile =
            profiles.attach(&mut tree, make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS, None));

        profiles.detach(&mut tree, profile);
        assert!(tree.try_reap(resource));
        assert!(tree.get(resource).is_none());
    }

    #[test]
    fn a_slot_lists_every_profile_attached_at_it() {
        let mut tree = Tree::new();
        let mut profiles = ProfileMap::new();
        let resource = tree.ensure_root("anchor", ResourceRole::User);

        let profile_a = profiles.attach(
            &mut tree,
            make_profile(resource, scan(), Duration::from_secs(6), NO_EVENTS, None),
        );
        // Different max_settle ⇒ different config_hash ⇒ distinct Profile.
        let profile_b = profiles.attach(
            &mut tree,
            make_profile(resource, scan(), Duration::from_secs(12), NO_EVENTS, None),
        );

        let mut got: Vec<_> = tree.profiles(resource).collect();
        got.sort();
        let mut expected = vec![profile_a, profile_b];
        expected.sort();
        assert_eq!(got, expected);
    }

    #[test]
    fn distinct_resources_get_distinct_profiles() {
        let mut tree = Tree::new();
        let mut profiles = ProfileMap::new();
        let resource1 = tree.ensure_root("a", ResourceRole::User);
        let resource2 = tree.ensure_root("b", ResourceRole::User);

        let profile_a = profiles
            .attach(&mut tree, make_profile(resource1, scan(), MAX_SETTLE, NO_EVENTS, None));
        let profile_b = profiles
            .attach(&mut tree, make_profile(resource2, scan(), MAX_SETTLE, NO_EVENTS, None));
        assert_ne!(profile_a, profile_b);
        assert_eq!(profiles.len(), 2);
    }

    #[test]
    #[cfg_attr(not(debug_assertions), ignore = "debug_assert! is compiled out in release")]
    #[should_panic(expected = "called twice")]
    fn attach_duplicate_panics_in_debug() {
        let mut tree = Tree::new();
        let mut profiles = ProfileMap::new();
        let resource = tree.ensure_root("x", ResourceRole::User);
        let _profile =
            profiles.attach(&mut tree, make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS, None));
        // Caller failed to `find_profile` first; second attach hits debug_assert.
        let _profile2 =
            profiles.attach(&mut tree, make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS, None));
    }

    /// [`ProfileMap::active_count`] reports the count of Profiles **not** in [`ProfileState::Idle`]
    /// — the operator-facing "in flight" tally surfaced via `specter status`. Empty map, fresh
    /// attach, and round-trip Idle → Pending → Idle each pin one row of the counting contract; other
    /// non-Idle variants (Active) share the same `!matches!(_, Idle)` predicate, so pinning a single
    /// non-Idle variant is sufficient.
    #[test]
    fn active_count_counts_only_non_idle_profiles() {
        let mut tree = Tree::new();
        let mut profiles = ProfileMap::new();
        assert_eq!(profiles.active_count(), 0, "empty ⇒ 0");

        let resource = tree.ensure_root("anchor", ResourceRole::User);
        let profile =
            profiles.attach(&mut tree, make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS, None));
        // Fresh Profile is `Idle` ⇒ uncounted. Distinguishes the counter from `len()` (which would
        // report 1 here).
        assert_eq!(profiles.active_count(), 0, "Idle Profile is excluded from active_count");
        assert_eq!(profiles.len(), 1, "len() counts every Profile");

        let pending = ProfileState::Pending(DescentState::new(
            resource,
            DescentRemaining::from_vec(vec![CompactString::from("a")]).expect("non-empty"),
            ProbeSlot::empty(),
            DescentEntry::Attach,
        ));
        let _prior = profiles.transition_state(profile, pending).expect("known id transitions");
        assert_eq!(profiles.active_count(), 1, "Pending Profile is counted by active_count");

        let _prior =
            profiles.transition_state(profile, ProfileState::Idle).expect("known id transitions");
        assert_eq!(
            profiles.active_count(),
            0,
            "transitioning back to Idle excludes the Profile again",
        );
    }

    // -----------------------------------------------------------------------
    // the baseline: its first view, its moves, absence
    // -----------------------------------------------------------------------

    fn empty_dir_snapshot() -> Arc<DirSnapshot> {
        Arc::new(DirSnapshot::new(
            DirMetadata::synthetic(UNIX_EPOCH, FsIdentity::synthetic(0, 0)),
            0,
            BTreeMap::new(),
        ))
    }

    fn empty_leaf_entry() -> LeafEntry {
        LeafEntry::synthetic(EntryKind::File, 0, UNIX_EPOCH, FsIdentity::synthetic(0, 0))
    }

    /// A file of `size` bytes whose identity is `inode`.
    fn file(size: u64, inode: u64) -> ChildEntry {
        ChildEntry::Leaf(LeafEntry::synthetic(
            EntryKind::File,
            size,
            UNIX_EPOCH,
            FsIdentity::synthetic(inode, 0),
        ))
    }

    /// A listing of the directory whose identity is 1.
    fn listing<'a>(entries: impl IntoIterator<Item = (&'a str, ChildEntry)>) -> Arc<DirSnapshot> {
        Arc::new(DirSnapshot::new(
            DirMetadata::synthetic(UNIX_EPOCH, FsIdentity::synthetic(1, 0)),
            0,
            entries.into_iter().map(|(name, entry)| (CompactString::new(name), entry)).collect(),
        ))
    }

    /// A first view over a baseline never set is the baseline; a later one moves it only through a
    /// rebase.
    #[test]
    fn a_first_view_is_the_baseline() {
        let mut tree = Tree::new();
        let resource = tree.ensure_root("anchor", ResourceRole::User);
        let mut profile = make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS, None);
        let first = listing([("a", file(1, 10))]);
        profile.install_view_dir(Arc::clone(&first));
        assert_eq!(profile.baseline(), &Baseline::Snapshot(TreeSnapshot::Dir(Arc::clone(&first))));
        assert!(!profile.differs());

        let second = listing([("a", file(2, 10))]);
        profile.install_view_dir(Arc::clone(&second));
        assert_eq!(
            profile.baseline(),
            &Baseline::Snapshot(TreeSnapshot::Dir(first)),
            "a view stands"
        );
        assert!(profile.differs());

        profile.rebase_baseline(Path::new("/anchor"));
        assert_eq!(profile.baseline(), &Baseline::Snapshot(TreeSnapshot::Dir(second)));
        assert!(!profile.differs());
    }

    /// `profile` holding a post-fire burst whose run failed `failed`.
    fn run_failed(profile: &mut Profile, failed: PathScope) {
        let mut burst = awaiting_post(run(1, 1));
        burst.failed = failed;
        profile.transition_state(ProfileState::Active(
            ActiveBurst::PostFire(Box::new(burst)),
            BurstFinish::ReturnToIdle,
        ));
    }

    /// A run that failed whole leaves the baseline as it is; one that failed for a file keeps that
    /// file's state, and the rest of the baseline moves to the view.
    #[test]
    fn rebase_baseline_keeps_what_the_run_failed() {
        let leaf = |size, inode| {
            ChildEntry::Leaf(LeafEntry::synthetic(
                EntryKind::File,
                size,
                UNIX_EPOCH,
                FsIdentity::synthetic(inode, 0),
            ))
        };
        let listing = |f, g| {
            Arc::new(DirSnapshot::new(
                DirMetadata::synthetic(UNIX_EPOCH, FsIdentity::synthetic(1, 0)),
                0,
                BTreeMap::from_iter([(CompactString::new("f"), f), (CompactString::new("g"), g)]),
            ))
        };
        let mut tree = Tree::new();
        let resource = tree.ensure_root("anchor", ResourceRole::User);
        let base = Path::new("/anchor");
        let mut profile = make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS, None);
        profile.install_view_dir(listing(leaf(1, 10), leaf(1, 11)));
        profile.install_view_dir(listing(leaf(2, 10), leaf(2, 11)));

        run_failed(&mut profile, PathScope::Whole);
        profile.rebase_baseline(base);
        assert_eq!(
            profile.baseline_dir().expect("a baseline").entries(),
            listing(leaf(1, 10), leaf(1, 11)).entries(),
            "a run that failed whole leaves the baseline",
        );

        run_failed(&mut profile, PathScope::Paths(path_set(&["/anchor/f"])));
        profile.rebase_baseline(base);
        assert_eq!(
            profile.baseline_dir().expect("a baseline").entries(),
            listing(leaf(1, 10), leaf(2, 11)).entries(),
            "`f` keeps its state, `g` moves to the view",
        );
    }

    /// A file anchor's leaf is kept where its own path is, and moves to the view where it is not.
    #[test]
    fn rebase_baseline_keeps_a_file_anchors_leaf_whole() {
        let leaf = |size| {
            LeafEntry::synthetic(EntryKind::File, size, UNIX_EPOCH, FsIdentity::synthetic(10, 0))
        };
        let mut tree = Tree::new();
        let resource = tree.ensure_root("anchor", ResourceRole::User);
        let base = Path::new("/anchor");
        let mut profile =
            make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS, Some(ResourceKind::File));
        profile.install_view_file(leaf(1));
        profile.install_view_file(leaf(2));

        run_failed(&mut profile, PathScope::Paths(path_set(&["/anchor"])));
        profile.rebase_baseline(base);
        let kept = Baseline::Snapshot(TreeSnapshot::File(leaf(1)));
        assert_eq!(profile.baseline(), &kept, "its own path, kept");

        run_failed(&mut profile, PathScope::Paths(path_set(&["/elsewhere"])));
        profile.rebase_baseline(base);
        let moved = Baseline::Snapshot(TreeSnapshot::File(leaf(2)));
        assert_eq!(profile.baseline(), &moved, "a path elsewhere keys nothing");
    }

    /// An anchor seen to appear is measured against absence: every entry its view holds is created,
    /// and a run that failed for a file keeps that file out; the anchor itself kept leaves absence.
    /// A baseline that is a tree stands through an appearance.
    #[test]
    fn an_appearance_is_measured_against_absence() {
        let mut tree = Tree::new();
        let resource = tree.ensure_root("anchor", ResourceRole::User);
        let base = Path::new("/anchor");
        let mut profile = make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS, None);
        profile.note_appeared();
        assert_eq!(profile.baseline(), &Baseline::Absent);
        profile.install_view_dir(listing([("a", file(1, 10)), ("b", file(1, 11))]));
        assert_eq!(profile.baseline(), &Baseline::Absent, "a view over absence is no first read");
        assert!(profile.differs());
        let created: Vec<_> =
            profile.net_diff().created.iter().map(|e| e.relative.clone()).collect();
        assert_eq!(created, ["a", "b"]);

        run_failed(&mut profile, PathScope::Paths(path_set(&["/anchor"])));
        profile.rebase_baseline(base);
        assert_eq!(profile.baseline(), &Baseline::Absent, "the anchor kept over absence");
        run_failed(&mut profile, PathScope::Paths(path_set(&["/anchor/a"])));
        profile.rebase_baseline(base);
        assert_eq!(
            profile.baseline_dir().map(|l| l.entries().len()),
            Some(1),
            "`a` alone stays out"
        );

        profile.note_appeared();
        assert!(matches!(profile.baseline(), Baseline::Snapshot(_)), "a tree stands");
    }

    // -----------------------------------------------------------------------
    // install_view_dir / install_view_file — classifying graft
    // -----------------------------------------------------------------------

    #[test]
    fn install_view_dir_classifies_and_sets_view() {
        let mut tree = Tree::new();
        let resource = tree.ensure_root("anchor", ResourceRole::User);
        let mut profile = make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS, None);
        assert_eq!(profile.kind(), None, "fresh Profile is unclassified");
        assert!(!profile.has_view());

        profile.install_view_dir(empty_dir_snapshot());

        assert_eq!(
            profile.kind(),
            Some(crate::resource::ResourceKind::Dir),
            "kind is the sum discriminant after the graft",
        );
        assert!(profile.view_dir().is_some(), "Dir view borrowable");
        assert!(matches!(profile.view(), Some(TreeSnapshot::Dir(_))));
    }

    #[test]
    fn install_view_file_classifies_and_sets_view() {
        let mut tree = Tree::new();
        let resource = tree.ensure_root("file", ResourceRole::User);
        let mut profile = make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS, None);

        profile.install_view_file(empty_leaf_entry());

        assert_eq!(profile.kind(), Some(crate::resource::ResourceKind::File));
        assert!(matches!(profile.view(), Some(TreeSnapshot::File(_))));
        assert!(profile.view_dir().is_none(), "File has no Dir borrow");
    }

    /// Cross-arm misuse: grafting a `Dir` onto a `File`-classified Profile panics in debug builds.
    /// Production paths never reach this branch — the certifier's inline kind guard catches the
    /// routing breach at the verdict floor first.
    #[test]
    #[cfg_attr(not(debug_assertions), ignore = "debug_assert! is compiled out in release")]
    #[should_panic(expected = "install_view_dir: kind mismatch")]
    fn install_view_dir_panics_on_file_kinded_profile_in_debug() {
        let mut tree = Tree::new();
        let resource = tree.ensure_root("anchor", ResourceRole::User);
        let mut profile = make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS, None);
        profile.install_view_file(empty_leaf_entry());
        // Boundary-bypass: a future caller skips the certifier's inline kind guard; the graft's
        // debug_assert fires.
        profile.install_view_dir(empty_dir_snapshot());
    }

    #[test]
    #[cfg_attr(not(debug_assertions), ignore = "debug_assert! is compiled out in release")]
    #[should_panic(expected = "install_view_file: kind mismatch")]
    fn install_view_file_panics_on_dir_kinded_profile_in_debug() {
        let mut tree = Tree::new();
        let resource = tree.ensure_root("anchor", ResourceRole::User);
        let mut profile = make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS, None);
        profile.install_view_dir(empty_dir_snapshot());
        profile.install_view_file(empty_leaf_entry());
    }

    // -----------------------------------------------------------------------
    // exclude_strings projection
    // -----------------------------------------------------------------------

    /// `Profile.exclude_strings` mirrors `ScanConfig.exclude` in source-string form, sorted
    /// lexicographically. The builder sorts at `build()`, so the projection inherits the canonical
    /// order regardless of insertion order.
    #[test]
    fn profile_new_projects_exclude_strings_in_canonical_order() {
        let mut tree = Tree::new();
        let resource = tree.ensure_root("anchor", ResourceRole::User);
        let scan = SubtreeScan::builder()
            .exclude(glob("z"))
            .exclude(glob("a"))
            .exclude(glob("m"))
            .max_depth(NonZeroU32::new(1))
            .build();

        let profile = make_profile(resource, scan, MAX_SETTLE, NO_EVENTS, None);

        let actual: Vec<&str> =
            profile.exclude_strings().iter().map(CompactString::as_str).collect();
        assert_eq!(actual, vec!["a", "m", "z"]);
    }

    /// `Profile.exclude_strings` is empty (zero-length slice) when the `ScanConfig` has no excludes
    /// — pin so consumers can rely on the projection always being populated.
    #[test]
    fn profile_new_exclude_strings_empty_for_no_excludes() {
        let mut tree = Tree::new();
        let resource = tree.ensure_root("anchor", ResourceRole::User);
        let profile = make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS, None);
        assert!(profile.exclude_strings().is_empty());
    }

    /// The Arc on `Profile.exclude_strings` is the substitution-side handle shared across every Sub
    /// joined to this Profile. Two clones of the field point at the same allocation; the
    /// `bytes-per-Arc` cost is constant regardless of Sub fanout.
    #[test]
    fn profile_exclude_strings_arc_shared_across_siblings() {
        let mut tree = Tree::new();
        let resource = tree.ensure_root("anchor", ResourceRole::User);
        let scan = SubtreeScan::builder()
            .exclude(glob("*.tmp"))
            .exclude(glob("*.bak"))
            .max_depth(NonZeroU32::new(1))
            .build();

        let profile = make_profile(resource, scan, MAX_SETTLE, NO_EVENTS, None);

        let initial = Arc::strong_count(profile.exclude_strings());
        let sibling_a = Arc::clone(profile.exclude_strings());
        let sibling_b = Arc::clone(profile.exclude_strings());

        assert!(
            Arc::ptr_eq(&sibling_a, &sibling_b),
            "siblings reading exclude_strings observe one allocation",
        );
        assert_eq!(
            Arc::strong_count(profile.exclude_strings()),
            initial + 2,
            "each sibling clone bumps the strong count",
        );
    }

    // -----------------------------------------------------------------------
    // ProfileState projections: timer_token / is_draining / descent_state
    // -----------------------------------------------------------------------

    use super::{AbsorbMode, AbsorbWindow, BurstFinish};
    use crate::burst::{
        ActiveBurst, AwaitVerdict, Deadline, EntryNote, EntryNotes, PathScope, PostFireBurst,
        PostFirePhase, PreFireBurst, PreFirePhase, Reach, Residual, TimerKind, WindowOpening,
        WindowTrigger,
    };
    use crate::ids::{CorrelationId, ProbeCorrelation};
    use crate::op::ProofObligation;
    use crate::testkit::{
        awaiting_post, batching_burst, held, path_set, rebasing, run, timer, unit_pre,
    };
    use std::num::NonZeroU32;
    use std::path::Path;

    /// `ProfileState::Idle` owns no timers.
    #[test]
    fn profile_state_timer_token_idle_returns_none_for_every_kind() {
        let state = ProfileState::Idle;
        for kind in [TimerKind::Settle, TimerKind::BurstDeadline] {
            assert!(state.timer_token(kind).is_none());
        }
    }

    /// `ProfileState::Pending` owns no timers (descent uses the probe channel for correlation, not
    /// a heap timer).
    #[test]
    fn profile_state_timer_token_pending_returns_none_for_every_kind() {
        let state = ProfileState::Pending(DescentState::new(
            ResourceId::default(),
            DescentRemaining::from_vec(vec![CompactString::from("a")]).expect("non-empty"),
            ProbeSlot::empty(),
            DescentEntry::Attach,
        ));
        for kind in [TimerKind::Settle, TimerKind::BurstDeadline] {
            assert!(state.timer_token(kind).is_none());
        }
    }

    /// `ProfileState::Active` delegates to the held `ActiveBurst`.
    #[test]
    fn profile_state_timer_token_active_delegates_to_burst() {
        let state = ProfileState::Active(
            ActiveBurst::PreFire(Box::new(batching_burst(timer(11), timer(12)))),
            BurstFinish::ReturnToIdle,
        );
        assert_eq!(state.timer_token(TimerKind::Settle), Some(timer(11)));
        assert_eq!(state.timer_token(TimerKind::BurstDeadline), Some(timer(12)));
    }

    /// `is_draining` is true exactly on `Active(PreFire(Draining), _)`.
    #[test]
    fn is_draining_is_true_only_on_active_pre_fire_draining() {
        let mut tree = Tree::new();
        let resource = tree.ensure_root("anchor", ResourceRole::User);

        // Active PreFire Draining — true.
        let draining = ProfileState::Active(
            ActiveBurst::PreFire(Box::new(unit_pre(PreFirePhase::Draining, timer(1)))),
            BurstFinish::ReturnToIdle,
        );
        assert!(draining.is_draining());

        // BurstFinish doesn't influence the predicate.
        let draining_reap = ProfileState::Active(
            ActiveBurst::PreFire(Box::new(unit_pre(PreFirePhase::Draining, timer(1)))),
            BurstFinish::Reap { settle: SETTLE },
        );
        assert!(draining_reap.is_draining());

        // Every other shape — false.
        for state in [
            ProfileState::Idle,
            ProfileState::Pending(DescentState::new(
                resource,
                DescentRemaining::from_vec(vec![CompactString::from("a")]).expect("non-empty"),
                ProbeSlot::empty(),
                DescentEntry::Attach,
            )),
            ProfileState::Active(
                ActiveBurst::PreFire(Box::new(unit_pre(
                    PreFirePhase::Verifying {
                        reach: Reach::Close,
                        slot: ProbeSlot::empty(),
                        target: resource,
                        covers: EntryNotes::default(),
                        obligation: ProofObligation::WholeSubtree,
                        sent: Instant::now(),
                    },
                    timer(1),
                ))),
                BurstFinish::ReturnToIdle,
            ),
            ProfileState::Active(
                ActiveBurst::PreFire(Box::new(batching_burst(timer(1), timer(2)))),
                BurstFinish::ReturnToIdle,
            ),
            ProfileState::Active(
                ActiveBurst::PostFire(Box::new(PostFireBurst::new(
                    PostFirePhase::Awaiting(run(1, 1)),
                    Residual::default(),
                ))),
                BurstFinish::ReturnToIdle,
            ),
            ProfileState::Active(
                ActiveBurst::PostFire(Box::new(PostFireBurst::new(
                    rebasing(),
                    Residual::default(),
                ))),
                BurstFinish::ReturnToIdle,
            ),
        ] {
            assert!(!state.is_draining(), "expected !is_draining for {state:?}");
        }
    }

    /// [`Profile::holds_ancestors`], an arm a row: a burst past its fire holds, whatever it is; one
    /// before its fire holds where something asked it for quiet, but for a zombie's, one born to
    /// fold and a pattern's; a Profile at rest holds no one.
    #[test]
    fn holds_ancestors_where_its_burst_runs_a_command_or_may() {
        let mut tree = Tree::new();
        let resource = tree.ensure_root("anchor", ResourceRole::User);
        let pattern = Arc::new(PatternSpec::parse("/srv/*/log").expect("test pattern parses"));
        let subtree = || make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS, None);
        let chain =
            || Profile::new(resource, ProfileIdentity::discovery(Arc::clone(&pattern)), None);
        let asked = || PreFireBurst {
            opened: Some(WindowOpening {
                at: Instant::now(),
                by: WindowTrigger::Event,
                path: None,
            }),
            ..batching_burst(timer(1), timer(2))
        };
        let folding = || {
            let mut burst = asked();
            burst.latch_fold();
            burst
        };
        let pre_fire = |burst: PreFireBurst, finish| {
            ProfileState::Active(ActiveBurst::PreFire(Box::new(burst)), finish)
        };
        let post_fire = |finish| {
            let awaiting = PostFirePhase::Awaiting(run(1, 1));
            let burst = PostFireBurst::new(awaiting, Residual::default());
            ProfileState::Active(ActiveBurst::PostFire(Box::new(burst)), finish)
        };
        let (live, zombie) = (BurstFinish::ReturnToIdle, BurstFinish::Reap { settle: SETTLE });
        let holds = |mut profile: Profile, state| {
            profile.transition_state(state);
            profile.holds_ancestors()
        };

        assert!(holds(subtree(), post_fire(live)), "a run in flight holds");
        assert!(
            holds(subtree(), post_fire(zombie)),
            "a zombie's run in flight holds: its command runs"
        );
        assert!(holds(subtree(), pre_fire(asked(), live)), "a burst asked for quiet holds");
        assert!(
            !holds(subtree(), pre_fire(batching_burst(timer(1), timer(2)), live)),
            "a cold one does not"
        );
        assert!(!holds(subtree(), pre_fire(asked(), zombie)), "a zombie's burst runs nothing");
        assert!(!holds(subtree(), pre_fire(folding(), live)), "a burst born to fold runs nothing");
        assert!(!holds(chain(), pre_fire(asked(), live)), "a pattern's burst runs no command");
        assert!(!subtree().holds_ancestors(), "a Profile at rest holds no one");
    }

    /// `descent_state` borrows the inner state in `Pending`, returns `None` for every other variant.
    #[test]
    fn descent_state_returns_some_only_on_pending() {
        let mut tree = Tree::new();
        let resource = tree.ensure_root("anchor", ResourceRole::User);
        let descent = DescentState::new(
            resource,
            DescentRemaining::from_vec(vec![CompactString::from("a")]).expect("non-empty"),
            ProbeSlot::empty(),
            DescentEntry::Attach,
        );
        let pending = ProfileState::Pending(descent);
        assert!(pending.descent_state().is_some());

        assert!(ProfileState::Idle.descent_state().is_none());
        let active = ProfileState::Active(
            ActiveBurst::PreFire(Box::new(batching_burst(timer(1), timer(2)))),
            BurstFinish::ReturnToIdle,
        );
        assert!(active.descent_state().is_none());
    }

    /// `descent_state_mut` lets a caller advance the descent in place when the state is `Pending`.
    #[test]
    fn descent_state_mut_lets_caller_advance_pending() {
        let mut tree = Tree::new();
        let resource = tree.ensure_root("anchor", ResourceRole::User);
        let mut state = ProfileState::Pending(DescentState::new(
            resource,
            DescentRemaining::from_vec(vec![CompactString::from("a"), CompactString::from("b")])
                .expect("non-empty"),
            ProbeSlot::empty(),
            DescentEntry::Attach,
        ));

        {
            let descent = state.descent_state_mut().expect("Pending carries descent");
            descent.remaining_segments_mut().advance();
        }

        let descent = state.descent_state().expect("still Pending");
        assert_eq!(
            descent.remaining_segments().iter().cloned().collect::<Vec<_>>(),
            vec![CompactString::from("b")]
        );

        // Mutator returns None on non-Pending states.
        let mut idle = ProfileState::Idle;
        assert!(idle.descent_state_mut().is_none());
    }

    /// `probe_correlation` projects the Pending descent slot; `take_probe` consumes it once and idles
    /// it. Both are total over the state space — Idle and Active carry no descent slot.
    #[test]
    fn probe_correlation_and_take_probe_track_pending_slot() {
        let mut tree = Tree::new();
        let resource = tree.ensure_root("anchor", ResourceRole::User);
        let correlation = ProbeCorrelation::from(42);

        let armed = || {
            ProfileState::Pending(DescentState::new(
                resource,
                DescentRemaining::from_vec(vec![CompactString::from("a")]).expect("non-empty"),
                ProbeSlot::armed(correlation),
                DescentEntry::Attach,
            ))
        };

        // Pending + armed ⇒ projects the correlation.
        let mut armed_pending = armed();
        assert_eq!(armed_pending.probe_correlation(), Some(correlation));

        // take_probe consumes exactly once and idles the slot.
        assert_eq!(armed_pending.take_probe(), Some(correlation));
        assert_eq!(armed_pending.probe_correlation(), None, "slot idled after take");
        assert_eq!(armed_pending.take_probe(), None, "second take is a None no-op");

        // Pending + empty ⇒ no correlation, no consume.
        let mut idle_pending = ProfileState::Pending(DescentState::new(
            resource,
            DescentRemaining::from_vec(vec![CompactString::from("a")]).expect("non-empty"),
            ProbeSlot::empty(),
            DescentEntry::Attach,
        ));
        assert_eq!(idle_pending.probe_correlation(), None);
        assert_eq!(idle_pending.take_probe(), None);

        // Idle / Active hold no descent slot — total projection ⇒ None.
        assert_eq!(ProfileState::Idle.probe_correlation(), None);
        assert_eq!(ProfileState::Idle.take_probe(), None);
        let mut active = ProfileState::Active(
            ActiveBurst::PreFire(Box::new(batching_burst(timer(1), timer(2)))),
            BurstFinish::ReturnToIdle,
        );
        assert_eq!(active.probe_correlation(), None);
        assert_eq!(active.take_probe(), None);
    }

    // -----------------------------------------------------------------------
    // State-machine setter / accessor API (clear_anchor_classification, materialize_anchor,
    // transition_state, anchor_claim setters, burst projections, read accessors, delegators,
    // take_view)
    // -----------------------------------------------------------------------

    use super::AnchorClaim;

    fn pending(resource: ResourceId) -> ProfileState {
        ProfileState::Pending(DescentState::new(
            resource,
            DescentRemaining::from_vec(vec![CompactString::from("seg")]).expect("non-empty"),
            ProbeSlot::empty(),
            DescentEntry::Attach,
        ))
    }

    fn active_pre_fire() -> ProfileState {
        ProfileState::Active(
            ActiveBurst::PreFire(Box::new(batching_burst(timer(1), timer(2)))),
            BurstFinish::ReturnToIdle,
        )
    }

    fn active_post_fire() -> ProfileState {
        ProfileState::Active(
            ActiveBurst::PostFire(Box::new(PostFireBurst::new(rebasing(), Residual::default()))),
            BurstFinish::ReturnToIdle,
        )
    }

    /// `Profile` delegates through the state machine: `Unawaited` for every non-Awaiting state, the
    /// run's verdict on `Active(Awaiting)`.
    #[test]
    fn note_effect_completion_delegates_through_profile() {
        let correlation = CorrelationId::from;
        let mut tree = Tree::new();
        let resource = tree.ensure_root("anchor", ResourceRole::User);
        let mut profile = make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS, None);

        assert_eq!(profile.note_effect_completion(correlation(1), None), AwaitVerdict::Unawaited);
        profile.transition_state(pending(resource));
        assert_eq!(profile.note_effect_completion(correlation(1), None), AwaitVerdict::Unawaited);
        profile.transition_state(active_pre_fire());
        assert_eq!(profile.note_effect_completion(correlation(1), None), AwaitVerdict::Unawaited);

        profile.transition_state(ProfileState::Active(
            ActiveBurst::PostFire(Box::new(awaiting_post(run(1, 2)))),
            BurstFinish::ReturnToIdle,
        ));
        assert_eq!(profile.note_effect_completion(correlation(1), None), AwaitVerdict::Decremented);
        assert!(matches!(
            profile.note_effect_completion(correlation(2), None),
            AwaitVerdict::LastReached(..)
        ));
    }

    fn rebasing_post(named: EntryNotes) -> PostFireBurst {
        let residual = Residual { named, ..Residual::default() };
        PostFireBurst::new(rebasing(), residual)
    }

    /// The standing-obligation park edge parks what the live burst owes a read, unioned onto what
    /// is parked: pre-fire, what it was told, what a walk in flight covers and what it owes, taken
    /// from it; post-fire, what its run absorbed, taken, its residual staying for the burst it
    /// restarts. The drain ([`Profile::take_standing_obligation`]) empties it. Engine integration
    /// covers the terminal routing; this pins the cat-(b) cascade's own contract.
    #[test]
    fn park_burst_evidence_takes_live_carrier_and_unions_across_parks() {
        let mut tree = Tree::new();
        let resource = tree.ensure_root("anchor", ResourceRole::User);
        let mut profile =
            make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS, Some(ResourceKind::Dir));
        let at = |path: &str| -> Arc<Path> { Arc::from(Path::new(path)) };

        // Pre-fire: a departure is owed at the listing that held it.
        let mut covers = EntryNotes::default();
        covers.note(EntryNote::File(at("/w/c3")));
        let mut burst = unit_pre(
            PreFirePhase::Verifying {
                reach: Reach::Close,
                slot: ProbeSlot::empty(),
                target: resource,
                covers,
                obligation: ProofObligation::WholeSubtree,
                sent: Instant::now(),
            },
            timer(2),
        );
        burst.named.note(EntryNote::Gone(at("/w/d/x")));
        burst.owed = PathScope::Paths(path_set(&["/w/c0"]));
        let _ = profile.transition_state(ProfileState::Active(
            ActiveBurst::PreFire(Box::new(burst)),
            BurstFinish::ReturnToIdle,
        ));
        profile.park_burst_evidence();
        let parked = profile.pre_fire_burst().expect("still PreFire");
        assert!(parked.named.is_empty() && parked.owed.is_empty(), "the park empties the burst");

        // A second pre-fire park unions onto the first.
        let mut told = batching_burst(timer(1), timer(2));
        told.named.note(EntryNote::File(at("/w/c4")));
        let _ = profile.transition_state(ProfileState::Active(
            ActiveBurst::PreFire(Box::new(told)),
            BurstFinish::ReturnToIdle,
        ));
        profile.park_burst_evidence();
        let drained = profile.take_standing_obligation();
        assert!(
            matches!(&drained, PathScope::Paths(paths) if held(paths) == [
                Path::new("/w/c0"), Path::new("/w/c3"), Path::new("/w/c4"), Path::new("/w/d"),
            ]),
            "consecutive parks union: {drained:?}",
        );
        assert!(
            profile.take_standing_obligation().is_empty(),
            "the drain empties the standing obligation",
        );

        // Post-fire: what the run absorbed, beside what is parked already; the residual stays.
        let mut owing = batching_burst(timer(1), timer(2));
        owing.owed = PathScope::Paths(path_set(&["/w/c5"]));
        let _ = profile.transition_state(ProfileState::Active(
            ActiveBurst::PreFire(Box::new(owing)),
            BurstFinish::ReturnToIdle,
        ));
        profile.park_burst_evidence();
        let mut residual = EntryNotes::default();
        residual.note(EntryNote::File(at("/w/c2")));
        let mut burst = rebasing_post(residual);
        burst.absorb(&EntryNote::File(at("/w/c6")));
        let _ = profile.transition_state(ProfileState::Active(
            ActiveBurst::PostFire(Box::new(burst)),
            BurstFinish::ReturnToIdle,
        ));
        profile.park_burst_evidence();
        assert!(
            profile
                .post_fire_burst()
                .is_some_and(|burst| burst.absorbed.is_empty() && !burst.residual.is_empty()),
            "what the run absorbed is taken; the residual stays for the burst a rebase restarts",
        );
        let drained = profile.take_standing_obligation();
        assert!(
            matches!(&drained, PathScope::Paths(paths) if held(paths) == [
                Path::new("/w/c5"), Path::new("/w/c6"),
            ]),
            "a rebase that could not read parks what its run absorbed: {drained:?}",
        );
    }

    /// A park on a non-Active state takes nothing — there is no burst, hence no evidence carrier;
    /// the empty take is absorbed as a no-op.
    #[test]
    fn park_burst_evidence_on_non_active_state_parks_nothing() {
        let mut tree = Tree::new();
        let resource = tree.ensure_root("anchor", ResourceRole::User);
        let mut profile = make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS, None);
        profile.park_burst_evidence();
        assert!(profile.take_standing_obligation().is_empty(), "Idle parks nothing");
    }

    // -----------------------------------------------------------------------
    // absorb window + fold-latch cascade
    // -----------------------------------------------------------------------

    /// `latch_fold` is a set-only monotone latch that reaches its target only through
    /// `Active(PreFire)`; `is_fold_latched` reads it back. The cascade is asymmetric by construction:
    /// `PostFire` has no latch (no-op), and `Idle` / `Pending` have no in-flight burst to override
    /// (no-op). An unlatched `Active(PreFire)` reads `false` — the latch is the only thing that flips
    /// it.
    #[test]
    fn latch_fold_cascade_reaches_only_active_pre_fire() {
        let mut tree = Tree::new();
        let resource = tree.ensure_root("anchor", ResourceRole::User);

        // Active(PreFire): latch flips the read.
        let mut pre_fire = ProfileState::Active(
            ActiveBurst::PreFire(Box::new(batching_burst(timer(1), timer(2)))),
            BurstFinish::ReturnToIdle,
        );
        assert!(!pre_fire.is_fold_latched(), "fresh PreFire reads unlatched");
        pre_fire.latch_fold();
        assert!(pre_fire.is_fold_latched(), "latch flips the PreFire read");

        // Active(PostFire): no latch field — latch is a no-op.
        let mut post_fire = ProfileState::Active(
            ActiveBurst::PostFire(Box::new(rebasing_post(EntryNotes::default()))),
            BurstFinish::ReturnToIdle,
        );
        post_fire.latch_fold();
        assert!(!post_fire.is_fold_latched(), "PostFire has no latch — the cascade no-ops");

        // Idle / Pending: no in-flight burst — latch is a no-op.
        for mut state in [ProfileState::Idle, pending(resource)] {
            state.latch_fold();
            assert!(
                !state.is_fold_latched(),
                "no in-flight pre-fire burst ⇒ latch no-ops, read stays false",
            );
        }
    }

    /// `arm_absorb` is set-plus-retro-latch in one operation: it sets the window unconditionally
    /// AND drives the latch cascade. On `Active(PreFire)` the in-flight burst retro-latches; on a
    /// state with no in-flight pre-fire burst (`Idle`) the window still stands for the next burst's
    /// birth consult but nothing latches. Re-arm is last-writer-wins over the whole window (mode
    /// AND expiry).
    #[test]
    fn arm_absorb_sets_window_and_retro_latches_active_pre_fire() {
        let mut tree = Tree::new();
        let resource = tree.ensure_root("anchor", ResourceRole::User);
        let base = std::time::Instant::now();

        // (i) Active(PreFire): window set AND in-flight burst retro-latched.
        let mut active = make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS, None);
        active.transition_state(active_pre_fire());
        assert!(!active.state().is_fold_latched(), "unlatched before arm");
        active.arm_absorb(base + SETTLE, AbsorbMode::ConsumeOnFirst);
        assert_eq!(
            active.absorb_window(),
            Some(&AbsorbWindow { expiry: base + SETTLE, mode: AbsorbMode::ConsumeOnFirst }),
        );
        assert!(active.state().is_fold_latched(), "arm retro-latches the in-flight PreFire burst");

        // (ii) Idle: window stands for the next birth, nothing latches.
        let mut idle = make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS, None);
        idle.arm_absorb(base + SETTLE, AbsorbMode::PersistUntil);
        assert!(idle.absorb_window().is_some(), "window armed on Idle");
        assert!(
            !idle.state().is_fold_latched(),
            "Idle has no in-flight burst — nothing retro-latches",
        );

        // (iii) Re-arm: last-writer-wins over mode AND expiry.
        let mut rearmed = make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS, None);
        rearmed.arm_absorb(base + SETTLE, AbsorbMode::ConsumeOnFirst);
        rearmed.arm_absorb(base + MAX_SETTLE, AbsorbMode::PersistUntil);
        assert_eq!(
            rearmed.absorb_window(),
            Some(&AbsorbWindow { expiry: base + MAX_SETTLE, mode: AbsorbMode::PersistUntil }),
            "re-arm overwrites the window wholesale",
        );
    }

    /// `note_absorb_fold` bumps `absorb_count` **unconditionally** (the fold happened), then retires
    /// the window only when the current window is a `ConsumeOnFirst`. `PersistUntil` survives the
    /// bump; an unarmed (`None`) window stays `None` while the count still advances.
    #[test]
    fn note_absorb_fold_bumps_count_and_consumes_only_consume_on_first() {
        let mut tree = Tree::new();
        let resource = tree.ensure_root("anchor", ResourceRole::User);
        let base = std::time::Instant::now();

        // ConsumeOnFirst: count bumps, window retires.
        let mut consume = make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS, None);
        consume.arm_absorb(base + SETTLE, AbsorbMode::ConsumeOnFirst);
        consume.note_absorb_fold();
        assert_eq!(consume.absorb_count(), 1);
        assert!(consume.absorb_window().is_none(), "ConsumeOnFirst retires on the first fold");

        // PersistUntil: count bumps, window stands.
        let mut persist = make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS, None);
        persist.arm_absorb(base + SETTLE, AbsorbMode::PersistUntil);
        persist.note_absorb_fold();
        assert_eq!(persist.absorb_count(), 1);
        assert!(persist.absorb_window().is_some(), "PersistUntil survives the fold");

        // No window: count still bumps unconditionally, stays None.
        let mut unarmed = make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS, None);
        unarmed.note_absorb_fold();
        assert_eq!(
            unarmed.absorb_count(),
            1,
            "the bump is unconditional — the fold happened even with no live window",
        );
        assert!(unarmed.absorb_window().is_none());
    }

    /// A conclusion that owed no run counts where something asked its burst for quiet, and nowhere
    /// else: a cold read's pin asked nothing.
    #[test]
    fn note_suppressed_counts_only_a_burst_asked_for_quiet() {
        let mut tree = Tree::new();
        let resource = tree.ensure_root("anchor", ResourceRole::User);
        let mut profile = make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS, None);
        profile.transition_state(active_pre_fire());
        profile.note_suppressed();
        assert_eq!(profile.suppressed_count(), 0, "nothing asked a cold read for quiet");

        let asked = crate::burst::WindowOpening {
            at: Instant::now(),
            by: crate::burst::WindowTrigger::Event,
            path: None,
        };
        profile.pre_fire_burst_mut().expect("a pre-fire burst").opened = Some(asked);
        profile.note_suppressed();
        assert_eq!(profile.suppressed_count(), 1, "an event asked");
    }

    /// `is_absorb_window_live` live-gates on `now < expiry`: `None` is never live; an armed window
    /// is live strictly before its expiry and inert at-or-after it (lazy expiry — the read never
    /// clears the window).
    #[test]
    fn is_absorb_window_live_gates_on_expiry() {
        let mut tree = Tree::new();
        let resource = tree.ensure_root("anchor", ResourceRole::User);
        let base = std::time::Instant::now();

        let mut profile = make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS, None);
        assert!(!profile.is_absorb_window_live(base), "no window armed ⇒ never live");

        profile.arm_absorb(base + SETTLE, AbsorbMode::PersistUntil);
        assert!(profile.is_absorb_window_live(base), "before expiry ⇒ live");
        assert!(
            !profile.is_absorb_window_live(base + SETTLE),
            "at expiry ⇒ inert (now < expiry is strict)"
        );
        assert!(!profile.is_absorb_window_live(base + SETTLE + SETTLE), "beyond expiry ⇒ inert");
    }

    /// `absorb_window` borrows the armed window **without** live-gating — the contrast with
    /// `is_absorb_window_live`. Arming with an already-past expiry leaves the window observably
    /// `Some` for the projection surface, while the live gate reads `false`.
    #[test]
    fn absorb_window_does_not_live_gate() {
        let mut tree = Tree::new();
        let resource = tree.ensure_root("anchor", ResourceRole::User);
        let now = std::time::Instant::now();
        let past = now.checked_sub(SETTLE).expect("monotonic clock past origin");

        let mut profile = make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS, None);
        profile.arm_absorb(past, AbsorbMode::PersistUntil);
        assert_eq!(
            profile.absorb_window(),
            Some(&AbsorbWindow { expiry: past, mode: AbsorbMode::PersistUntil }),
            "absorb_window borrows the armed window regardless of expiry",
        );
        assert!(
            !profile.is_absorb_window_live(now),
            "the same window is not live — the gate, not the borrow, applies expiry",
        );
    }

    #[test]
    fn profile_new_threads_kind_param() {
        let mut tree = Tree::new();
        let resource = tree.ensure_root("anchor", ResourceRole::User);
        let classified =
            make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS, Some(ResourceKind::Dir));
        assert_eq!(classified.kind(), Some(ResourceKind::Dir));
        let unprobed = make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS, None);
        assert_eq!(unprobed.kind(), None);
    }

    #[test]
    fn read_accessors_project_the_sum() {
        let mut tree = Tree::new();
        let resource = tree.ensure_root("anchor", ResourceRole::User);
        let mut profile = make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS, None);

        // Fresh: Unclassified — every anchor projection empty.
        assert!(matches!(profile.state(), ProfileState::Idle));
        assert_eq!(profile.anchor_claim(), AnchorClaim::None);
        assert_eq!(profile.kind(), None);
        assert_eq!(profile.baseline(), &Baseline::Unset);
        assert!(profile.view().is_none());
        assert!(!profile.has_view());
        assert!(profile.view_dir().is_none());
        assert!(profile.baseline_dir().is_none());

        // A first view: Dir, the baseline pinned to it.
        profile.install_view_dir(empty_dir_snapshot());
        profile.install_anchor_claim_held();

        assert_eq!(profile.anchor_claim(), AnchorClaim::Held);
        assert_eq!(profile.kind(), Some(ResourceKind::Dir));
        assert!(matches!(profile.baseline(), Baseline::Snapshot(TreeSnapshot::Dir(_))));
        assert!(matches!(profile.view(), Some(TreeSnapshot::Dir(_))));
        assert!(profile.has_view());
        assert!(profile.view_dir().is_some(), "Dir view borrowable");
        assert!(profile.baseline_dir().is_some(), "Dir baseline borrowable");
    }

    #[test]
    fn transition_state_replaces_and_returns_prior() {
        let mut tree = Tree::new();
        let resource = tree.ensure_root("anchor", ResourceRole::User);
        let mut profile = make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS, None);

        let prior = profile.transition_state(pending(resource));
        assert!(matches!(prior, ProfileState::Idle));
        assert!(matches!(profile.state(), ProfileState::Pending(_)));

        let prior = profile.transition_state(ProfileState::Idle);
        assert!(matches!(prior, ProfileState::Pending(_)));
        assert!(matches!(profile.state(), ProfileState::Idle));
    }

    /// [`ProfileMap::map_state`] is the transform dual of [`ProfileMap::transition_state`]: it hands
    /// the prior to the closure by value, installs the [`ProfileState`] the closure computes from
    /// it, threads the auxiliary `R` back out, and reconciles [`ProfileMap::nonsteady`] across the
    /// one resulting edge in a single reconcile. A stale id short-circuits to `None` without running
    /// the closure: the `?` the fire-boundary callers (`finish_burst_to_idle`'s `.flatten()`) branch
    /// on.
    #[test]
    fn map_state_transforms_reconciles_once_and_skips_stale() {
        let mut tree = Tree::new();
        let resource = tree.ensure_root("anchor", ResourceRole::User);
        let mut profiles = ProfileMap::new();
        let profile =
            profiles.attach(&mut tree, make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS, None));
        // A fresh Profile births steady Idle; the descent entry's `transition_state(Pending)` records
        // the +1.
        assert_eq!(profiles.nonsteady(), 0, "a fresh Profile births steady");
        let _ = profiles.transition_state(profile, pending(resource));
        assert_eq!(profiles.nonsteady(), 1, "the Idle → Pending push records the carrier edge");

        // Transform Pending → Active(PreFire). The closure consumes the prior by value and computes
        // the next from it; the auxiliary `R` is threaded back out. Pending → Active is a nonsteady
        // true → false edge.
        let auxiliary = profiles.map_state(profile, |prior| {
            assert!(
                matches!(prior, ProfileState::Pending(_)),
                "the closure consumes the prior state by value",
            );
            (active_pre_fire(), 0xABCD_u32)
        });
        assert_eq!(auxiliary, Some(0xABCD), "the live-id path threads the auxiliary R out");
        assert!(
            matches!(profiles.get(profile).unwrap().state(), ProfileState::Active(_, _)),
            "the closure's computed state is installed",
        );
        assert_eq!(
            profiles.nonsteady(),
            0,
            "the single Active edge reconciled the carrier count once (1 → 0)",
        );

        // A stale id never runs the closure and returns `None` — the outer `None`
        // `finish_burst_to_idle` flattens against.
        let stale: Option<()> = profiles.map_state(ProfileId::default(), |s| (s, ()));
        assert!(stale.is_none(), "stale id short-circuits to None without transforming");
        assert_eq!(profiles.nonsteady(), 0, "a stale-id no-op leaves the carrier count untouched");
    }

    /// An anchor's loss takes its kind and view and leaves the baseline, whatever kind of object
    /// takes the name again: the return is measured against it, and a view over it is no first read.
    #[test]
    fn the_baseline_outlives_the_anchors_loss() {
        let mut tree = Tree::new();
        let resource = tree.ensure_root("anchor", ResourceRole::User);
        let mut profile = make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS, None);
        let held = listing([("a", file(1, 10))]);
        profile.install_view_dir(Arc::clone(&held));
        let kept = Baseline::Snapshot(TreeSnapshot::Dir(held));

        profile.clear_anchor_classification();
        profile.clear_anchor_classification();
        assert_eq!((profile.kind(), profile.has_view()), (None, false));
        assert_eq!(profile.baseline(), &kept, "the loss leaves the baseline");

        profile.transition_state(pending(resource));
        profile.materialize_anchor(ResourceKind::File);
        profile.install_view_file(empty_leaf_entry());
        assert_eq!(profile.baseline(), &kept, "the return is no first read");
        assert!(profile.differs());
        let diff = profile.net_diff();
        let relative_paths = |entries: &[crate::diff::EntryRef]| -> Vec<CompactString> {
            entries.iter().map(|e| e.relative.clone()).collect()
        };
        assert_eq!(
            (relative_paths(&diff.deleted), relative_paths(&diff.created)),
            (vec!["a".into()], vec!["".into()])
        );
    }

    #[test]
    fn materialize_anchor_classifies_from_pending() {
        let mut tree = Tree::new();
        let resource = tree.ensure_root("anchor", ResourceRole::User);
        let mut profile = make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS, None);
        profile.transition_state(pending(resource));

        profile.materialize_anchor(ResourceKind::Dir);

        assert!(matches!(profile.state(), ProfileState::Idle));
        assert_eq!(
            profile.anchor_claim(),
            AnchorClaim::None,
            "the claim is the engine's to install, with its Tree contribution",
        );
        assert_eq!(profile.kind(), Some(ResourceKind::Dir));
        assert!(!profile.has_view(), "materialised, not yet grafted");
        assert_eq!(profile.baseline(), &Baseline::Unset);
    }

    #[test]
    #[cfg_attr(not(debug_assertions), ignore = "debug_assert! is compiled out in release")]
    #[should_panic(expected = "state must be Pending")]
    fn materialize_anchor_panics_when_not_pending() {
        let mut tree = Tree::new();
        let resource = tree.ensure_root("anchor", ResourceRole::User);
        let mut profile = make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS, None);
        // Fresh Profile is Idle, not Pending — precondition breach.
        profile.materialize_anchor(ResourceKind::Dir);
    }

    #[test]
    #[cfg_attr(not(debug_assertions), ignore = "debug_assert! is compiled out in release")]
    #[should_panic(expected = "anchor_claim must be None")]
    fn materialize_anchor_panics_when_claim_held() {
        let mut tree = Tree::new();
        let resource = tree.ensure_root("anchor", ResourceRole::User);
        let mut profile = make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS, None);
        profile.transition_state(pending(resource));
        profile.install_anchor_claim_held();
        profile.materialize_anchor(ResourceKind::Dir);
    }

    #[test]
    #[cfg_attr(not(debug_assertions), ignore = "debug_assert! is compiled out in release")]
    #[should_panic(expected = "anchor must be Unclassified")]
    fn materialize_anchor_panics_when_already_classified() {
        let mut tree = Tree::new();
        let resource = tree.ensure_root("anchor", ResourceRole::User);
        let mut profile = make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS, None);
        profile.transition_state(pending(resource));
        profile.anchor = AnchorClassification::Dir { view: None };
        profile.materialize_anchor(ResourceKind::Dir);
    }

    #[test]
    fn anchor_claim_setters_are_idempotent() {
        let mut tree = Tree::new();
        let resource = tree.ensure_root("anchor", ResourceRole::User);
        let mut profile = make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS, None);

        profile.install_anchor_claim_held();
        assert_eq!(profile.anchor_claim(), AnchorClaim::Held);
        profile.install_anchor_claim_held();
        assert_eq!(profile.anchor_claim(), AnchorClaim::Held, "idempotent against Held");

        profile.release_anchor_claim_now();
        assert_eq!(profile.anchor_claim(), AnchorClaim::None);
        profile.release_anchor_claim_now();
        assert_eq!(profile.anchor_claim(), AnchorClaim::None, "idempotent against None");
    }

    #[test]
    fn pre_fire_burst_mut_some_only_on_pre_fire_and_mutation_persists() {
        let mut tree = Tree::new();
        let resource = tree.ensure_root("anchor", ResourceRole::User);
        let mut profile = make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS, None);

        assert!(profile.pre_fire_burst_mut().is_none(), "Idle has no pre-fire");
        profile.transition_state(pending(resource));
        assert!(profile.pre_fire_burst_mut().is_none(), "Pending has no pre-fire");
        profile.transition_state(active_post_fire());
        assert!(profile.pre_fire_burst_mut().is_none(), "PostFire has no pre-fire");

        profile.transition_state(active_pre_fire());
        let burst = profile.pre_fire_burst_mut().expect("PreFire carries the payload");
        burst.deadline = Deadline::Reached;
        assert_eq!(
            profile.pre_fire_burst_mut().expect("still PreFire").deadline,
            Deadline::Reached,
            "mutation through the projection persists",
        );
    }

    #[test]
    fn post_fire_burst_mut_some_only_on_post_fire_and_mutation_persists() {
        let mut tree = Tree::new();
        let resource = tree.ensure_root("anchor", ResourceRole::User);
        let mut profile = make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS, None);

        assert!(profile.post_fire_burst_mut().is_none(), "Idle has no post-fire");
        profile.transition_state(active_pre_fire());
        assert!(profile.post_fire_burst_mut().is_none(), "PreFire has no post-fire");

        profile.transition_state(active_post_fire());
        let burst = profile.post_fire_burst_mut().expect("PostFire carries the payload");
        burst.residual.named.note(EntryNote::File(Arc::from(Path::new("/w/anchor"))));
        assert_eq!(
            held(&profile.post_fire_burst_mut().expect("still PostFire").residual.named.files),
            [Path::new("/w/anchor")],
            "mutation through the projection persists",
        );
    }

    #[test]
    fn delegators_route_to_profile_state() {
        let mut tree = Tree::new();
        let resource = tree.ensure_root("anchor", ResourceRole::User);
        let mut first = make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS, None);

        // descent_state_mut: Some only on Pending; advancing persists.
        assert!(first.descent_state_mut().is_none());
        first.transition_state(ProfileState::Pending(DescentState::new(
            resource,
            DescentRemaining::from_vec(vec![CompactString::from("a"), CompactString::from("b")])
                .expect("non-empty"),
            ProbeSlot::empty(),
            DescentEntry::Attach,
        )));
        first
            .descent_state_mut()
            .expect("Pending carries descent")
            .remaining_segments_mut()
            .advance();
        assert_eq!(
            first
                .descent_state_mut()
                .expect("still Pending")
                .remaining_segments()
                .iter()
                .cloned()
                .collect::<Vec<_>>(),
            vec![CompactString::from("b")],
        );

        // take_probe delegates to ProfileState::take_probe: arming the Pending descent slot through
        // the typed mint edge, then taking it idles the machine state (the take is the linear
        // consume, so the slot is never dropped armed).
        first.descent_state_mut().expect("still Pending").arm_probe(ProbeCorrelation::from(7));
        assert_eq!(first.take_probe(), Some(ProbeCorrelation::from(7)));
        assert_eq!(first.take_probe(), None, "delegate idled the slot");

        // mark/clear_active_for_reap delegate the bool semantics; the mark carries the floor.
        let mut second = make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS, None);
        assert!(!second.mark_deferred_reap(SETTLE), "Idle cannot be marked");
        assert!(!second.clear_deferred_reap(), "Idle has nothing to clear");
        second.transition_state(active_pre_fire());
        assert!(second.mark_deferred_reap(SETTLE), "Active flips to Reap");
        assert_eq!(
            second.state().burst_finish(),
            Some(BurstFinish::Reap { settle: SETTLE }),
            "the zombie carries its departed Sub's settle",
        );
        assert!(second.clear_deferred_reap(), "zombie revived");
        assert!(!second.clear_deferred_reap(), "nothing left to clear");
    }

    #[test]
    fn take_view_takes_leaves_the_baseline_and_is_idempotent() {
        let mut tree = Tree::new();
        let resource = tree.ensure_root("anchor", ResourceRole::User);
        let mut classified = make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS, None);
        classified.install_view_dir(empty_dir_snapshot());
        let baseline = classified.baseline().clone();

        let taken = classified.take_view();
        assert!(matches!(taken, Some(TreeSnapshot::Dir(_))));
        assert!(!classified.has_view(), "take leaves the view None");
        assert_eq!(classified.baseline(), &baseline, "take_view does not disturb the baseline");
        assert!(classified.take_view().is_none(), "second take is idempotent");

        // Unclassified short-circuits to None.
        let mut unclassified = make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS, None);
        assert!(unclassified.take_view().is_none(), "Unclassified has no view");
    }

    /// Guarded random walk over the public anchor mutators, asserting after every op that the
    /// projection surface stays consistent with the underlying sum and that a view implies a
    /// baseline. The snapshot-shape invariant is *structural* (no representable
    /// `AnchorClassification` violates it) — these assertions are the defense-in-depth tripwire that
    /// would catch a future flat-field regression or a projection bug. Guards respect each mutator's
    /// documented precondition so a step trips the consistency check, never a precondition
    /// `debug_assert!`. Deterministic xorshift64 PRNG, seed pinned in the fn name; 16 fresh Profiles
    /// so the one-shot `materialize_anchor` is exercised.
    #[test]
    fn anchor_projection_consistent_under_random_api_walk_seed_0x5eed_f00d() {
        struct XorShift64(u64);
        impl XorShift64 {
            fn next_u64(&mut self) -> u64 {
                let mut state = self.0;
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                self.0 = state;
                state
            }
            fn below(&mut self, bound: u64) -> u64 {
                self.next_u64() % bound
            }
        }

        fn is_dir(snapshot: &TreeSnapshot) -> bool {
            matches!(snapshot, TreeSnapshot::Dir(_))
        }

        // Every public projection must agree with the underlying sum, and a view implies a baseline.
        fn assert_invariants(profile: &Profile, op: &str) {
            let view = profile.view();
            if let (Some(kind), Some(snapshot)) = (profile.kind(), &view) {
                assert_eq!(
                    matches!(kind, ResourceKind::Dir),
                    is_dir(snapshot),
                    "kind/view variant after {op}",
                );
            }
            assert_eq!(
                profile.has_view(),
                view.is_some(),
                "has_view disagrees with view() after {op}"
            );
            assert_eq!(
                profile.view_dir().is_some(),
                matches!(&view, Some(TreeSnapshot::Dir(_))),
                "view_dir disagrees with view() after {op}",
            );
            assert_eq!(
                profile.baseline_dir().is_some(),
                matches!(profile.baseline(), Baseline::Snapshot(TreeSnapshot::Dir(_))),
                "baseline_dir disagrees with baseline() after {op}",
            );
            assert!(
                !(profile.has_view() && matches!(profile.baseline(), Baseline::Unset)),
                "a view with no baseline after {op}",
            );
            if matches!(profile.anchor, AnchorClassification::Unclassified) {
                assert_eq!(profile.kind(), None, "Unclassified ⇒ kind None after {op}");
                assert!(view.is_none(), "Unclassified ⇒ no view after {op}");
            }
        }

        let mut master = XorShift64(0x5EED_F00D_D1CE_C0DE);
        let mut tree = Tree::new();
        let resource = tree.ensure_root("anchor", ResourceRole::User);

        for _ in 0..16 {
            let mut profile = make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS, None);
            let mut generator = XorShift64(master.next_u64() | 1);
            assert_invariants(&profile, "construction");

            for _ in 0..512 {
                // Ops 0..=5 are the six anchor-classification mutators (install_dir / install_file
                // / clear / materialize / rebase / take_view); ops 6..=9 drive the orthogonal
                // ProfileState axis so the materialize precondition (`Pending`) is reachable
                // mid-walk.
                match generator.below(10) {
                    0 => {
                        // Precondition: not File-classified (cross-arm graft is a dispatcher-boundary
                        // breach).
                        if !matches!(profile.kind(), Some(ResourceKind::File)) {
                            profile.install_view_dir(empty_dir_snapshot());
                            assert_invariants(&profile, "install_view_dir");
                        }
                    }
                    1 => {
                        if !matches!(profile.kind(), Some(ResourceKind::Dir)) {
                            profile.install_view_file(empty_leaf_entry());
                            assert_invariants(&profile, "install_view_file");
                        }
                    }
                    2 => {
                        profile.clear_anchor_classification();
                        assert_invariants(&profile, "clear_anchor_classification");
                    }
                    3 => {
                        // Precondition: Pending, no claim, Unclassified.
                        let pending = matches!(profile.state(), ProfileState::Pending(_));
                        if pending
                            && profile.anchor_claim() == AnchorClaim::None
                            && profile.kind().is_none()
                        {
                            let kind = if generator.below(2) == 0 {
                                ResourceKind::Dir
                            } else {
                                ResourceKind::File
                            };
                            profile.materialize_anchor(kind);
                            assert_invariants(&profile, "materialize_anchor");
                        }
                    }
                    4 => {
                        // Precondition: a live view to settle.
                        if profile.has_view() {
                            profile.rebase_baseline(Path::new("/anchor"));
                            assert_invariants(&profile, "rebase_baseline");
                        }
                    }
                    5 => {
                        // Total across the sum, no precondition: Unclassified ⇒ no-op `None`;
                        // File/Dir ⇒ takes the view, leaving the baseline untouched.
                        profile.take_view();
                        assert_invariants(&profile, "take_view");
                    }
                    6 => {
                        profile.transition_state(ProfileState::Idle);
                        assert_invariants(&profile, "transition_state(Idle)");
                    }
                    7 => {
                        profile.transition_state(pending(resource));
                        assert_invariants(&profile, "transition_state(Pending)");
                    }
                    8 => {
                        profile.transition_state(active_pre_fire());
                        assert_invariants(&profile, "transition_state(PreFire)");
                    }
                    _ => {
                        profile.transition_state(active_post_fire());
                        assert_invariants(&profile, "transition_state(PostFire)");
                    }
                }
            }
        }
    }

    /// `Profile::new`'s `kind` → sum projection is total: `None` ⇒ `Unclassified`, `Some(Dir)` /
    /// `Some(File)` ⇒ a classified anchor with no view.
    #[test]
    fn profile_new_projects_kind_to_initial_state() {
        let mut tree = Tree::new();
        let resource = tree.ensure_root("anchor", ResourceRole::User);

        let unclassified = make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS, None);
        assert!(matches!(unclassified.anchor, AnchorClassification::Unclassified));
        assert_eq!(unclassified.kind(), None);

        let classified_dir =
            make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS, Some(ResourceKind::Dir));
        assert!(matches!(classified_dir.anchor, AnchorClassification::Dir { view: None }));
        assert_eq!(classified_dir.kind(), Some(ResourceKind::Dir));
        assert!(!classified_dir.has_view());

        let classified_file =
            make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS, Some(ResourceKind::File));
        assert!(matches!(classified_file.anchor, AnchorClassification::File { view: None }));
        assert_eq!(classified_file.kind(), Some(ResourceKind::File));
    }

    /// `Some(ResourceKind::Unknown)` is defensively dead — the sole production caller threads
    /// `Resource::kind()` which maps `Unknown → None`. Release builds degrade to `Unclassified` (same
    /// shape as `None`) rather than constructing an illegal state; debug builds trip the
    /// `debug_assert!`.
    #[test]
    #[cfg_attr(not(debug_assertions), ignore = "debug_assert! is compiled out in release")]
    #[should_panic(expected = "Resource::kind() yields Unknown→None")]
    fn profile_new_unknown_kind_is_defensively_dead() {
        let mut tree = Tree::new();
        let resource = tree.ensure_root("anchor", ResourceRole::User);
        let _ = make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS, Some(ResourceKind::Unknown));
    }

    /// `debug_assert_anchor_coherent` enforces the residual cross-axis invariant `Pending | Parked
    /// ⇒ Unclassified ∧ ¬Held`. The happy path (every shape outside `Pending` / `Parked`, or either
    /// while `Unclassified`) is silent; a classified `Pending` trips (the `Parked` trip is the same
    /// assert).
    #[test]
    fn anchor_coherent_is_silent_on_reachable_shapes() {
        let mut tree = Tree::new();
        let resource = tree.ensure_root("anchor", ResourceRole::User);
        let mut profile = make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS, None);

        profile.debug_assert_anchor_coherent(); // Idle + Unclassified
        profile.transition_state(pending(resource));
        profile.debug_assert_anchor_coherent(); // Pending + Unclassified ✓
        profile.transition_state(ProfileState::Parked);
        profile.debug_assert_anchor_coherent(); // Parked + Unclassified ✓
        profile.transition_state(ProfileState::Idle);
        profile.install_view_dir(empty_dir_snapshot());
        profile.debug_assert_anchor_coherent(); // Idle + classified ✓
    }

    #[test]
    #[cfg_attr(not(debug_assertions), ignore = "debug_assert! is compiled out in release")]
    #[should_panic(expected = "Pending Profile must be Unclassified")]
    fn anchor_coherent_trips_on_classified_pending() {
        let mut tree = Tree::new();
        let resource = tree.ensure_root("anchor", ResourceRole::User);
        let mut profile = make_profile(resource, scan(), MAX_SETTLE, NO_EVENTS, None);
        profile.transition_state(pending(resource));
        profile.anchor = AnchorClassification::Dir { view: None };
        profile.debug_assert_anchor_coherent();
    }
}
