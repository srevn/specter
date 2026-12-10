//! The input a step consumes.

use specter_core::{
    ContribKey, EffectCompletion, FsEvent, ProbeResponse, ProfileId, ResourceId, SubAttachRequest,
    SubId, SubRegistryDiff, TimerId, TimerKind, WatchOutcome,
};
use std::time::Duration;

/// What one step is handed: what a watch or an actor says, a timer's expiry, or an operator's
/// command.
#[derive(Debug)]
pub enum Input {
    FsEvent {
        resource: ResourceId,
        event: FsEvent,
    },
    ProbeResponse(ProbeResponse),
    /// Engine timer fired. `profile` and `kind` are stamped at schedule time and routed back
    /// unchanged; `id` is the lazy-invalidation epoch that disambiguates a live timer from a
    /// superseded one for the same `(profile, kind)` slot.
    TimerExpired {
        profile: ProfileId,
        kind: TimerKind,
        id: TimerId,
    },
    /// One Effect's completion, as the actuator answers it.
    EffectComplete(EffectCompletion),
    /// The answer to `resource`'s watch, which `asker` asked for, as a test forges it: the round
    /// answers a step's own watch ops with no input ([`crate::Engine::answer_watches`]).
    WatchResponse {
        resource: ResourceId,
        asker: Option<ContribKey>,
        outcome: WatchOutcome,
    },
    /// Hot-reload diff payload. **Name-keyed**: the loader carries operator names, never engine ids.
    /// The engine's `on_config_diff` resolves each name to its live id through the registry's
    /// `by_name` index, then applies the buckets atomically in one step — removals → modifications
    /// → additions — all merging into a single sorted [`crate::StepOutput`].
    ConfigDiff(SubRegistryDiff),
    /// The sensor dropped notes — a change, or a watch's departure, the kernel had queued — so no
    /// view and no watch is vouched for across them.
    SensorOverflow,
    /// Attach a Sub. The engine resolves the request's anchor (path or resource), mints a fresh
    /// Profile if `(anchor, config_hash)` doesn't already index one, registers the Sub, and starts
    /// the Seed burst (immediate path) or descent (pending path).
    ///
    /// The minted [`SubId`] is owned by the engine's registry and resolved by name through its
    /// `by_name` index. A successful attach narrates [`specter_core::Diagnostic::SubAttached`]; a
    /// path rejection (`Tree::parse_attach_path` failure) narrates
    /// [`specter_core::Diagnostic::AttachPathInvalid`] with no Sub registered.
    AttachSub(SubAttachRequest),
    /// Detach a Sub. The engine drops the Sub from the registry and either reaps the Profile
    /// (Idle/Pending: immediate, once no Subs remain) or marks it for deferred-reap (Active:
    /// [`specter_core::BurstFinish::Reap`]). Stale [`SubId`] yields a
    /// [`specter_core::Diagnostic::DetachUnknownSub`].
    DetachSub(SubId),
    /// Arm the operator `absorb` window on each Profile `sub`'s watch fires on
    /// ([`specter_core::SubRegistry::firing_profiles`]): its next fireable burst, or the one in
    /// flight, advances the baseline silently instead of firing — an expected replication folded
    /// into the settled reference, not echoed ([`specter_core::Diagnostic::AbsorbArmed`] per window,
    /// [`specter_core::Diagnostic::QuiescenceAbsorbed`] per fold). A window is per Profile: every
    /// Sub on it folds together. A stale `sub` arms nothing.
    ///
    /// `duration` is the window length: `None` ⇒ one `settle` interval of the Profile it arms,
    /// consume-on-first (a one-shot cover for a single replication); `Some(d)` ⇒ a window persisting
    /// `d` (a run of them). The engine derives each `(expiry, mode)`, so the wire carries only the
    /// raw duration.
    ArmAbsorb {
        sub: SubId,
        duration: Option<Duration>,
    },
}
