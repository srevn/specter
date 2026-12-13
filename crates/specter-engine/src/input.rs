//! The input a step consumes.

use crate::model::TimerKind;
use specter_core::{
    EffectCompletion, FsEvent, ProbeResponse, ProfileId, ResourceId, SubId, TimerId, WatchSet,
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
    /// The sensor dropped notes — a change, or a watch's departure, the kernel had queued — so no
    /// view and no watch is vouched for across them.
    SensorOverflow,
    /// The watches the operator wants, whole: the engine brings the Subs requests made to them.
    Watches(WatchSet),
    /// Arm the operator `absorb` window on each Profile `sub`'s watch fires on, its own or, a dynamic
    /// watch's, each of its matches': its next fireable burst, or the one in flight, advances the
    /// baseline silently instead of firing — an expected replication folded into the settled
    /// reference, not echoed ([`specter_core::Diagnostic::AbsorbArmed`] per window,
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
