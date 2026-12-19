//! Free-function projections of engine + driver state into
//! [`ResponsePayload`](crate::ipc::protocol::ResponsePayload)-bound carriers: what an operator's
//! watch says of itself ([`watch`], [`watches`]), with what the engine cannot say — an instant on
//! the wall clock, and a program as the config spells it.
//!
//! Pure functions: each carrier owns what it holds, written to a client after the borrow ends. No
//! I/O, no `Arc<Mutex>`, no engine mutation.
//!
//! Lives on the daemon side ([`crate::driver::ipc::project`]) because the source data
//! ([`specter_engine::Engine`], [`crate::driver::DriverState`] and [`crate::loader::Loader`]) is
//! driver-owned. The "projection lives at the source" rule the codebase encodes for
//! [`crate::driver::state`]'s `From<LastReload> for WireLastReload` applies here too — the wire-side
//! vocabulary at [`crate::ipc`] stays a true leaf with no `crate::driver` import.

mod list;
mod program;
mod show;
mod status;

pub(super) use list::list;
pub(super) use show::show;
pub(super) use status::status;

use std::time::Instant;

use specter_engine::{Engine, RunEnd, WatchAccount};

use crate::driver::DriverState;
use crate::ipc::protocol::WireLastRun;
use crate::ipc::wire::WireTime;
use crate::loader::CONFIG_WATCH;

/// The operator's watch `name` names: any the engine holds, a match of a dynamic watch among them,
/// but one by the name kept for the daemon's own ([`CONFIG_WATCH`]). Every verb finds an operator's
/// watch through this or [`watches`].
#[must_use]
pub(super) fn watch<'e>(engine: &'e Engine, name: &str) -> Option<WatchAccount<'e>> {
    engine.watch(name).filter(|watch| watch.name() != CONFIG_WATCH)
}

/// Every watch of the operator's the engine holds, in the registry's order.
pub(super) fn watches(engine: &Engine) -> impl Iterator<Item = WatchAccount<'_>> {
    engine.watches().filter(|watch| watch.name() != CONFIG_WATCH)
}

/// Project an engine-monotonic [`Instant`] onto the wire's wall clock through the driver's startup
/// anchor pair.
///
/// `Instant` is monotonic and not directly displayable; the wire emits RFC3339 strings. The anchor
/// pair (`start_wall`, `start_instant`) is captured atomically in [`DriverState::new`], so the
/// projection agrees with the operator's wall clock at boot.
///
/// `at < start_instant` is structurally impossible (the engine records fires after the driver
/// starts); `saturating_duration_since` guards the type-system corner anyway.
///
/// `start_wall + duration` overflow is unreachable in any realistic operating window (`i64::MAX`
/// seconds past the epoch); no guard.
pub(super) fn project_wall(driver_state: &DriverState, at: Instant) -> WireTime {
    WireTime::from(
        driver_state.start_wall + at.saturating_duration_since(driver_state.start_instant),
    )
}

/// Project how a watch's last run ended, at `at` ([`specter_engine::FireHistory::last_run`]), onto
/// the wire: the `list` row's and the `show` detail block's `last_run`.
pub(super) fn project_last_run(
    driver_state: &DriverState, (at, end): (Instant, RunEnd),
) -> WireLastRun {
    WireLastRun {
        at: project_wall(driver_state, at),
        commands: end.commands,
        failures: end.failures,
    }
}
