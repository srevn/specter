//! Free-function projections of engine + driver state into
//! [`ResponsePayload`](crate::ipc::protocol::ResponsePayload)-bound carriers: what an operator's
//! watch says of itself ([`watch`], [`watches`]), with what the engine cannot say — a time as the
//! wire writes it, and what it runs in the config's keys.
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
mod show;
mod status;

pub(super) use list::list;
pub(super) use show::show;
pub(super) use status::status;

use std::time::SystemTime;

use specter_engine::{Engine, RunEnd, WatchAccount};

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

/// A watch's last run ([`specter_engine::FireHistory::last_run`]) as an answer tells it.
impl From<(SystemTime, RunEnd)> for WireLastRun {
    fn from((at, RunEnd { commands, failures }): (SystemTime, RunEnd)) -> Self {
        Self { at: WireTime::from(at), commands, failures }
    }
}
