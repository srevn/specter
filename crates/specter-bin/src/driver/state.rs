//! `DriverState` — process-level facts the engine driver carries for the lifetime of the daemon.
//! Owned by [`super::EngineDriver`]; mutated only through edge methods on this type.
//!
//! The struct collects load-bearing process metadata that has no natural home on `Engine`, `Loader`,
//! or any channel bundle:
//!
//! - **Start** (`start_wall`) — wall-clock (`SystemTime`), captured once at [`DriverState::new`],
//!   invariant for the process lifetime: the boot display, and what the uptime is counted from.
//! - **Reload counter** (`reload_count`) — bumped by [`DriverState::record_reload`] at each reload
//!   the loader took, an unchanged file's too; a refused one is never counted.
//! - **Most-recent reload attribution** (`last_reload`) — wall-clock and trigger lifted into a single
//!   [`LastReload`] observable; `None` before the first reload fires, `Some` after.
//! - **Socket path** (`socket_path`) — the UNIX-socket path the IPC server bound to. Set once in
//!   [`DriverState::new`] from the path `app::try_run` passed to `socket::bind_socket_atomic`;
//!   invariant for the daemon's lifetime (no setter). Read by the IPC `status` projection so
//!   operators see the exact path the listener is serving.
//!
//! **Sole writer:** [`DriverState::record_reload`]. The counter and the [`LastReload`] pair move
//! together as one observable transition. The [`LastReload`] sum type makes the "both attribution
//! fields present together" invariant structural rather than a convention enforced across two
//! `Option` fields.
//!
//! # Visibility
//!
//! `pub(crate)` so [`crate::driver::ipc::project`] can project the recorded facts into the wire-side
//! `StatusResponse`. The fields are `pub(crate)` for the same reason — projection reads them
//! directly. The write-once-via-`record_reload` invariant for the counters survives because the
//! *driver* owns the only `&mut DriverState` (it is a field of [`super::EngineDriver`]); a
//! `&DriverState` borrow handed out cross-module cannot mutate.

use crate::ipc::protocol::WireLastReload;
use crate::ipc::wire::WireTime;
use specter_core::ReloadTrigger;
use std::path::PathBuf;
use std::time::SystemTime;

/// Driver-owned process facts. See module rustdoc.
#[derive(Debug)]
pub(crate) struct DriverState {
    /// Wall-clock startup time — `SystemTime::now()` at [`Self::new`]. The operator-meaningful boot
    /// display reads off this, and the uptime is counted from it.
    pub(crate) start_wall: SystemTime,
    /// Successful-reload counter. Bumped by [`Self::record_reload`] — covers SIGHUP, a run of the
    /// config file's own watch, and IPC reload. Parse-fail does NOT bump (the helper short-circuits
    /// before the record call).
    pub(crate) reload_count: u64,
    /// Most recent successful reload — wall-clock + trigger as one observable. `None` before the
    /// first reload fires. Packing both into one struct makes the impossible product `(Some, None)`
    /// / `(None, Some)` unconstructable at the type level — see [`LastReload`].
    pub(crate) last_reload: Option<LastReload>,
    /// UNIX-socket path the IPC server bound to. Set once in [`Self::new`] from `app::try_run`'s
    /// resolved path (which it also hands to `socket::bind_socket_atomic`); the projection's
    /// `socket_path` therefore exactly matches the bound listener. Invariant for the daemon's
    /// lifetime — no setter.
    pub(crate) socket_path: PathBuf,
}

impl DriverState {
    /// Construct at process boot, `start_wall` read here. Reload counters initialise to a
    /// fresh-process zero state. `socket_path` is the path the IPC server is bound to (resolved by
    /// `app::try_run` and threaded through `EngineDriver::new`).
    pub(crate) fn new(socket_path: PathBuf) -> Self {
        Self { start_wall: SystemTime::now(), reload_count: 0, last_reload: None, socket_path }
    }

    /// Record a reload the loader took — counter + attribution move together. Bumps
    /// [`Self::reload_count`] (with `saturating_add` guarding the practically-unreachable
    /// `u64`-overflow case) and stamps [`Self::last_reload`] with `at` plus the caller's `trigger`,
    /// packed as one [`LastReload`]. A refused reload never reaches it.
    pub(crate) const fn record_reload(&mut self, trigger: ReloadTrigger, at: SystemTime) {
        self.reload_count = self.reload_count.saturating_add(1);
        self.last_reload = Some(LastReload { at, via: trigger });
    }
}

/// Most-recent successful reload — wall-clock + attribution as one observable. The struct carries
/// the invariant "both fields present iff at least one reload has fired"; packing both fields into
/// one struct makes the invariant structural (the impossible `(Some(at), None)` / `(None, Some(via))`
/// products are unconstructable). [`DriverState::record_reload`] is the sole constructor; the
/// wire-side mirror [`WireLastReload`] keeps the JSON shape flat via `#[serde(flatten)]`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct LastReload {
    /// When it was taken, by the wall clock.
    pub(crate) at: SystemTime,
    /// What drove this reload. See [`ReloadTrigger`].
    pub(crate) via: ReloadTrigger,
}

/// Projection lives at the source so the wire layer stays a leaf (no `crate::driver` import in
/// [`crate::ipc::protocol`]) and a new field on [`LastReload`] fails compilation here, at the
/// struct's declaration site.
impl From<LastReload> for WireLastReload {
    fn from(last_reload: LastReload) -> Self {
        Self { at: WireTime::from(last_reload.at), via: last_reload.via }
    }
}
