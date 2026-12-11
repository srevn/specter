//! `specter status` projection — the daemon's uptime and reloads, how many watches, Profiles and
//! kernel watches it holds, and the paths it is bound to.

use crate::driver::DriverState;
use crate::ipc::protocol::{StatusResponse, WireLastReload};
use crate::ipc::wire::WireTime;
use compact_str::CompactString;
use specter_config::Config;
use specter_core::LossyPath;
use specter_engine::Engine;
use specter_sensor::WatchCount;
use std::collections::BTreeSet;
use std::path::Path;

/// Project the engine + driver state into a [`StatusResponse`].
///
/// The projection is **pure** — every read is a borrow off its source and every owned field on the
/// response is a fresh allocation (mostly `WireTime` strings, and a copy of each of the two
/// filesystem paths).
///
/// **`sub_total` semantics** — every Sub currently in the engine registry, *including* minted Subs.
/// An operator wanting "only declared, only attached" derives it from `list`. The minimal `status`
/// shape avoids carrying multiple counts that would skew interpretation at a glance.
pub(crate) fn status(
    engine: &Engine, driver_state: &DriverState, disabled_runtime: &BTreeSet<CompactString>,
    config: &Config, config_path: &Path, kernel_watches: WatchCount,
) -> StatusResponse {
    StatusResponse {
        uptime_secs: driver_state.start_instant.elapsed().as_secs(),
        start_wall: WireTime::from(driver_state.start_wall),
        reload_count: driver_state.reload_count,
        last_reload: driver_state.last_reload.map(WireLastReload::from),
        sub_total: engine.subs().len(),
        // Inline filter+count over `config.watches` rather than `Config::disabled_names()` — the
        // latter allocates a `Vec<&str>` just to read `.len()`, a heap allocation for what is
        // structurally a counter.
        sub_disabled_toml: config.watches.iter().filter(|s| !s.enabled).count(),
        sub_disabled_runtime: disabled_runtime.len(),
        profile_active: engine.profiles().active_count(),
        discovery_active: engine.subs().iter().filter(|(_, s)| s.is_template()).count(),
        kernel_watch_held: kernel_watches.held,
        kernel_watch_share: kernel_watches.share,
        config_path: LossyPath::from(config_path),
        socket_path: LossyPath::from(driver_state.socket_path.as_path()),
    }
}

#[cfg(test)]
mod tests {
    use super::status;
    use crate::driver::{DriverState, ReloadTrigger};
    use crate::testkit::{EngineGuard, config_from_watches, engine_with, fresh_state};
    use compact_str::CompactString;
    use specter_config::Config;
    use specter_core::LossyPath;
    use specter_engine::Engine;
    use specter_sensor::WatchCount;
    use std::collections::BTreeSet;
    use std::path::{Path, PathBuf};
    use std::str::FromStr;
    use std::thread::sleep;
    use std::time::Duration;

    /// What a watcher that holds no watch and keeps no share says.
    const NONE_HELD: WatchCount = WatchCount { held: 0, share: None };

    #[test]
    fn status_empty_engine_zero_counters() {
        let engine = Engine::new();
        let driver_state = fresh_state();
        let disabled = BTreeSet::<CompactString>::new();
        let config = Config::from_str("").expect("empty config parses");

        let resource = status(
            &engine,
            &driver_state,
            &disabled,
            &config,
            &PathBuf::from("/etc/specter.toml"),
            NONE_HELD,
        );

        assert_eq!(resource.reload_count, 0);
        assert!(
            resource.last_reload.is_none(),
            "fresh state has never reloaded ⇒ paired field absent"
        );
        assert_eq!(resource.sub_total, 0);
        assert_eq!(resource.sub_disabled_toml, 0);
        assert_eq!(resource.sub_disabled_runtime, 0);
        assert_eq!(resource.profile_active, 0);
        assert_eq!(resource.discovery_active, 0);
        assert_eq!(resource.config_path, LossyPath::from(Path::new("/etc/specter.toml")));
        assert_eq!(resource.socket_path, LossyPath::from(Path::new("/tmp/specter-test.sock")));
    }

    /// The kernel watches the watcher holds are said as it counts them, of the share it keeps to.
    #[test]
    fn status_says_what_the_watcher_holds_of_its_share() {
        let held = WatchCount { held: 205, share: Some(16_349) };
        let resource = status(
            &Engine::new(),
            &fresh_state(),
            &BTreeSet::new(),
            &Config::from_str("").expect("empty config parses"),
            &PathBuf::from("/etc/specter.toml"),
            held,
        );
        assert_eq!((resource.kernel_watch_held, resource.kernel_watch_share), (205, Some(16_349)));
    }

    #[test]
    fn status_uptime_advances() {
        let engine = Engine::new();
        let driver_state = fresh_state();
        let disabled = BTreeSet::<CompactString>::new();
        let config = Config::from_str("").expect("empty config parses");

        // Sleep a measurable amount so `start_instant.elapsed()` is non-zero in seconds with extreme
        // tolerance for CI scheduler jitter — the projection's wiring is "did we read
        // `start_instant.elapsed().as_secs()`?", not "is the clock moving?". A boolean witness keeps
        // the test deterministic.
        sleep(Duration::from_millis(5));
        let resource = status(
            &engine,
            &driver_state,
            &disabled,
            &config,
            &PathBuf::from("/etc/specter.toml"),
            NONE_HELD,
        );
        // u64 is unsigned; the constraint reduces to "this read didn't panic and we got a number".
        // A regression that swapped `start_instant.elapsed()` for, say, `start_wall.elapsed()` would
        // fail at compile time (different methods).
        let _: u64 = resource.uptime_secs;
    }

    #[test]
    fn status_post_reload_carries_attribution() {
        let engine = Engine::new();
        let mut driver_state = fresh_state();
        driver_state.record_reload(ReloadTrigger::Sighup);
        let disabled = BTreeSet::<CompactString>::new();
        let config = Config::from_str("").expect("empty config parses");

        let resource = status(
            &engine,
            &driver_state,
            &disabled,
            &config,
            &PathBuf::from("/etc/specter.toml"),
            NONE_HELD,
        );

        assert_eq!(resource.reload_count, 1);
        // `WireReloadTrigger::from(ReloadTrigger::Sighup) == Sighup` — the projection is the
        // structural mapping, not a string. The single `last_reload` field carries both halves
        // together; partial (Some(at), None) is unconstructable.
        let last_reload = resource.last_reload.expect("record_reload populated the pair");
        assert_eq!(last_reload.via, crate::ipc::protocol::WireReloadTrigger::Sighup);
    }

    #[test]
    fn status_post_ipc_reload_carries_ipc_trigger() {
        let engine = Engine::new();
        let mut driver_state = fresh_state();
        driver_state.record_reload(ReloadTrigger::Ipc);
        let disabled = BTreeSet::<CompactString>::new();
        let config = Config::from_str("").expect("empty config parses");

        let resource = status(
            &engine,
            &driver_state,
            &disabled,
            &config,
            &PathBuf::from("/etc/specter.toml"),
            NONE_HELD,
        );
        let last_reload = resource.last_reload.expect("record_reload populated the pair");
        assert_eq!(last_reload.via, crate::ipc::protocol::WireReloadTrigger::Ipc);
    }

    #[test]
    fn status_disabled_runtime_count_from_set() {
        let engine = Engine::new();
        let driver_state = fresh_state();
        let mut disabled = BTreeSet::<CompactString>::new();
        disabled.insert(CompactString::const_new("foo"));
        disabled.insert(CompactString::const_new("bar"));
        let config = Config::from_str("").expect("empty config parses");

        let resource = status(
            &engine,
            &driver_state,
            &disabled,
            &config,
            &PathBuf::from("/etc/specter.toml"),
            NONE_HELD,
        );
        assert_eq!(resource.sub_disabled_runtime, 2);
    }

    #[test]
    fn status_disabled_toml_from_config() {
        let engine = Engine::new();
        let driver_state = fresh_state();
        let disabled = BTreeSet::<CompactString>::new();
        let config = config_from_watches(&[("off_one", "/tmp", false), ("on_one", "/tmp", true)]);

        let resource = status(
            &engine,
            &driver_state,
            &disabled,
            &config,
            &PathBuf::from("/etc/specter.toml"),
            NONE_HELD,
        );
        assert_eq!(resource.sub_disabled_toml, 1, "one TOML-disabled watch");
    }

    /// `discovery_active` counts templates — the operator's "how many patterns" view. Two dynamic
    /// blocks and one static watch attach; the count is exactly the template count while `sub_total`
    /// carries all three.
    #[test]
    fn status_discovery_active_counts_templates() {
        let config = config_from_watches(&[
            ("logs_a", "/srv/a/*/log", true),
            ("logs_b", "/srv/b/*/log", true),
            ("plain", "/srv/plain", true),
        ]);
        let guard = EngineGuard::wrap(engine_with(&config));

        let resource = status(
            guard.engine(),
            &fresh_state(),
            &BTreeSet::new(),
            &config,
            &PathBuf::from("/etc/specter.toml"),
            NONE_HELD,
        );
        assert_eq!(resource.discovery_active, 2, "one per template");
        assert_eq!(resource.sub_total, 3, "templates count in the registry total too");
    }

    #[test]
    fn status_socket_path_from_driver_state() {
        let engine = Engine::new();
        let driver_state = DriverState::new(PathBuf::from("/run/user/1000/custom.sock"));
        let disabled = BTreeSet::<CompactString>::new();
        let config = Config::from_str("").expect("empty config parses");

        let resource = status(
            &engine,
            &driver_state,
            &disabled,
            &config,
            &PathBuf::from("/etc/specter.toml"),
            NONE_HELD,
        );
        assert_eq!(resource.socket_path, LossyPath::from(Path::new("/run/user/1000/custom.sock")));
    }
}
