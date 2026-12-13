//! `specter status` projection — the daemon's uptime and reloads, how many watches, Profiles and
//! kernel watches it holds, and the paths it is bound to.

use crate::driver::DriverState;
use crate::ipc::protocol::{StatusResponse, WireLastReload};
use crate::ipc::wire::WireTime;
use compact_str::CompactString;
use specter_config::Config;
use specter_core::LossyPath;
use specter_engine::{Engine, WatchReaction};
use specter_sensor::WatchCount;
use std::collections::BTreeSet;
use std::path::Path;
use std::time::Instant;

/// Project the engine and the driver's state into a [`StatusResponse`], its uptime read at `now`,
/// the instant the request is answered.
pub(crate) fn status(
    engine: &Engine, driver_state: &DriverState, disabled_runtime: &BTreeSet<CompactString>,
    config: &Config, config_path: &Path, kernel_watches: WatchCount, now: Instant,
) -> StatusResponse {
    StatusResponse {
        uptime_secs: now.saturating_duration_since(driver_state.start_instant).as_secs(),
        start_wall: WireTime::from(driver_state.start_wall),
        reload_count: driver_state.reload_count,
        last_reload: driver_state.last_reload.map(WireLastReload::from),
        sub_total: engine.watches().count(),
        sub_disabled_toml: config.disabled().len(),
        sub_disabled_runtime: disabled_runtime.len(),
        profile_active: engine.active_profile_count(),
        discovery_active: engine
            .watches()
            .filter(|watch| matches!(watch.reaction(), WatchReaction::Mint { .. }))
            .count(),
        kernel_watch_held: kernel_watches.held,
        kernel_watch_share: kernel_watches.share,
        config_path: LossyPath::from(config_path),
        socket_path: LossyPath::from(driver_state.socket_path.as_path()),
    }
}

#[cfg(test)]
mod tests {
    use super::status;
    use crate::driver::DriverState;
    use crate::ipc::protocol::ReloadTrigger;
    use crate::testkit::{attached, config_from_watches, fresh_state};
    use compact_str::CompactString;
    use specter_config::Config;
    use specter_core::LossyPath;
    use specter_engine::Engine;
    use specter_sensor::WatchCount;
    use std::collections::BTreeSet;
    use std::path::{Path, PathBuf};
    use std::str::FromStr;
    use std::time::{Duration, Instant};

    /// What a watcher that holds no watch and keeps no share says.
    const NONE_HELD: WatchCount = WatchCount { held: 0, share: None };

    #[test]
    fn status_empty_engine_zero_counters() {
        let engine = Engine::new();
        let driver_state = fresh_state();
        let disabled = BTreeSet::<CompactString>::new();
        let config = Config::from_str("").expect("empty config parses");

        let response = status(
            &engine,
            &driver_state,
            &disabled,
            &config,
            &PathBuf::from("/etc/specter.toml"),
            NONE_HELD,
            Instant::now(),
        );

        assert_eq!(response.reload_count, 0);
        assert!(
            response.last_reload.is_none(),
            "fresh state has never reloaded ⇒ paired field absent"
        );
        assert_eq!(response.sub_total, 0);
        assert_eq!(response.sub_disabled_toml, 0);
        assert_eq!(response.sub_disabled_runtime, 0);
        assert_eq!(response.profile_active, 0);
        assert_eq!(response.discovery_active, 0);
        assert_eq!(response.config_path, LossyPath::from(Path::new("/etc/specter.toml")));
        assert_eq!(response.socket_path, LossyPath::from(Path::new("/tmp/specter-test.sock")));
    }

    /// The kernel watches the watcher holds are said as it counts them, of the share it keeps to.
    #[test]
    fn status_says_what_the_watcher_holds_of_its_share() {
        let held = WatchCount { held: 205, share: Some(16_349) };
        let response = status(
            &Engine::new(),
            &fresh_state(),
            &BTreeSet::new(),
            &Config::from_str("").expect("empty config parses"),
            &PathBuf::from("/etc/specter.toml"),
            held,
            Instant::now(),
        );
        assert_eq!((response.kernel_watch_held, response.kernel_watch_share), (205, Some(16_349)));
    }

    #[test]
    fn status_uptime_is_the_seconds_since_the_start() {
        let driver_state = fresh_state();
        let response = status(
            &Engine::new(),
            &driver_state,
            &BTreeSet::new(),
            &Config::from_str("").expect("empty config parses"),
            &PathBuf::from("/etc/specter.toml"),
            NONE_HELD,
            driver_state.start_instant + Duration::from_secs(90),
        );
        assert_eq!(response.uptime_secs, 90);
    }

    #[test]
    fn status_post_reload_carries_attribution() {
        let engine = Engine::new();
        let mut driver_state = fresh_state();
        driver_state.record_reload(ReloadTrigger::Sighup);
        let disabled = BTreeSet::<CompactString>::new();
        let config = Config::from_str("").expect("empty config parses");

        let response = status(
            &engine,
            &driver_state,
            &disabled,
            &config,
            &PathBuf::from("/etc/specter.toml"),
            NONE_HELD,
            Instant::now(),
        );

        assert_eq!(response.reload_count, 1);
        let last_reload = response.last_reload.expect("record_reload populated the pair");
        assert_eq!(last_reload.via, ReloadTrigger::Sighup);
    }

    #[test]
    fn status_post_ipc_reload_carries_ipc_trigger() {
        let engine = Engine::new();
        let mut driver_state = fresh_state();
        driver_state.record_reload(ReloadTrigger::Ipc);
        let disabled = BTreeSet::<CompactString>::new();
        let config = Config::from_str("").expect("empty config parses");

        let response = status(
            &engine,
            &driver_state,
            &disabled,
            &config,
            &PathBuf::from("/etc/specter.toml"),
            NONE_HELD,
            Instant::now(),
        );
        let last_reload = response.last_reload.expect("record_reload populated the pair");
        assert_eq!(last_reload.via, ReloadTrigger::Ipc);
    }

    #[test]
    fn status_disabled_runtime_count_from_set() {
        let engine = Engine::new();
        let driver_state = fresh_state();
        let mut disabled = BTreeSet::<CompactString>::new();
        disabled.insert(CompactString::const_new("foo"));
        disabled.insert(CompactString::const_new("bar"));
        let config = Config::from_str("").expect("empty config parses");

        let response = status(
            &engine,
            &driver_state,
            &disabled,
            &config,
            &PathBuf::from("/etc/specter.toml"),
            NONE_HELD,
            Instant::now(),
        );
        assert_eq!(response.sub_disabled_runtime, 2);
    }

    #[test]
    fn status_disabled_toml_from_config() {
        let engine = Engine::new();
        let driver_state = fresh_state();
        let disabled = BTreeSet::<CompactString>::new();
        let config = config_from_watches(&[("off_one", "/tmp", false), ("on_one", "/tmp", true)]);

        let response = status(
            &engine,
            &driver_state,
            &disabled,
            &config,
            &PathBuf::from("/etc/specter.toml"),
            NONE_HELD,
            Instant::now(),
        );
        assert_eq!(response.sub_disabled_toml, 1, "one TOML-disabled watch");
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
        let harness = attached(&config);

        let response = status(
            harness.engine(),
            &fresh_state(),
            &BTreeSet::new(),
            &config,
            &PathBuf::from("/etc/specter.toml"),
            NONE_HELD,
            Instant::now(),
        );
        assert_eq!(response.discovery_active, 2, "one per template");
        assert_eq!(response.sub_total, 3, "templates count in the registry total too");
    }

    #[test]
    fn status_socket_path_from_driver_state() {
        let engine = Engine::new();
        let driver_state = DriverState::new(PathBuf::from("/run/user/1000/custom.sock"));
        let disabled = BTreeSet::<CompactString>::new();
        let config = Config::from_str("").expect("empty config parses");

        let response = status(
            &engine,
            &driver_state,
            &disabled,
            &config,
            &PathBuf::from("/etc/specter.toml"),
            NONE_HELD,
            Instant::now(),
        );
        assert_eq!(response.socket_path, LossyPath::from(Path::new("/run/user/1000/custom.sock")));
    }
}
