//! `specter list` projection — union three populations (the operator's watches the engine holds,
//! runtime-disabled, TOML-disabled) into one alphabetically-sorted row set.
//!
//! [`BTreeMap`]-keyed by name: the first population to name a row keeps it, and the rows come out
//! in the names' order. The map allocates once a request, at an operator's pace, and drops on send.

use std::collections::BTreeMap;

use specter_core::millis;
use specter_engine::{Engine, ReactionAccount, WatchAccount};

use crate::driver::DriverState;
use crate::ipc::protocol::{DisabledSource, ListResponse, ListRow, WireReactionKind};
use crate::loader::Loader;

use super::{project_last_run, project_wall, watches};

/// Project the three populations into a [`ListResponse`], read in turn: the operator's watches the
/// engine holds ([`watches`]) — declared, dynamic and minted — then the names `disable` holds off,
/// then the blocks the file holds off. A name held off by both is the override's row: `enable` clears
/// that one, and the file's is said once it has.
///
/// A key borrows its name from its source, each of which outlives the map; a row owns its own.
pub(crate) fn list(engine: &Engine, driver_state: &DriverState, loader: &Loader) -> ListResponse {
    let mut rows: BTreeMap<&str, ListRow> = BTreeMap::new();

    for watch in watches(engine) {
        rows.insert(watch.name(), attached_row(watch, driver_state));
    }

    for name in loader.disabled_runtime() {
        rows.entry(name.as_str())
            .or_insert_with(|| disabled_row(name.as_str(), DisabledSource::Runtime));
    }

    for name in loader.current_config().disabled() {
        rows.entry(name.as_str())
            .or_insert_with(|| disabled_row(name.as_str(), DisabledSource::Toml));
    }

    ListResponse { rows: rows.into_values().collect() }
}

/// The row of a watch the engine holds. A dynamic watch runs nothing, so its fire columns stay
/// `None`, its `reaction` saying why; a watch that runs a program fills them from its runs.
fn attached_row(watch: WatchAccount<'_>, driver_state: &DriverState) -> ListRow {
    let row = ListRow {
        name: watch.name().to_string(),
        state: Some(watch.label()),
        anchor: Some(watch.anchor().into()),
        last_fired_at: None,
        last_run: None,
        fire_count: None,
        dedup_suppressed_count: None,
        settle_ms: Some(millis(watch.settle())),
        reaction: Some(WireReactionKind::Mint),
        disabled: None,
        sub: Some(watch.id()),
        profile: Some(watch.profile()),
        minted_by: watch.template().map(WatchAccount::id),
    };
    match watch.reaction() {
        ReactionAccount::Spawn { history, suppressed_count, .. } => ListRow {
            last_fired_at: history.last_fired_at.map(|at| project_wall(driver_state, at)),
            last_run: history.last_run.map(|run| project_last_run(driver_state, run)),
            fire_count: Some(history.fire_count),
            dedup_suppressed_count: Some(suppressed_count),
            reaction: Some(WireReactionKind::Spawn),
            ..row
        },
        ReactionAccount::Mint { .. } => row,
    }
}

/// Construct a row for a non-attached Sub (runtime-disabled or TOML-disabled). Every engine-derived
/// field is `None`; only `name` and `disabled` are set.
fn disabled_row(name: &str, source: DisabledSource) -> ListRow {
    ListRow {
        name: name.to_string(),
        state: None,
        anchor: None,
        last_fired_at: None,
        last_run: None,
        fire_count: None,
        dedup_suppressed_count: None,
        settle_ms: None,
        reaction: None,
        disabled: Some(source),
        sub: None,
        profile: None,
        minted_by: None,
    }
}

#[cfg(test)]
mod tests {
    use super::{list, project_wall};
    use crate::ipc::protocol::{DisabledSource, WireLastRun, WireReactionKind};
    use crate::testkit::{
        attached, config_from_watches, fresh_loader, fresh_state, minted, ran,
        woken_over_its_baseline,
    };
    use specter_config::Config;
    use specter_core::EffectOutcome;
    use specter_engine::Input;
    use specter_engine::testkit::Harness;
    use std::num::NonZeroU32;
    use std::str::FromStr;

    /// All three sources contribute rows; output is name-keyed and alphabetic.
    #[test]
    fn list_unions_engine_disabled_runtime_toml() {
        let mut loader = fresh_loader(config_from_watches(&[
            ("attached_a", "/tmp/a", true),
            ("runtime_off", "/tmp/r", true),
            ("toml_off", "/tmp/b", false),
        ]));
        loader.disable("runtime_off".into());
        let mut harness = Harness::new([]);
        harness.step(Input::Watches(loader.wanted()));

        let response = list(harness.engine(), &fresh_state(), &loader);

        assert_eq!(
            response.rows.len(),
            3,
            "one attached, one runtime-disabled, one toml-disabled — got {}",
            response.rows.len(),
        );
        // Alphabetic order is structural via BTreeMap.
        let names: Vec<_> = response.rows.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, vec!["attached_a", "runtime_off", "toml_off"]);

        // Field discrimination by source.
        let attached = &response.rows[0];
        assert!(attached.disabled.is_none(), "engine row carries no disabled");
        assert!(attached.state.is_some(), "engine row carries state");
        assert!(attached.sub.is_some(), "engine row carries SubId");

        let runtime = &response.rows[1];
        assert_eq!(runtime.disabled, Some(DisabledSource::Runtime));
        assert!(runtime.state.is_none());
        assert!(runtime.sub.is_none());

        let toml = &response.rows[2];
        assert_eq!(toml.disabled, Some(DisabledSource::Toml));
        assert!(toml.state.is_none());
        assert!(toml.sub.is_none());
    }

    /// A watch disabled at runtime whose block a reload then holds off is held off twice: its one
    /// row is the override's.
    #[test]
    fn list_row_says_a_name_held_off_twice_is_the_overrides() {
        let config = config_from_watches(&[("twice", "/w", false)]);
        let harness = attached(&config);
        let mut loader = fresh_loader(config);
        loader.disable("twice".into());

        let response = list(harness.engine(), &fresh_state(), &loader);

        let [row] = &response.rows[..] else { panic!("one row a name: {:?}", response.rows) };
        assert_eq!(row.disabled, Some(DisabledSource::Runtime));
    }

    /// Insertion order across sources does not break sort — the `BTreeMap` reorders
    /// deterministically. Construct in reverse and observe alphabetic output.
    #[test]
    fn list_alphabetic_order_across_sources() {
        // Source order: TOML first (disabled), then runtime, then engine.
        let mut loader = fresh_loader(config_from_watches(&[
            ("zebra_toml", "/tmp/z", false),
            ("middle_runtime", "/tmp/m", true),
            ("alpha_attached", "/tmp/a", true),
        ]));
        loader.disable("middle_runtime".into());
        let mut harness = Harness::new([]);
        harness.step(Input::Watches(loader.wanted()));

        let response = list(harness.engine(), &fresh_state(), &loader);
        let names: Vec<_> = response.rows.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(
            names,
            vec!["alpha_attached", "middle_runtime", "zebra_toml"],
            "alphabetic regardless of source order",
        );
    }

    /// A burst a change woke that settled on the baseline is counted suppressed on the Sub's row,
    /// from its Profile's count.
    #[test]
    fn list_counts_a_woken_burst_that_ran_nothing_suppressed() {
        let (harness, config) = woken_over_its_baseline();
        let response = list(harness.engine(), &fresh_state(), &fresh_loader(config));
        let row = &response.rows[0];
        assert_eq!((row.fire_count, row.dedup_suppressed_count), (Some(0), Some(1)));
    }

    /// A watch whose run ended carries on its row when it fired and when the run ended, on the wall
    /// clock, and how: here all its commands exited Ok.
    #[test]
    fn list_row_says_how_the_last_run_ended() {
        let (harness, config, fired) = ran(EffectOutcome::Ok);
        let driver_state = fresh_state();
        let response = list(harness.engine(), &driver_state, &fresh_loader(config));
        let at = project_wall(&driver_state, harness.now());
        let ended = WireLastRun { at, commands: NonZeroU32::MIN, failures: None };
        let row = &response.rows[0];
        assert_eq!(row.last_fired_at, Some(project_wall(&driver_state, fired)));
        assert_eq!(row.last_run, Some(ended));
    }

    /// Attached row carries every engine-derived field: state, sub id, profile id, fire counters
    /// (`Some(0)` for a never-fired Sub), settle ms, and a null `minted_by` for static Subs.
    #[test]
    fn list_attached_row_carries_every_engine_field() {
        let config = config_from_watches(&[("only", "/tmp/foo", true)]);
        let harness = attached(&config);
        let response = list(harness.engine(), &fresh_state(), &fresh_loader(config));
        let row = &response.rows[0];

        assert_eq!(row.name, "only");
        assert!(row.state.is_some(), "attached row carries state");
        assert!(row.sub.is_some(), "attached row carries SubId");
        assert!(row.profile.is_some(), "attached row carries WatchId");
        assert_eq!(row.fire_count, Some(0), "never-fired Sub carries Some(0), not None");
        assert_eq!(row.dedup_suppressed_count, Some(0));
        assert!(row.settle_ms.is_some(), "attached row carries settle_ms");
        assert_eq!(
            row.reaction,
            Some(WireReactionKind::Spawn),
            "static Sub discriminates as spawn",
        );
        assert!(row.minted_by.is_none(), "static Sub has no minted_by");
        assert!(row.disabled.is_none(), "attached row's disabled is None");
    }

    /// A discovery template's row discriminates as `mint` and carries `None` fire stats — a template
    /// never fires, so there is no history whose counters could move; the `reaction` column
    /// attributes the n/a (distinguishing it from a non-attached row's `None`s).
    #[test]
    fn list_template_row_discriminates_mint_with_no_fire_stats() {
        let config = config_from_watches(&[("disc", "/srv/{a,b}/access.log", true)]);
        let harness = attached(&config);

        let response = list(harness.engine(), &fresh_state(), &fresh_loader(config));
        assert_eq!(response.rows.len(), 1);
        let row = &response.rows[0];
        assert_eq!(row.name, "disc");
        assert_eq!(row.reaction, Some(WireReactionKind::Mint));
        assert_eq!(row.fire_count, None, "a template has no fire count");
        assert_eq!(row.dedup_suppressed_count, None);
        assert!(row.last_fired_at.is_none());
        assert!(row.state.is_some(), "the template row is attached");
        assert!(row.sub.is_some(), "attached ⇒ SubId present");
    }

    /// A minted Sub's row names its template.
    #[test]
    fn list_minted_sub_carries_minted_by() {
        let harness = minted(["a"]);
        let template = harness.watch("disc").id();

        let response = list(
            harness.engine(),
            &fresh_state(),
            &fresh_loader(Config::from_str("").expect("empty config")),
        );
        let row = response
            .rows
            .iter()
            .find(|row| row.name == "disc@/srv/a")
            .expect("the minted Sub has a row");
        assert_eq!(row.minted_by, Some(template));
    }
}
