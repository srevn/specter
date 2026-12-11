//! `specter list` projection — union three populations (engine-attached, runtime-disabled,
//! TOML-disabled) into one alphabetically-sorted row set.
//!
//! [`BTreeMap`]-keyed by owned `String`: insertion-time conflict-resolution (engine wins) AND
//! alphabetic iteration are both structural to the data structure, not the algorithm. The map
//! allocates once per request and drops on send; the cost is operator-paced (single requests,
//! human-latency tolerance), not per-tick.

use std::collections::{BTreeMap, BTreeSet};

use compact_str::CompactString;
use specter_config::Config;
use specter_core::{LossyPath, Profile, Reaction, Sub, SubId, millis};
use specter_engine::Engine;

use crate::driver::DriverState;
use crate::ipc::protocol::{DisabledSource, ListResponse, ListRow, WireReactionKind};

use super::{project_last_run, project_wall};

/// Project the three populations into a [`ListResponse`].
///
/// Order of insertion mirrors the engine-wins conflict-resolution rule (a name in the engine *and*
/// the runtime-disabled set can only race during an in-flight IPC `disable`):
/// 1. Engine-attached rows first (every Sub in the registry — declared AND minted).
///    [`BTreeMap::insert`] semantics overwrite by key, but no other insertion follows for the same
///    name; the engine row is the authoritative one.
/// 2. Runtime-disabled rows — <code>[BTreeMap::entry].or_insert_with</code> skips when the engine
///    already claimed the name.
/// 3. TOML-disabled rows — same [`BTreeMap::entry`] rule.
///
/// Owned `String` keys (not `&str`): each source has a different borrow lifetime (engine's
/// `&Sub.name`, the runtime set's `&CompactString`, the config's `&SubSpec.name`). An owned key
/// outlives every borrow and round-trips into [`ListRow::name`] without a second allocation —
/// [`BTreeMap::into_values`] consumes the map.
pub(crate) fn list(
    engine: &Engine, driver_state: &DriverState, disabled_runtime: &BTreeSet<CompactString>,
    config: &Config,
) -> ListResponse {
    let mut rows: BTreeMap<String, ListRow> = BTreeMap::new();

    for (id, sub) in engine.subs().iter() {
        rows.insert(sub.name.to_string(), project_attached(id, sub, engine, driver_state));
    }

    for name in disabled_runtime {
        rows.entry(name.to_string())
            .or_insert_with(|| disabled_row(name.as_str(), DisabledSource::Runtime));
    }

    for spec in config.watches.iter().filter(|s| !s.enabled) {
        rows.entry(spec.name.to_string())
            .or_insert_with(|| disabled_row(spec.name.as_str(), DisabledSource::Toml));
    }

    ListResponse { rows: rows.into_values().collect() }
}

/// Project a registry-attached `(SubId, &Sub)` into a [`ListRow`].
///
/// Looks up the hosting Profile and anchor path. Both lookups must succeed for an attached Sub: a
/// missing Profile or unresolved anchor is an engine invariant breach. The projection surfaces the
/// partial row (`state: None` / `anchor: None`) rather than panicking — the breach is
/// operator-visible, not hidden behind a crash.
fn project_attached(id: SubId, sub: &Sub, engine: &Engine, driver_state: &DriverState) -> ListRow {
    let profile = engine.profiles().get(sub.profile());
    let state = profile.map(|p| p.state().label());
    let anchor = profile.and_then(|p| engine.tree().path_of(p.resource())).map(LossyPath::from);
    // Honest render across the reaction sum: a template has no fire history — its stat columns stay
    // `None`, attributed by the `reaction` discriminator.
    let history = sub.fire_history();
    let last_fired_at =
        history.and_then(|h| h.last_fired_at).map(|t| project_wall(driver_state, t));
    let last_run = history.and_then(|h| h.last_run).map(|run| project_last_run(driver_state, run));
    ListRow {
        name: sub.name.to_string(),
        state,
        anchor,
        last_fired_at,
        last_run,
        fire_count: history.map(|h| h.fire_count),
        dedup_suppressed_count: history.and(profile).map(Profile::suppressed_count),
        settle_ms: Some(millis(sub.settle())),
        reaction: Some(match sub.reaction() {
            Reaction::Spawn { .. } => WireReactionKind::Spawn,
            Reaction::Mint { .. } => WireReactionKind::Mint,
        }),
        disabled: None,
        sub: Some(id),
        profile: Some(sub.profile()),
        minted_by: sub.minted_by(),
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
        EngineGuard, config_from_watches, engine_with, fresh_state, mint, ran,
        woken_over_its_baseline,
    };
    use compact_str::CompactString;
    use specter_config::Config;
    use specter_core::EffectOutcome;
    use specter_engine::Engine;
    use std::collections::BTreeSet;
    use std::num::NonZeroU32;
    use std::str::FromStr;

    /// All three sources contribute rows; output is name-keyed and alphabetic.
    #[test]
    fn list_unions_engine_disabled_runtime_toml() {
        let config =
            config_from_watches(&[("attached_a", "/tmp/a", true), ("toml_off", "/tmp/b", false)]);
        let guard = EngineGuard::wrap(engine_with(&config));
        let mut disabled = BTreeSet::new();
        disabled.insert(CompactString::const_new("runtime_off"));

        let response = list(guard.engine(), &fresh_state(), &disabled, &config);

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

    /// On name conflict between engine and the runtime-disabled set (the operator disable IPC raced
    /// with the projection), the engine row wins — its insertion comes first and the runtime row's
    /// `or_insert_with` is a no-op.
    #[test]
    fn list_engine_wins_on_name_conflict_with_runtime_set() {
        let config = config_from_watches(&[("alpha", "/tmp/a", true)]);
        let guard = EngineGuard::wrap(engine_with(&config));
        let mut disabled = BTreeSet::new();
        // Same name in the runtime-disabled set — should NOT shadow the engine row.
        disabled.insert(CompactString::const_new("alpha"));

        let response = list(guard.engine(), &fresh_state(), &disabled, &config);

        assert_eq!(response.rows.len(), 1, "engine row absorbs the conflict");
        let row = &response.rows[0];
        assert_eq!(row.name, "alpha");
        assert!(row.disabled.is_none(), "engine row wins; disabled stays None");
        assert!(row.sub.is_some(), "engine row carries SubId");
    }

    /// Insertion order across sources does not break sort — the `BTreeMap` reorders
    /// deterministically. Construct in reverse and observe alphabetic output.
    #[test]
    fn list_alphabetic_order_across_sources() {
        // Source order: TOML first (disabled), then runtime, then engine.
        let config = config_from_watches(&[
            ("zebra_toml", "/tmp/z", false),
            ("alpha_attached", "/tmp/a", true),
        ]);
        let guard = EngineGuard::wrap(engine_with(&config));
        let mut disabled = BTreeSet::new();
        disabled.insert(CompactString::const_new("middle_runtime"));

        let response = list(guard.engine(), &fresh_state(), &disabled, &config);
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
        let (engine, config) = woken_over_its_baseline();
        let guard = EngineGuard::wrap(engine);
        let response = list(guard.engine(), &fresh_state(), &BTreeSet::new(), &config);
        let row = &response.rows[0];
        assert_eq!((row.fire_count, row.dedup_suppressed_count), (Some(0), Some(1)));
    }

    /// A watch whose run ended carries on its row when it fired and when the run ended, on the wall
    /// clock, and how: here all its commands exited Ok.
    #[test]
    fn list_row_says_how_the_last_run_ended() {
        let (engine, config, fired, ended) = ran(EffectOutcome::Ok);
        let guard = EngineGuard::wrap(engine);
        let driver_state = fresh_state();
        let response = list(guard.engine(), &driver_state, &BTreeSet::new(), &config);
        let at = project_wall(&driver_state, ended);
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
        let guard = EngineGuard::wrap(engine_with(&config));
        let response = list(guard.engine(), &fresh_state(), &BTreeSet::new(), &config);
        let row = &response.rows[0];

        assert_eq!(row.name, "only");
        assert!(row.state.is_some(), "attached row carries state");
        assert!(row.sub.is_some(), "attached row carries SubId");
        assert!(row.profile.is_some(), "attached row carries ProfileId");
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
        let temp_dir = tempfile::TempDir::new().unwrap();
        let pattern = format!("{}/{{a,b}}/access.log", temp_dir.path().display());
        let config = config_from_watches(&[("disc", &pattern, true)]);
        let guard = EngineGuard::wrap(engine_with(&config));

        let response = list(guard.engine(), &fresh_state(), &BTreeSet::new(), &config);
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
        let mut engine = Engine::new();
        let [minted] = mint(&mut engine, ["a"]);
        let template = engine.subs().find_by_name("disc").expect("template attached");
        let guard = EngineGuard::wrap(engine);

        let response = list(
            guard.engine(),
            &fresh_state(),
            &BTreeSet::new(),
            &Config::from_str("").expect("empty config"),
        );
        let row = response
            .rows
            .iter()
            .find(|row| row.sub == Some(minted))
            .expect("the minted Sub has a row");
        assert_eq!(row.minted_by, Some(template));
    }
}
