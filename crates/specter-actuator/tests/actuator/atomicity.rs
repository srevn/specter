//! Integration regression: plan-atomicity across a hot-reload-shaped submit.
//!
//! Operators can change a watch's `actions` list via SIGHUP while a plan is in flight; the engine
//! emits a new Effect with the new program, which waits in its Sub's slot behind the plan in flight.
//! The invariant under test: **once started, a plan runs all its ops before the next Effect of its
//! Sub starts**, regardless of new submits. Equivalently: `Effect.program` is a frozen snapshot —
//! the in-flight step's `effect.program.ops()[N+1]` is sourced from the same `Arc` installed at plan
//! start, never from a later submit's program.
//!
//! At the actuator's boundary, "hot reload" manifests as a fresh submit for the same Sub carrying
//! the new plan. This test drives it end-to-end through real subprocesses.

use super::{Harness, next_correlation};
use specter_actuator::testkit::{per_file_effect, steps_program};
use specter_core::testkit::non_zero;
use specter_core::{EffectOutcome, Input};
use std::time::Duration;

/// A 2-step `plan_a` is in flight; a fresh submit for the same Sub arrives with `plan_b` carrying a
/// different argv. The actuator must finish `plan_a` (both steps) before `plan_b` spawns; the
/// marker-file order on disk witnesses the structural Arc-snapshot freeze.
///
/// Concretely:
///
/// 1. Submit Effect 1 (`plan_a`, 2 steps: write `a0`, then write `a1`). `a0` uses a long-ish `sleep`
///    so we have a deterministic window to fire submit-2 before step 1 spawns.
/// 2. Mid-flight, submit Effect 2 (`plan_b`, 1 step: write `b0`). It waits in the slot's `pending`
///    — the running `plan_a` is untouched, and once its step 0 reaps it advances to its step 1.
/// 3. The on-disk order must be `a0 < a1 < b0`. Any reordering (`a0 < b0 < a1`, or `a1` missing
///    entirely) would mean `plan_a`'s snapshot was replaced mid-flight or pending was dispatched
///    ahead of `plan_a`'s next step — both are bugs the structural `Arc<ActionProgram>` is meant to
///    prevent.
/// 4. The engine sees exactly two `EffectComplete::Ok` — one per Effect — preserving the per-Effect
///    outstanding accounting.
#[test]
fn pending_submit_during_running_plan_does_not_replace_in_flight_steps() {
    let mut harness = Harness::new(non_zero(4));
    let dir = tempfile::tempdir().expect("tempdir");
    // `/bin/sleep` accepts decimal-seconds on BSD, GNU coreutils, and macOS — we hand it the literal
    // seconds string so we don't need a `u64 → f64` cast.
    let touch = |marker: &str, sleep_secs: &str| {
        vec![
            "/bin/sh".into(),
            "-c".into(),
            format!("touch {}/{marker} && /bin/sleep {sleep_secs}", dir.path().display()),
        ]
    };
    // plan_a step 0 sleeps long enough that submit-2 is comfortably queued into pending before step
    // 0 reaps. Steps 1 and b0 are brief — we just need the ordering invariant.
    let plan_a = steps_program([touch("a0", "0.2"), touch("a1", "0.05")]);
    let plan_b = steps_program([touch("b0", "0.05")]);

    // Effect 1 (plan_a) and Effect 2 (plan_b) share a Sub, so submit-2 hits the same slot. Distinct
    // correlations preserve engine-side identity.
    let key_seeds = (7, 7, 7);
    harness.submit(per_file_effect(
        key_seeds.0,
        key_seeds.1,
        key_seeds.2,
        next_correlation(),
        plan_a,
        dir.path(),
    ));
    // Give step 0 a head start so submit-2 races into `pending` (not into the empty slot that would
    // have spawned plan_b first). 60ms is comfortably less than step 0's 200ms sleep, so step 0 is
    // still in flight when we submit.
    std::thread::sleep(Duration::from_millis(60));
    harness.submit(per_file_effect(
        key_seeds.0,
        key_seeds.1,
        key_seeds.2,
        next_correlation(),
        plan_b,
        dir.path(),
    ));

    let completions = harness.wait_for_effect_completes(2, Duration::from_secs(10));
    for completion in &completions {
        match completion {
            Input::EffectComplete(effect_completion) => {
                assert_eq!(
                    effect_completion.outcome,
                    EffectOutcome::Ok,
                    "every plan terminus is Ok"
                );
            }
            other => panic!("expected EffectComplete; got {other:?}"),
        }
    }
    harness.shutdown();

    // All three markers landed.
    let a0 = dir.path().join("a0");
    let a1 = dir.path().join("a1");
    let b0 = dir.path().join("b0");
    assert!(a0.exists(), "plan_a step 0 must run");
    assert!(a1.exists(), "plan_a step 1 must run (was the in-flight plan)");
    assert!(b0.exists(), "plan_b step 0 must run after plan_a terminates");

    // Order: a0 < a1 < b0. mtime granularity is finite (HFS+/APFS ~1ns, ext4 ~1ns with `noatime`;
    // tmpfs ~1ns), so the ~50ms gaps we built in are safely above the floor.
    let mtime = |path: &std::path::Path| {
        std::fs::metadata(path).expect("marker stat").modified().expect("modified")
    };
    let running_step0 = mtime(&a0);
    let running_step1 = mtime(&a1);
    let pending_step0 = mtime(&b0);
    assert!(
        running_step0 <= running_step1,
        "plan_a step 0 must precede plan_a step 1 \
         ({running_step0:?} vs {running_step1:?})",
    );
    assert!(
        running_step1 <= pending_step0,
        "plan_a's full run must precede plan_b — pending never replaces in-flight steps \
         ({running_step1:?} vs {pending_step0:?})",
    );
}
