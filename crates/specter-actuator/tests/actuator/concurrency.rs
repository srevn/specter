//! Integration: the global concurrency cap, and a Sub's Effects one at a time, with real
//! subprocesses.

use super::Harness;
use specter_actuator::testkit::{per_file_effect, steps_program};
use specter_core::Input;
use specter_core::testkit::non_zero;
use std::time::{Duration, Instant};

#[test]
fn cap_two_with_four_distinct_subs_serializes_two_at_a_time() {
    // With cap=2 and four distinct (sub, resource) pairs, the wall-clock time should be ~2x a single
    // child's runtime, not ~4x.
    let mut harness = Harness::new(non_zero(2));
    let dir = tempfile::tempdir().expect("tempdir");
    let start = Instant::now();
    for index in 0..4 {
        harness.submit(per_file_effect(
            index + 1,
            index + 1,
            index + 1,
            index + 1,
            steps_program([["/bin/sh", "-c", "sleep 0.2"]]),
            dir.path(),
        ));
    }
    harness.wait_for_effect_completes(4, Duration::from_secs(5));
    let elapsed = start.elapsed();
    harness.shutdown();
    // 4 × 200ms / cap=2 = 400ms minimum. Allow generous slack for CI.
    assert!(
        elapsed >= Duration::from_millis(400),
        "elapsed {elapsed:?} < 400ms — cap not enforced"
    );
    assert!(
        elapsed < Duration::from_millis(1500),
        "elapsed {elapsed:?} suggests serial execution under cap=2"
    );
}

#[test]
fn per_sub_serializes_per_file_burst() {
    // Same Sub, four distinct resources → 4 PerFile keys; cap=4 so the permits aren't binding. A
    // Sub's Effects run one at a time all the same. Expect wall-time ~4x a single child's runtime.
    let mut harness = Harness::new(non_zero(4));
    let dir = tempfile::tempdir().expect("tempdir");
    let start = Instant::now();
    for index in 0..4 {
        harness.submit(per_file_effect(
            42, // same Sub
            42,
            index + 1,
            index + 1,
            steps_program([["/bin/sh", "-c", "sleep 0.15"]]),
            dir.path(),
        ));
    }
    harness.wait_for_effect_completes(4, Duration::from_secs(5));
    let elapsed = start.elapsed();
    harness.shutdown();
    // Serial: 4 × 150ms = 600ms minimum.
    assert!(
        elapsed >= Duration::from_millis(550),
        "elapsed {elapsed:?} < ~600ms — a Sub's Effects ran beside each other"
    );
}

#[test]
fn distinct_subs_run_concurrently_under_cap() {
    // Distinct Subs and cap=4 → all 4 run concurrently; wall-time ~1x.
    let mut harness = Harness::new(non_zero(4));
    let dir = tempfile::tempdir().expect("tempdir");
    let start = Instant::now();
    for index in 0..4 {
        harness.submit(per_file_effect(
            index + 1, // distinct Subs
            index + 1,
            index + 1,
            index + 1,
            steps_program([["/bin/sh", "-c", "sleep 0.15"]]),
            dir.path(),
        ));
    }
    let completions = harness.wait_for_effect_completes(4, Duration::from_secs(5));
    let elapsed = start.elapsed();
    harness.shutdown();
    assert_eq!(completions.len(), 4);
    // Concurrent: 1 × 150ms ≈ 150–300ms allowing CI slack.
    assert!(
        elapsed < Duration::from_millis(550),
        "elapsed {elapsed:?} suggests serialization despite distinct Subs"
    );
}

#[test]
fn engine_receives_one_effect_complete_per_spawn() {
    // Sanity: the actuator emits exactly one EffectComplete per Effect; the wait_for helper counts.
    let mut harness = Harness::new(non_zero(4));
    let dir = tempfile::tempdir().expect("tempdir");
    harness.submit(per_file_effect(
        1,
        1,
        1,
        1,
        steps_program([["/bin/sh", "-c", "exit 0"]]),
        dir.path(),
    ));
    harness.submit(per_file_effect(
        2,
        2,
        2,
        2,
        steps_program([["/bin/sh", "-c", "exit 0"]]),
        dir.path(),
    ));
    let completions = harness.wait_for_effect_completes(2, Duration::from_secs(5));
    harness.shutdown();
    assert_eq!(completions.len(), 2);
    for completion in &completions {
        assert!(matches!(completion, Input::EffectComplete(_)));
    }
}
