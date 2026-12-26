//! Integration: spawn-failure / non-zero exit / signal-killed paths.

use super::Harness;
use specter_actuator::testkit::{per_file_effect, steps_program};
use specter_core::testkit::non_zero;
use specter_core::{EffectOutcome, Termination};
use std::path::Path;
use std::time::Duration;

#[test]
fn non_existent_command_returns_failed() {
    let mut harness = Harness::new(non_zero(2));
    harness.submit(per_file_effect(
        1,
        1,
        steps_program([["/no/such/binary"]]),
        &std::env::temp_dir(),
    ));
    let completions = harness.wait_for_effect_completes(1, Duration::from_secs(2));
    let ended = Termination::Unstarted { errno: Some(libc::ENOENT) };
    assert_eq!(completions[0].outcome, EffectOutcome::Failed(ended));
    harness.shutdown();
}

#[test]
fn non_zero_exit_returns_failed_with_exit_code() {
    let mut harness = Harness::new(non_zero(2));
    harness.submit(per_file_effect(
        1,
        1,
        steps_program([["/bin/sh", "-c", "exit 42"]]),
        &std::env::temp_dir(),
    ));
    let completions = harness.wait_for_effect_completes(1, Duration::from_secs(5));
    assert_eq!(completions[0].outcome, EffectOutcome::Failed(Termination::Exit { code: 42 }));
    harness.shutdown();
}

#[test]
fn zero_exit_returns_ok() {
    let mut harness = Harness::new(non_zero(2));
    harness.submit(per_file_effect(
        1,
        1,
        steps_program([["/bin/sh", "-c", "exit 0"]]),
        &std::env::temp_dir(),
    ));
    let completions = harness.wait_for_effect_completes(1, Duration::from_secs(5));
    assert_eq!(completions[0].outcome, EffectOutcome::Ok);
    harness.shutdown();
}

#[test]
fn nonexistent_cwd_returns_failed() {
    let mut harness = Harness::new(non_zero(2));
    harness.submit(per_file_effect(
        1,
        1,
        steps_program([["/bin/sh", "-c", "exit 0"]]),
        Path::new("/this/path/does/not/exist"),
    ));
    let completions = harness.wait_for_effect_completes(1, Duration::from_secs(2));
    let ended = Termination::Unstarted { errno: Some(libc::ENOENT) };
    assert_eq!(completions[0].outcome, EffectOutcome::Failed(ended));
    harness.shutdown();
}

#[test]
fn empty_argv_returns_failed() {
    let mut harness = Harness::new(non_zero(2));
    harness.submit(per_file_effect(
        1,
        1,
        steps_program([Vec::<&str>::new()]),
        &std::env::temp_dir(),
    ));
    let completions = harness.wait_for_effect_completes(1, Duration::from_secs(2));
    let ended = Termination::Unstarted { errno: None };
    assert_eq!(completions[0].outcome, EffectOutcome::Failed(ended));
    harness.shutdown();
}
