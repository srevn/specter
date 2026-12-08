//! Integration: spawn-failure / non-zero exit / signal-killed paths.

use super::Harness;
use specter_actuator::testkit::{per_file_effect, steps_program};
use specter_core::testkit::non_zero;
use specter_core::{EffectOutcome, Input, Termination};
use std::path::Path;
use std::time::Duration;

#[test]
fn non_existent_command_returns_failed() {
    let mut harness = Harness::new(non_zero(2));
    harness.submit(per_file_effect(
        1,
        1,
        1,
        1,
        steps_program([["/no/such/binary"]]),
        &std::env::temp_dir(),
    ));
    let completions = harness.wait_for_effect_completes(1, Duration::from_secs(2));
    match &completions[0] {
        Input::EffectComplete(completion) => {
            assert!(matches!(completion.outcome, EffectOutcome::Failed(Termination::Internal)));
        }
        other => panic!("expected EffectComplete::Failed; got {other:?}"),
    }
    harness.shutdown();
}

#[test]
fn non_zero_exit_returns_failed_with_exit_code() {
    let mut harness = Harness::new(non_zero(2));
    harness.submit(per_file_effect(
        1,
        1,
        1,
        1,
        steps_program([["/bin/sh", "-c", "exit 42"]]),
        &std::env::temp_dir(),
    ));
    let completions = harness.wait_for_effect_completes(1, Duration::from_secs(5));
    match &completions[0] {
        Input::EffectComplete(c) => match &c.outcome {
            EffectOutcome::Failed(Termination::Exit(exit_code)) => {
                assert_eq!(*exit_code, 42);
            }
            other => panic!("expected Failed(Exit(42)); got {other:?}"),
        },
        other => panic!("expected EffectComplete; got {other:?}"),
    }
    harness.shutdown();
}

#[test]
fn zero_exit_returns_ok() {
    let mut harness = Harness::new(non_zero(2));
    harness.submit(per_file_effect(
        1,
        1,
        1,
        1,
        steps_program([["/bin/sh", "-c", "exit 0"]]),
        &std::env::temp_dir(),
    ));
    let completions = harness.wait_for_effect_completes(1, Duration::from_secs(5));
    match &completions[0] {
        Input::EffectComplete(c) => assert_eq!(c.outcome, EffectOutcome::Ok),
        other => panic!("expected EffectComplete; got {other:?}"),
    }
    harness.shutdown();
}

#[test]
fn nonexistent_cwd_returns_failed() {
    let mut harness = Harness::new(non_zero(2));
    harness.submit(per_file_effect(
        1,
        1,
        1,
        1,
        steps_program([["/bin/sh", "-c", "exit 0"]]),
        Path::new("/this/path/does/not/exist"),
    ));
    let completions = harness.wait_for_effect_completes(1, Duration::from_secs(2));
    match &completions[0] {
        Input::EffectComplete(completion) => {
            assert!(matches!(completion.outcome, EffectOutcome::Failed(Termination::Internal)));
        }
        other => panic!("expected EffectComplete::Failed; got {other:?}"),
    }
    harness.shutdown();
}

#[test]
fn empty_argv_returns_failed() {
    let mut harness = Harness::new(non_zero(2));
    harness.submit(per_file_effect(
        1,
        1,
        1,
        1,
        steps_program([Vec::<&str>::new()]),
        &std::env::temp_dir(),
    ));
    let completions = harness.wait_for_effect_completes(1, Duration::from_secs(2));
    match &completions[0] {
        Input::EffectComplete(completion) => {
            assert!(matches!(completion.outcome, EffectOutcome::Failed(Termination::Internal)));
        }
        other => panic!("expected Failed; got {other:?}"),
    }
    harness.shutdown();
}
