//! Integration: SIGTERM-then-SIGKILL within 5s grace; pending dropped.

use super::Harness;
use specter_actuator::testkit::{per_file_effect, steps_program};
use specter_core::testkit::non_zero;
use specter_core::{EffectOutcome, Input, Termination};
use std::time::{Duration, Instant};

#[test]
fn shutdown_sigkills_term_resistant_child() {
    // Child traps SIGTERM (ignores it) and loops forever. Shutdown forces SIGKILL after the 5s grace,
    // and the child, told to stop, ends stopped.
    let mut harness = Harness::new(non_zero(2));
    let dir = tempfile::tempdir().expect("tempdir");
    // Trap TERM (no-op) and loop until the SIGKILL.
    let script = "trap '' TERM; while :; do sleep 0.05; done";
    harness.submit(per_file_effect(
        1,
        1,
        1,
        1,
        steps_program([["/bin/sh", "-c", script]]),
        dir.path(),
    ));
    std::thread::sleep(Duration::from_millis(100));
    let start = Instant::now();
    harness.shutdown_tx.send(()).expect("shutdown");
    let completions = harness.wait_for_effect_completes(1, Duration::from_secs(8));
    let elapsed = start.elapsed();
    if let Some(handle) = harness.join.take() {
        handle.join().expect("controller join");
    }
    assert_eq!(completions.len(), 1);
    match &completions[0] {
        Input::EffectComplete(completion) => {
            assert_eq!(completion.outcome, EffectOutcome::Failed(Termination::Stopped));
        }
        other => panic!("expected EffectComplete; got {other:?}"),
    }
    // Within the 5s grace + a bit (CI slack).
    assert!(
        elapsed >= Duration::from_secs(4),
        "shutdown returned too quickly ({elapsed:?}) — grace not honored"
    );
    assert!(
        elapsed < Duration::from_secs(7),
        "shutdown took too long ({elapsed:?}) — SIGKILL not delivered"
    );
}
