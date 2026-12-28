//! A pipe end to end, through `OsSpawner` and real children: a failing stage stops the stages
//! upstream of it, the stages after it read what it wrote, and the pipe ends as its rightmost failed
//! stage did. `pipe::tests` pins the same rule over stub stages.

use super::Harness;
use nix::errno::Errno;
use nix::sys::wait::{WaitPidFlag, waitpid};
use specter_actuator::testkit::{per_file_effect, pipe_program};
use specter_core::testkit::{key, non_zero};
use specter_core::{EffectOutcome, Termination};
use std::path::Path;
use std::time::{Duration, Instant};

/// Stage 0 blocks without writing (`sleep 60`), so no SIGPIPE would ever end it; stage 1 fails after
/// ~2s. Its failure stops stage 0, so the pipe ends well inside the sleep, and as stage 1 ended:
/// `Exit { code: 7 }`, not the SIGTERM that stopped stage 0.
#[test]
fn pipe_drain_does_not_block_on_hung_stage_0() {
    let mut harness = Harness::new(non_zero(2));
    let program =
        pipe_program([vec!["/bin/sleep", "60"], vec!["/bin/sh", "-c", "sleep 2; exit 7"]]);
    let seed: u64 = 0xf1_0001;
    harness.submit(per_file_effect(seed, 1, program, Path::new("/tmp")));

    let start = Instant::now();
    // Generous upper bound: stage 1 exits at ~2s and its failure stops stage 0 at once; anywhere
    // near 60s, nothing stopped it.
    let completions = harness.wait_for_effect_completes(1, Duration::from_secs(30));
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(30),
        "pipe drain exceeded sanity bound (elapsed = {elapsed:?})",
    );

    assert_eq!(completions[0].watch, key(seed));
    assert_eq!(completions[0].outcome, EffectOutcome::Failed(Termination::Exit { code: 7 }));
    harness.shutdown();
}

/// Two stages that both succeed (`echo hi | cat`): `cat` reads to the end of its input, which comes
/// when `echo` exits, and the pipe is `Ok`.
#[test]
fn pipe_drain_all_ok_completes_ok() {
    let mut harness = Harness::new(non_zero(2));
    let program = pipe_program([vec!["/bin/echo", "hi"], vec!["/bin/cat"]]);
    let seed: u64 = 0xf1_0002;
    harness.submit(per_file_effect(seed, 1, program, Path::new("/tmp")));
    let completions = harness.wait_for_effect_completes(1, Duration::from_secs(10));
    assert_eq!(completions[0].outcome, EffectOutcome::Ok);
    harness.shutdown();
}

/// Stage 0 writes 500 lines, fewer bytes than any pipe buffer holds, and exits 3 at once; stage 1
/// sleeps through that failure before it counts, and fails unless every line arrived. The pipe ends
/// as stage 0 did: had the failure stopped its reader, or the reader read short, it would end as
/// the reader did.
#[test]
fn pipe_drain_reader_reads_all_a_failed_stage_wrote() {
    let mut harness = Harness::new(non_zero(2));
    let program = pipe_program([
        vec![
            "/bin/sh",
            "-c",
            "i=0; while [ $i -lt 500 ]; do echo line-$i; i=$((i+1)); done; exit 3",
        ],
        vec!["/bin/sh", "-c", "sleep 1; n=$(wc -l); [ $n -eq 500 ]"],
    ]);
    let seed: u64 = 0xf1_0003;
    harness.submit(per_file_effect(seed, 1, program, Path::new("/tmp")));
    let completions = harness.wait_for_effect_completes(1, Duration::from_secs(20));
    assert_eq!(completions[0].outcome, EffectOutcome::Failed(Termination::Exit { code: 3 }));
    harness.shutdown();
}

/// A pipe whose second stage cannot start ends as the system refused it, and the stage that started
/// before it is killed and reaped: no child is left of the test's process, which nextest gives this
/// test alone.
#[test]
fn a_pipe_refused_at_its_second_stage_leaves_no_process() {
    let mut harness = Harness::new(non_zero(2));
    let program = pipe_program([vec!["/bin/sleep", "30"], vec!["/no/such/program"]]);
    harness.submit(per_file_effect(1, 1, program, Path::new("/tmp")));
    let completions = harness.wait_for_effect_completes(1, Duration::from_secs(10));
    let ended = Termination::Unstarted { errno: Some(libc::ENOENT) };
    assert_eq!(completions[0].outcome, EffectOutcome::Failed(ended));
    assert_eq!(waitpid(None, Some(WaitPidFlag::WNOHANG)), Err(Errno::ECHILD), "no child is left");
    harness.shutdown();
}
