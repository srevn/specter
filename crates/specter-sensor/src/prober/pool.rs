//! `WorkerProber` — N-thread probe pool with per-correlation cancellation.
//!
//! # Lifecycle
//!
//! 1. [`WorkerProber::new(out, concurrency)`](WorkerProber::new) spawns `concurrency.get()` threads
//!    named `sp-prober-{i}`. The prefix is abbreviated (not the full `specter-prober-`) so the name
//!    fits Linux's `TASK_COMM_LEN` (15 visible bytes + null) at every legal `--probe-concurrency`
//!    value — preserving the index in `/proc/<pid>/task/<tid>/comm`. Each worker holds clones of
//!    the queue receiver, the response sender, and the expectation map, and runs on a 32 MiB stack
//!    ([`PROBER_WORKER_STACK`]) sized for the subtree walker's `PATH_MAX`-deep recursion in an
//!    unoptimized (debug) build.
//! 2. The bin maps each `ProbeOp::Probe` from the engine to [`Prober::submit`]; each
//!    `ProbeOp::Cancel` to [`Prober::cancel`].
//! 3. Workers loop `recv → check expectation → catch_unwind(run_probe) → cleanup → send`. Panics
//!    convert to `Failed(EIO)`; the worker survives.
//! 4. The pool goes with its [`WorkerProber`]: the queue closes, and each worker returns at its next
//!    `recv`, or at its next answer where the sink has closed first. Nobody waits for one: a walk
//!    only reads, and its answer has no taker left, so one in flight as the daemon stops ends with
//!    the process.
//!
//! # Cancellation discipline
//!
//! The `expected: Arc<Mutex<BTreeMap<WatchId, ProbeCorrelation>>>` map records the *latest* expected
//! correlation per probe-owning watch.
//!
//! - `submit(request)`: insert `(request.owner, request.correlation)`, then channel-send. The
//!   lock-then-send order guarantees the worker that races to `recv()` already sees the expectation.
//! - `cancel(owner)`: remove the entry. Queued requests with the stale correlation get skipped at
//!   worker-side check time.
//! - `submit` again with a fresh correlation: overwrites the entry. The prior request's worker-side
//!   check fails on its own correlation; the new request runs.
//! - Worker post-run cleanup: remove iff still equal to *our* correlation. A racing `submit` that
//!   wrote a fresh entry between our `recv` and our cleanup must not be clobbered.
//!
//! # Panic recovery
//!
//! Two layered primitives keep a worker thread alive across local panics:
//!
//! - The inner `catch_unwind` in [`run_worker`] catches probe-side panics and emits
//!   `Failed(PROBER_FAULT)`. The worker survives and resumes its `recv → check → run → cleanup →
//!   send` loop.
//! - Lock-acquisition panics (e.g., a panicking allocator during `BTreeMap::insert`) recover silently
//!   via [`lock_expected`]. The `BTreeMap` operations we run inside the lock are exception-safe under
//!   Rust's allocator-panic semantics, so the recovered map is structurally consistent and the
//!   surviving worker continues dispatching probes against it.
//!
//! There is no outer `catch_unwind` around the worker loop body: with the two primitives above, the
//! only remaining panic surface is `out.send` (which returns `SendError`, never panics) and the
//! channel-disconnect path (the clean-shutdown signal).

use crate::prober::PROBER_FAULT;
use crate::prober::walk::{probe_anchor_file, probe_subtree};
use crate::{Prober, ProberResponseSender};
use crossbeam::channel::{Receiver, Sender};
use specter_core::{
    ProbeCorrelation, ProbeOutcome, ProbeRead, ProbeRequest, ProbeResponse, WatchId,
};
use std::collections::BTreeMap;
use std::io;
use std::num::NonZeroUsize;
use std::panic::AssertUnwindSafe;
use std::sync::{Arc, Mutex};
use std::thread;

/// Production default for [`WorkerProber::new`] when the bin's `--probe-concurrency` CLI flag is
/// unset: a fixed `4`.
///
/// Mirrors the shape of `specter_actuator::default_concurrency` so the bin's two concurrency knobs
/// resolve through symmetric APIs.
#[must_use]
pub const fn default_concurrency() -> NonZeroUsize {
    NonZeroUsize::new(4).expect("4 is non-zero")
}

/// Per-owner correlation expectation map. `Arc<Mutex<...>>` is shared across the [`WorkerProber`]
/// and every worker thread; the `Mutex` body holds for ~10ns (`BTreeMap` lookup + insert/remove on
/// a short map), so contention is negligible at the daemon's probe rates. Visible to sibling tests
/// so they can drive `run_worker` directly with a hand-seeded map.
type ExpectedMap = Arc<Mutex<BTreeMap<WatchId, ProbeCorrelation>>>;

/// Lock the expectation map, recovering from `Mutex` poisoning by extracting the inner state via
/// `PoisonError::into_inner`.
///
/// Every lock body in this module is `BTreeMap` get / insert / remove on a small map. Those
/// operations are exception-safe under Rust's allocator-panic semantics — allocation happens *before*
/// tree mutation, so an allocator panic inside `insert` cannot leave the recovered map structurally
/// torn. A worker that panics while holding the lock therefore corrupts no invariant we depend on,
/// and silent recovery is the right policy: surviving workers continue dispatching probes against
/// an unchanged-or-cleanly-updated expectation map rather than panic-cascading the whole pool.
///
/// This is the single panic-recovery primitive in the prober. The `catch_unwind` boundary in
/// [`run_worker`] handles probe panics; this helper handles lock-acquisition panics. Together they
/// keep a worker thread alive across any local panic — probe, allocator, or any future allocation
/// we add inside the lock.
fn lock_expected(
    expected: &ExpectedMap,
) -> std::sync::MutexGuard<'_, BTreeMap<WatchId, ProbeCorrelation>> {
    expected.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Multi-threaded probe pool. See module rustdoc for the cancellation contract and lifecycle.
#[derive(Debug)]
pub struct WorkerProber {
    queue_tx: Sender<ProbeRequest>,
    expected: ExpectedMap,
}

/// Stack size for each `sp-prober-{i}` worker thread.
///
/// The subtree walker recurses through a `read_dir` and an `enter` frame per directory level, bounded
/// by the filesystem's `PATH_MAX`: it addresses every directory by absolute path, so a directory
/// one level too deep fails its `lstat` with `ENAMETOOLONG` and its parent's level is denied — the
/// recursion cannot outrun `PATH_MAX` (4096 bytes on Linux, ~2048 two-byte levels). In an unoptimized
/// build the pair takes about 1.9 KiB (the `subq` of their prologues), so 4 MiB at that depth. A
/// stack overflow *aborts* the process (`SIGSEGV` on the guard page, which [`run_worker`]'s
/// `catch_unwind` cannot intercept), so the reservation must clear the debug peak, not just the
/// optimized one, which a reservation of 32 MiB clears many times over. It is committed lazily: the
/// headroom costs address space, not RSS.
///
/// Assumes the absolute-path walker. An `openat`-relative walker (no `PATH_MAX` ceiling) recurses
/// without bound and needs an explicit depth cap or an iterative walk, not a larger stack.
const PROBER_WORKER_STACK: usize = 32 << 20;

impl WorkerProber {
    /// Spawn the worker pool: `concurrency` workers, which share `out` to send their answers.
    ///
    /// # Errors
    ///
    /// A worker that cannot be spawned (typically `EAGAIN` from the process-wide thread limit). Those
    /// spawned before it end with the queue, which closes here.
    pub fn new(out: impl ProberResponseSender, concurrency: NonZeroUsize) -> io::Result<Self> {
        let (queue_tx, queue_rx) = crossbeam::channel::unbounded();
        let expected = ExpectedMap::default();
        // `repeat_n` hands out clones and the original last: an `Arc` a worker, none left over.
        for (index, out) in std::iter::repeat_n(Arc::new(out), concurrency.get()).enumerate() {
            let (rx, expected) = (queue_rx.clone(), Arc::clone(&expected));
            thread::Builder::new()
                .name(format!("sp-prober-{index}"))
                .stack_size(PROBER_WORKER_STACK)
                .spawn(move || run_worker(&rx, &*out, &expected, run_probe))?;
        }
        Ok(Self { queue_tx, expected })
    }
}

impl Prober for WorkerProber {
    fn submit(&self, request: ProbeRequest) {
        let (owner, correlation) = (request.owner, request.correlation);
        // Lock-then-send: the map insert commits before the channel send, so the worker that races
        // to `recv` cannot observe the request without also observing the expectation. The lock is
        // released at the statement's end, before the send; the BTreeMap insert is durable across
        // the lock release.
        lock_expected(&self.expected).insert(owner, correlation);
        // The queue closes once every worker has returned, each on a closed sink: whoever submits
        // here let the sink's receiver go first, a controller bug worth a `debug!`, as a worker's
        // exit there is, rather than a panic.
        if self.queue_tx.send(request).is_err() {
            tracing::debug!(%owner, %correlation, "prober queue closed; submit dropped");
        }
    }

    fn cancel(&self, owner: WatchId) {
        lock_expected(&self.expected).remove(&owner);
    }
}

/// Production probe-runner: dispatch on the request's read. Pure-IO; no awareness of the worker loop
/// or the expectation map.
fn run_probe(request: &ProbeRequest) -> ProbeOutcome {
    match &request.read {
        ProbeRead::AnchorFile => probe_anchor_file(&request.anchor_path),
        ProbeRead::Subtree(walk) => probe_subtree(&request.anchor_path, walk),
    }
}

/// The worker loop body, parameterized over the probe runner so unit tests can inject panics or
/// canned results without touching the production [`run_probe`] path.
///
/// Production [`WorkerProber::new`] passes [`run_probe`] directly; its tests pass closures that
/// `panic!()`, simulate concurrent expectation-map writes, etc. The closure is invoked from inside
/// `catch_unwind(AssertUnwindSafe(...))`, so a test-injected panic is recovered exactly as a
/// production panic would be.
fn run_worker<F>(
    rx: &Receiver<ProbeRequest>, out: &dyn ProberResponseSender, expected: &ExpectedMap, probe: F,
) where
    F: Fn(&ProbeRequest) -> ProbeOutcome,
{
    while let Ok(request) = rx.recv() {
        let (owner, correlation) = (request.owner, request.correlation);
        // Pre-run cancel check: the request was queued at submit time; a `cancel` since then (or a
        // fresh `submit` with a new correlation) means our `(owner, correlation)` no longer matches
        // the latest expectation. Skip the syscall *and* the response — the engine has structurally
        // closed the per-owner probe channel on cancel-emit, so a missing response is harmless.
        let still_wanted = lock_expected(expected).get(&owner).copied() == Some(correlation);
        if !still_wanted {
            tracing::debug!(%owner, %correlation, "probe cancelled before dispatch");
            continue;
        }

        let outcome = std::panic::catch_unwind(AssertUnwindSafe(|| probe(&request)))
            .unwrap_or_else(|_| {
                tracing::error!(
                    %owner,
                    %correlation,
                    "prober worker panicked; emitting Failed(EIO)",
                );
                ProbeOutcome::Failed(PROBER_FAULT)
            });

        // Post-run cleanup: remove iff still ours. A racing fresh `submit` may have written a new
        // correlation between our recv and now; clobbering would spuriously skip the new request.
        {
            let mut expectations = lock_expected(expected);
            if expectations.get(&owner).copied() == Some(correlation) {
                expectations.remove(&owner);
            }
        }

        let response = ProbeResponse { owner, correlation, outcome };
        if out.send(response).is_err() {
            tracing::debug!("prober response sink disconnected; worker exiting");
            return;
        }
    }
    // `Err(Disconnected)`: the pool was let go.
}

#[cfg(test)]
mod tests {
    //! The tests drive `run_worker` directly with synchronous crossbeam channels and a custom probe
    //! closure: that's how cancellation, panic recovery, and post-run cleanup get deterministic
    //! coverage without relying on multi-thread scheduling.

    use super::{ExpectedMap, WorkerProber, lock_expected, run_probe, run_worker};
    use crate::Prober;
    use crate::testkit::EngineIn;
    use crossbeam::channel::{Receiver, unbounded};
    use specter_core::testkit::{anchor_file_request, key, non_zero, subtree_walk};
    use specter_core::{
        ProbeCorrelation, ProbeFailure, ProbeOutcome, ProbeRead, ProbeRequest, ProbeResponse,
        WatchId,
    };
    use std::collections::BTreeMap;
    use std::path::Path;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tempfile::TempDir;

    fn fresh_expected() -> ExpectedMap {
        Arc::new(Mutex::new(BTreeMap::new()))
    }

    fn seed(map: &ExpectedMap, watch: WatchId, correlation: u64) {
        map.lock().unwrap().insert(watch, ProbeCorrelation::from(correlation));
    }

    // ---------------------------------------------------------------- run_probe dispatch

    #[test]
    fn run_probe_dispatches_anchor_file_to_probe_anchor_file() {
        let watch = key(1);
        let temp_dir = TempDir::new().unwrap();
        let file_path = temp_dir.path().join("foo.c");
        std::fs::write(&file_path, b"hi").unwrap();

        let leaf_request = anchor_file_request(watch, &file_path, 1);
        assert!(matches!(run_probe(&leaf_request), ProbeOutcome::AnchorOk(_)));

        // A file's read of a directory: kind mismatch ⇒ Vanished.
        let dir_request = anchor_file_request(watch, temp_dir.path(), 2);
        assert!(matches!(run_probe(&dir_request), ProbeOutcome::Vanished));
    }

    // ---------------------------------------------------------------- run_worker

    /// Drive a synchronous run of `run_worker` until `rx` disconnects; returns every `ProbeResponse`
    /// shipped through the sink. The sink drops before the answers are read, so the read ends at
    /// `Disconnected` rather than blocking on a live sender.
    fn drain_worker_with<F>(
        rx: &Receiver<ProbeRequest>, expected: &ExpectedMap, probe: F,
    ) -> Vec<ProbeResponse>
    where
        F: Fn(&ProbeRequest) -> ProbeOutcome,
    {
        let (tx, responses) = unbounded();
        let sink = EngineIn(tx);
        run_worker(rx, &sink, expected, probe);
        drop(sink);
        responses.iter().collect()
    }

    #[test]
    fn run_worker_skips_when_correlation_does_not_match() {
        let watch = key(1);

        let (in_tx, in_rx) = unbounded::<ProbeRequest>();
        let expected = fresh_expected();

        // Pre-seed expected with a different correlation than the request carries — simulates "cancel
        // ran between submit and dequeue".
        seed(&expected, watch, 99);

        in_tx.send(anchor_file_request(watch, Path::new("/dev/null"), 1)).unwrap();
        drop(in_tx);

        let probe_calls = Arc::new(AtomicUsize::new(0));
        let probe_calls_clone = Arc::clone(&probe_calls);
        let responses = drain_worker_with(&in_rx, &expected, move |_request| {
            probe_calls_clone.fetch_add(1, Ordering::SeqCst);
            ProbeOutcome::Vanished
        });

        assert_eq!(probe_calls.load(Ordering::SeqCst), 0, "probe must be skipped");
        assert!(responses.is_empty(), "no response on pre-run cancel");
    }

    #[test]
    fn run_worker_runs_when_correlation_matches() {
        let watch = key(1);

        let (in_tx, in_rx) = unbounded::<ProbeRequest>();
        let expected = fresh_expected();

        seed(&expected, watch, 7);
        in_tx.send(anchor_file_request(watch, Path::new("/dev/null"), 7)).unwrap();
        drop(in_tx);

        let responses = drain_worker_with(&in_rx, &expected, |_| ProbeOutcome::Vanished);
        assert_eq!(responses.len(), 1);
        assert_eq!(responses[0].owner, watch);
        assert_eq!(responses[0].correlation, ProbeCorrelation::from(7));
        assert!(matches!(responses[0].outcome, ProbeOutcome::Vanished));
    }

    #[test]
    fn run_worker_panic_in_probe_emits_failed_eio() {
        let watch = key(1);

        let (in_tx, in_rx) = unbounded::<ProbeRequest>();
        let expected = fresh_expected();
        seed(&expected, watch, 1);

        in_tx.send(anchor_file_request(watch, Path::new("/dev/null"), 1)).unwrap();
        drop(in_tx);

        let responses = drain_worker_with(&in_rx, &expected, |_| {
            panic!("simulated probe panic");
        });
        assert_eq!(responses.len(), 1);
        assert!(matches!(
            responses[0].outcome,
            ProbeOutcome::Failed(ProbeFailure::Denied { errno: libc::EIO })
        ));
    }

    #[test]
    fn run_worker_panic_does_not_kill_loop() {
        let watches = [key(1), key(2)];

        let (in_tx, in_rx) = unbounded::<ProbeRequest>();
        let expected = fresh_expected();
        seed(&expected, watches[0], 1);
        seed(&expected, watches[1], 2);

        in_tx.send(anchor_file_request(watches[0], Path::new("/dev/null"), 1)).unwrap();
        in_tx.send(anchor_file_request(watches[1], Path::new("/dev/null"), 2)).unwrap();
        drop(in_tx);

        let panic_for = watches[0];
        let responses = drain_worker_with(&in_rx, &expected, move |request| {
            assert!(request.owner != panic_for, "simulated panic on first request");
            ProbeOutcome::Vanished
        });
        // First panicked → Failed(Denied{EIO}); second succeeded → Vanished. Both arrive — the worker
        // survived the panic.
        assert_eq!(responses.len(), 2);
        assert!(matches!(
            responses[0].outcome,
            ProbeOutcome::Failed(ProbeFailure::Denied { errno: libc::EIO })
        ));
        assert!(matches!(responses[1].outcome, ProbeOutcome::Vanished));
    }

    #[test]
    fn run_worker_post_run_cleanup_removes_entry() {
        let watch = key(1);

        let (in_tx, in_rx) = unbounded::<ProbeRequest>();
        let expected = fresh_expected();
        seed(&expected, watch, 5);

        in_tx.send(anchor_file_request(watch, Path::new("/dev/null"), 5)).unwrap();
        drop(in_tx);

        let inner = Arc::clone(&expected);
        let responses = drain_worker_with(&in_rx, &expected, |_| ProbeOutcome::Vanished);
        assert_eq!(responses.len(), 1);
        // Cleanup removed the entry.
        assert_eq!(inner.lock().unwrap().len(), 0);
    }

    #[test]
    fn run_worker_post_run_cleanup_preserves_resubmit() {
        let watch = key(1);

        let (in_tx, in_rx) = unbounded::<ProbeRequest>();
        let expected = fresh_expected();
        seed(&expected, watch, 1);

        in_tx.send(anchor_file_request(watch, Path::new("/dev/null"), 1)).unwrap();
        drop(in_tx);

        let inner = Arc::clone(&expected);
        let inner_for_probe = Arc::clone(&inner);
        // Inside the probe, simulate a fresh `submit(c2)` that overwrites the expectation. Post-run
        // cleanup must NOT clobber c2.
        let responses = drain_worker_with(&in_rx, &expected, move |_request| {
            inner_for_probe.lock().unwrap().insert(watch, ProbeCorrelation::from(2));
            ProbeOutcome::Vanished
        });
        assert_eq!(responses.len(), 1);
        assert_eq!(inner.lock().unwrap().get(&watch).copied(), Some(ProbeCorrelation::from(2)));
    }

    // ---------------------------------------------------------------- run_worker sink disconnect
    //
    // The `out.send` failure path is a single branch — log at `debug!` and unwind the worker loop.
    // The bin owns whatever shutdown-cause logging the operator needs (signal, panic, IPC error) at
    // the appropriate severity, on its own thread; the prober's exit is a structural consequence,
    // not a place that decides severity.

    #[test]
    fn run_worker_exits_cleanly_when_sink_disconnects() {
        let watch = key(1);
        let (in_tx, in_rx) = unbounded::<ProbeRequest>();
        let (out_tx, out_rx) = unbounded();
        let expected = fresh_expected();
        seed(&expected, watch, 1);

        in_tx.send(anchor_file_request(watch, Path::new("/dev/null"), 1)).unwrap();
        drop(in_tx);
        // Close the receiver before the worker tries to ship its response.
        drop(out_rx);

        let sink = EngineIn(out_tx);
        run_worker(&in_rx, &sink, &expected, |_| ProbeOutcome::Vanished);
        // Clean return from `run_worker` is the assertion — the worker observed sink disconnect and
        // exited.
    }

    // ---------------------------------------------------------------- lock_expected
    //
    // `lock_expected` is the prober's single panic-recovery primitive for the expectation map. The
    // test pins poison resilience: a worker that panics while holding the lock must not bring down
    // the rest of the pool — surviving callers re-lock the map and continue.

    #[test]
    fn lock_expected_recovers_from_poisoned_mutex() {
        let map: ExpectedMap = Arc::new(Mutex::new(BTreeMap::new()));
        // Poison the mutex by panicking with the guard held.
        let map_clone = Arc::clone(&map);
        let _ = std::thread::spawn(move || {
            let _guard = map_clone.lock().unwrap();
            panic!("intentional poison");
        })
        .join();
        assert!(map.is_poisoned(), "panic-in-lock must leave the mutex in poisoned state");

        // The helper recovers the inner state and hands back a usable guard; the caller writes
        // through it normally.
        let watch = key(1);
        {
            let mut guard = lock_expected(&map);
            guard.insert(watch, ProbeCorrelation::from(42));
        }

        // A second call observes the post-poison write — the map is structurally consistent across
        // the recovery boundary. Lift the value out so the guard drops at end-of-statement.
        let recovered = lock_expected(&map).get(&watch).copied();
        assert_eq!(recovered, Some(ProbeCorrelation::from(42)));
    }

    // ---------------------------------------------------------------- WorkerProber

    #[test]
    fn worker_prober_submit_records_expectation_and_runs_probe() {
        let watch = key(1);
        let temp_dir = TempDir::new().unwrap();
        let path = temp_dir.path().join("file.c");
        std::fs::write(&path, b"x").unwrap();

        let (out_tx, out_rx) = unbounded();
        let prober = WorkerProber::new(EngineIn(out_tx), non_zero(1)).unwrap();

        prober.submit(anchor_file_request(watch, &path, 42));

        let response =
            out_rx.recv_timeout(Duration::from_secs(2)).expect("response within timeout");
        assert_eq!(response.owner, watch);
        assert_eq!(response.correlation, ProbeCorrelation::from(42));
        assert!(matches!(response.outcome, ProbeOutcome::AnchorOk(_)));

        // Cleanup ran.
        assert_eq!(lock_expected(&prober.expected).len(), 0);
    }

    #[test]
    fn worker_prober_cancel_removes_expectation() {
        let watch = key(1);
        let (out_tx, _out_rx) = unbounded();
        let prober = WorkerProber::new(EngineIn(out_tx), non_zero(1)).unwrap();

        // Cancel without submit is a no-op — verify no panic.
        prober.cancel(watch);
        assert_eq!(lock_expected(&prober.expected).len(), 0);
    }

    #[test]
    fn worker_prober_resubmit_after_cancel_runs() {
        let watch = key(1);
        let temp_dir = TempDir::new().unwrap();
        let path = temp_dir.path().join("file.c");
        std::fs::write(&path, b"x").unwrap();

        let (out_tx, out_rx) = unbounded();
        let prober = WorkerProber::new(EngineIn(out_tx), non_zero(1)).unwrap();

        // Submit c1, cancel, submit c2. Expect: c1 either runs or skips (race), c2 runs
        // deterministically (its expectation is fresh and won't be cleared by anything before the
        // worker pops it).
        prober.submit(anchor_file_request(watch, &path, 1));
        prober.cancel(watch);
        prober.submit(anchor_file_request(watch, &path, 2));

        let mut got_c2 = false;
        let mut total = 0;
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while std::time::Instant::now() < deadline && !got_c2 {
            if let Ok(response) = out_rx.recv_timeout(Duration::from_millis(200)) {
                total += 1;
                if response.correlation == ProbeCorrelation::from(2) {
                    got_c2 = true;
                }
            }
        }
        assert!(got_c2, "expected c2's response (got {total} total)");
    }

    #[test]
    fn worker_prober_concurrent_submit_is_safe() {
        let (out_tx, out_rx) = unbounded();
        let prober = Arc::new(WorkerProber::new(EngineIn(out_tx), non_zero(2)).unwrap());
        let temp_dir = Arc::new(TempDir::new().unwrap());
        let path = temp_dir.path().join("f.c");
        std::fs::write(&path, b"x").unwrap();

        // Three sender threads × 5 submits each = 15 total, each for a watch of its own, so each
        // request takes an expectation slot of its own.
        let watches: Vec<WatchId> = (1..=15).map(key).collect();
        let watch_chunks: Vec<Vec<WatchId>> = watches.chunks(5).map(<[WatchId]>::to_vec).collect();

        let mut senders = Vec::new();
        let counter = Arc::new(Mutex::new(0u64));
        for chunk in watch_chunks {
            let prober = Arc::clone(&prober);
            let path = path.clone();
            let counter = Arc::clone(&counter);
            senders.push(std::thread::spawn(move || {
                for watch in chunk {
                    let correlation = {
                        let mut guard = counter.lock().unwrap();
                        *guard += 1;
                        *guard
                    };
                    prober.submit(anchor_file_request(watch, &path, correlation));
                }
            }));
        }
        for handle in senders {
            handle.join().unwrap();
        }

        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        let mut received = 0;
        while std::time::Instant::now() < deadline && received < 15 {
            if out_rx.recv_timeout(Duration::from_millis(200)).is_ok() {
                received += 1;
            }
        }
        assert_eq!(received, 15, "all submits delivered");
    }

    // ---------------------------------------------------------------- deep-tree worker stack
    //
    // The subtree walker recurses one frame per directory level, bounded by PATH_MAX.
    // `PROBER_WORKER_STACK` (32 MiB) sizes each worker so the deepest legal tree walks without a
    // stack-overflow abort, in an unoptimized build too.

    #[test]
    fn deep_tree_walks_on_worker_without_stack_overflow() {
        // Build the deepest absolute-path tree the filesystem allows (to the ENAMETOOLONG wall),
        // then walk it on a real `WorkerProber` worker. A PATH_MAX-deep recursive walk would overflow
        // the default 2 MiB thread stack and abort the process; this pins that the production worker
        // stack absorbs the deepest tree the absolute-path walker can encounter. The walk MUST run
        // on the worker (not this test thread) for the stack under test to be exercised. Meaningful
        // on Linux (PATH_MAX ~4096 ⇒ ~2000 levels, ~2.6 MiB of stack unoptimized); a shallower smoke
        // test on macOS (PATH_MAX 1024, ~500 levels).
        let temp_dir = TempDir::new().unwrap();
        let mut path = temp_dir.path().to_path_buf();
        let mut depth = 0u32;
        // Nest single-char dirs until the path outgrows PATH_MAX. The 6000 cap is a runaway backstop
        // well above any real PATH_MAX.
        while depth < 6000 {
            let next = path.join("d");
            match std::fs::create_dir(&next) {
                Ok(()) => {
                    path = next;
                    depth += 1;
                }
                Err(e) if e.raw_os_error() == Some(libc::ENAMETOOLONG) => break,
                Err(_) => break,
            }
        }
        assert!(
            depth > 64,
            "fixture must be deep enough to exercise the recursion (got depth {depth})",
        );

        let (out_tx, out_rx) = unbounded();
        let prober = WorkerProber::new(EngineIn(out_tx), non_zero(1)).unwrap();
        let watch = key(1);
        prober.submit(ProbeRequest {
            owner: watch,
            correlation: ProbeCorrelation::from(1),
            anchor_path: Arc::from(temp_dir.path()),
            read: ProbeRead::Subtree(subtree_walk()),
        });

        let recv_result = out_rx.recv_timeout(Duration::from_secs(20));
        // Tear the deep chain down bottom-up (iteratively) so neither TempDir's drop nor std's
        // recursive remove_dir_all recurses PATH_MAX levels on this modest test-thread stack.
        while path.as_path() != temp_dir.path() {
            let _ = std::fs::remove_dir(&path);
            if !path.pop() {
                break;
            }
        }

        let response = match recv_result {
            Ok(response) => response,
            Err(error) => panic!(
                "deep-tree probe did not complete ({error:?}); a worker stack overflow \
                 aborts the whole process, so reaching this means the walk is wedged \
                 rather than overflowed",
            ),
        };
        assert!(
            matches!(response.outcome, ProbeOutcome::SubtreeProven { .. }),
            "deep recursive walk completes on the 32 MiB worker stack; got {:?}",
            response.outcome,
        );
    }
}
