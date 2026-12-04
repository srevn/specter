//! `WorkerProber` — N-thread probe pool with per-correlation cancellation.
//!
//! # Lifecycle
//!
//! 1. [`WorkerProber::new(out, concurrency)`](WorkerProber::new) spawns `concurrency.get()` threads
//!    named `sp-prober-{i}` — `concurrency: NonZeroUsize` retires the runtime clamp the prior `usize`
//!    signature carried. The prefix is abbreviated (not the full `specter-prober-`) so the name fits
//!    Linux's `TASK_COMM_LEN` (15 visible bytes + null) at every legal `--probe-concurrency` value
//!    — preserving the index in `/proc/<pid>/task/<tid>/comm`. Each worker holds clones of the queue
//!    receiver, the response sender, and the expectation map, and runs on a 32 MiB stack
//!    ([`PROBER_WORKER_STACK`]) sized for the subtree walker's `PATH_MAX`-deep recursion in an
//!    unoptimized (debug) build.
//! 2. The bin maps each `ProbeOp::Probe` from the engine to [`Prober::submit`]; each
//!    `ProbeOp::Cancel` to [`Prober::cancel`].
//! 3. Workers loop `recv → check expectation → catch_unwind(run_probe) → cleanup → send`. Panics
//!    convert to `Failed(EIO)`; the worker survives.
//! 4. On bin shutdown, [`WorkerProber::shutdown`] drops the queue sender and joins every worker
//!    thread. The same body runs from [`Drop`] (see "Teardown discipline" below) — the explicit path
//!    returns each worker's `(index, thread::Result<()>)` so the operator-narration site can log
//!    per-worker join errors at the right phase of bin teardown, while [`Drop`] is the safety net
//!    that fires on any drop path the explicit teardown can't reach.
//!
//! # Teardown discipline
//!
//! [`Drop`] is the primary path: it closes the queue, joins every worker, and warn-logs join
//! failures. The explicit [`WorkerProber::shutdown`] is the operator-narration wrapper — same body,
//! returned to the caller as a `Vec` so the bin's teardown site can fan out per-worker logs at the
//! right phase. The two paths are idempotent against each other: the `Option<Sender>` and
//! `Vec<JoinHandle<()>>` fields drain on the first call; a second call (explicit-then-Drop or
//! Drop-only) is a structural no-op.
//!
//! # Shutdown observability
//!
//! The bin drops the engine driver as part of its shutdown sequence (see `App::run`). The drop
//! releases the engine-side receiver, so the next [`ProberResponseSender::send`] from a worker
//! returns [`crate::SendError::Disconnected`]. The worker logs that exit at `debug!` and unwinds
//! its loop — the bin owns whatever shutdown cause logging the operator needs, at the right severity,
//! on its own thread.
//!
//! # Cancellation discipline
//!
//! The `expected: Arc<Mutex<BTreeMap<ProfileId, ProbeCorrelation>>>` map records the *latest*
//! expected correlation per probe-owning Profile.
//!
//! - `submit(req)`: insert `(req.owner(), req.correlation())`, then channel-send. The lock-then-send
//!   order guarantees the worker that races to `recv()` already sees the expectation.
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
use crate::prober::walk::{probe_anchor_file, probe_descent, probe_subtree};
use crate::{Prober, ProberResponseSender};
use crossbeam::channel::{Receiver, Sender};
use specter_core::{ProbeCorrelation, ProbeOutcome, ProbeRequest, ProbeResponse, ProfileId};
use std::collections::BTreeMap;
use std::io;
use std::num::NonZeroUsize;
use std::panic::AssertUnwindSafe;
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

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
/// a short map), so contention is negligible at v1's expected probe rates. Visible to sibling tests
/// so they can drive `run_worker` directly with a hand-seeded map.
type ExpectedMap = Arc<Mutex<BTreeMap<ProfileId, ProbeCorrelation>>>;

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
) -> std::sync::MutexGuard<'_, BTreeMap<ProfileId, ProbeCorrelation>> {
    expected.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Multi-threaded probe pool. See module rustdoc for the cancellation contract and lifecycle.
///
/// `queue_tx` is `Option<Sender<…>>` so both the explicit [`Self::shutdown`] path and the [`Drop`]
/// safety net can drain the pool from a `&mut self` body — [`Option::take`] is the single move-out
/// point, and a second drain finds `None`. Workers stay alive (kernel-side) until joined, so the
/// drain-then-join idiom runs at most once even when both paths fire.
pub struct WorkerProber {
    queue_tx: Option<Sender<ProbeRequest>>,
    workers: Vec<JoinHandle<()>>,
    expected: ExpectedMap,
}

impl std::fmt::Debug for WorkerProber {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkerProber").field("workers", &self.workers.len()).finish_non_exhaustive()
    }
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
    /// Spawn the worker pool. `concurrency: NonZeroUsize` retires the runtime `.max(1)` clamp the
    /// prior `usize` signature carried — a zero-worker pool is unrepresentable rather than silently
    /// upgraded.
    ///
    /// `out` is `Arc<dyn>`-in: the constructor owns one `Arc<dyn ProberResponseSender>` and
    /// `Arc::clone`s it into each worker. The trait-object form keeps the pool non-generic at the
    /// type level — symmetric with the `Arc<dyn Prober>` handle the bin clones onto its driver —
    /// and lets the underlying transport (a crossbeam `Sender<Input>` in production; a test wrapper
    /// in unit tests) stay invisible to the worker loop.
    ///
    /// On any worker spawn failure (typically `EAGAIN` from the process-wide thread limit), drops
    /// the queue sender so already-spawned workers exit on `Disconnected`, joins them, and returns
    /// the underlying `io::Error`.
    pub fn new(out: Arc<dyn ProberResponseSender>, concurrency: NonZeroUsize) -> io::Result<Self> {
        let concurrency = concurrency.get();
        let (queue_tx, queue_rx) = crossbeam::channel::unbounded::<ProbeRequest>();
        let expected: ExpectedMap = Arc::new(Mutex::new(BTreeMap::new()));

        // Distribute the sink across workers: workers 0..N-1 take a clone, worker N-1 takes the moved
        // original. This honours the by-value parameter contract ("the function consumes `out`")
        // rather than letting clippy see N clones + a stale `out` drop at function-return — and saves
        // one `Arc::clone` per pool as a side-effect.
        let mut remaining_out: Option<Arc<dyn ProberResponseSender>> = Some(out);

        let mut workers = Vec::with_capacity(concurrency);
        for i in 0..concurrency {
            let rx = queue_rx.clone();
            let out_worker = if i + 1 == concurrency {
                remaining_out.take().expect("present until taken on the final iteration")
            } else {
                Arc::clone(
                    remaining_out.as_ref().expect("present until the final iteration takes it"),
                )
            };
            let expected_clone = Arc::clone(&expected);
            let spawned = thread::Builder::new()
                .name(format!("sp-prober-{i}"))
                .stack_size(PROBER_WORKER_STACK)
                .spawn(move || {
                    run_worker(&rx, &*out_worker, &expected_clone, run_probe);
                });
            match spawned {
                Ok(h) => workers.push(h),
                Err(e) => {
                    // Partial-spawn cleanup: drop the queue Sender so any worker already in `recv`
                    // exits on `Disconnected`, then join each spawned handle. A panic here means a
                    // worker died before it ever entered its loop body — log it so the operator sees
                    // the real failure alongside the spawn error we're about to return. The remaining
                    // (untaken) `out` drops naturally when `remaining_out` leaves scope at function
                    // return.
                    drop(queue_tx);
                    for (worker, h) in workers.into_iter().enumerate() {
                        if let Err(panic) = h.join() {
                            tracing::error!(
                                worker,
                                ?panic,
                                "prober worker panicked during partial-spawn cleanup; \
                                 the original spawn error will still be returned",
                            );
                        }
                    }
                    return Err(e);
                }
            }
        }
        Ok(Self { queue_tx: Some(queue_tx), workers, expected })
    }

    /// Drop the queue sender (workers exit on `Disconnected` at next `recv`) and join every worker
    /// handle. Returns each worker's `(index, thread::Result<()>)` for the bin to log — `Err` here
    /// means the worker thread itself panicked outside of `run_probe`'s catch-unwind, which is a v1
    /// bug to investigate.
    ///
    /// The index matches the spawn order (the thread is named `sp-prober-{i}` for the same `i`), so
    /// post-mortem logs can correlate a panicking handle back to its thread name without reaching
    /// for thread-local state.
    ///
    /// **Idempotent.** A second call (from [`Drop`] after the bin's explicit teardown, or vice versa)
    /// returns an empty `Vec`: the [`Option::take`] yields `None` on the second go, and `mem::take`
    /// on the workers `Vec` leaves it empty. The per-worker fan-out is the operator-narration shape;
    /// [`Drop`] runs the same body and warn-logs any join error itself.
    #[must_use]
    pub fn shutdown(&mut self) -> Vec<(usize, thread::Result<()>)> {
        drop(self.queue_tx.take());
        std::mem::take(&mut self.workers)
            .into_iter()
            .enumerate()
            .map(|(i, h)| (i, h.join()))
            .collect()
    }

    /// Test-only inspection of the expectation map size; used by the unit tests to assert post-run
    /// cleanup mechanics.
    #[cfg(test)]
    fn expected_len(&self) -> usize {
        lock_expected(&self.expected).len()
    }
}

impl Prober for WorkerProber {
    fn submit(&self, req: ProbeRequest) {
        // Lock-then-send: the map insert commits before the channel send, so the worker that races
        // to `recv` cannot observe the request without also observing the expectation. The lock is
        // released before the send; the BTreeMap insert is durable across the lock release.
        {
            let mut e = lock_expected(&self.expected);
            e.insert(req.owner(), req.correlation());
        }
        // `queue_tx` is `None` post-shutdown (explicit or Drop). A submit landing here means the
        // bin ordered Sub teardown after the prober teardown — a controller bug worth a `debug!`
        // rather than a panic. Routes to the same log statement as the `Err(SendError)` arm so an
        // operator sees one shape for "prober queue closed; submit dropped" across both
        // pre-disconnect and post-disconnect calls.
        let Some(tx) = self.queue_tx.as_ref() else {
            tracing::debug!(
                owner = %req.owner(),
                correlation = %req.correlation(),
                "prober queue closed; submit dropped",
            );
            return;
        };
        if let Err(crossbeam::channel::SendError(dropped)) = tx.send(req) {
            // Symmetric with the response-side `debug!` at the bottom of `run_worker`: the queue
            // closes only when every worker has exited (the receivers are dropped), which under
            // current ownership only happens via `WorkerProber::shutdown` — i.e. clean teardown.
            // `debug!` matches that severity.
            tracing::debug!(
                owner = %dropped.owner(),
                correlation = %dropped.correlation(),
                "prober queue closed; submit dropped",
            );
        }
    }

    fn cancel(&self, owner: ProfileId) {
        lock_expected(&self.expected).remove(&owner);
    }
}

impl Drop for WorkerProber {
    /// Safety net for any drop path the bin's explicit [`Self::shutdown`] doesn't reach (boot-fail
    /// unwind, panic recovery, an `Arc::try_unwrap` Err arm whose leaked clone eventually drops).
    /// Runs the same body as the explicit path and warn-logs each join failure so the leaked-clone
    /// case in particular still surfaces per-worker telemetry, instead of "abandoning workers" as
    /// the prior bin comment claimed.
    ///
    /// On the happy path, the bin's explicit [`Self::shutdown`] has already drained the queue and
    /// joined workers — this Drop's `shutdown()` call finds an empty `Option<Sender>` and empty
    /// workers `Vec`, the for-loop runs zero iterations, and Drop returns silently.
    fn drop(&mut self) {
        for (worker, r) in self.shutdown() {
            if let Err(panic) = r {
                tracing::warn!(
                    worker,
                    ?panic,
                    "prober worker join error during drop-fallback teardown",
                );
            }
        }
    }
}

/// Production probe-runner: dispatch on the `ProbeRequest` variant. Pure-IO; no awareness of the
/// worker loop or the expectation map.
fn run_probe(req: &ProbeRequest) -> ProbeOutcome {
    match req {
        ProbeRequest::AnchorFile { target_path, .. } => probe_anchor_file(target_path),
        ProbeRequest::Subtree {
            target_path,
            anchor_path,
            scan_config,
            captured_with,
            prior,
            obligation,
            ..
        } => probe_subtree(
            target_path,
            anchor_path,
            scan_config,
            *captured_with,
            prior.as_ref(),
            obligation,
        ),
        ProbeRequest::Descent { target_path, segment, .. } => probe_descent(target_path, segment),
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
    while let Ok(req) = rx.recv() {
        let owner = req.owner();
        let correlation = req.correlation();
        // Pre-run cancel check: the request was queued at submit time; a `cancel` since then (or a
        // fresh `submit` with a new correlation) means our `(owner, correlation)` no longer matches
        // the latest expectation. Skip the syscall *and* the response — the engine has structurally
        // closed the per-owner probe channel on cancel-emit, so a missing response is harmless.
        let still_wanted = lock_expected(expected).get(&owner).copied() == Some(correlation);
        if !still_wanted {
            tracing::debug!(%owner, %correlation, "probe cancelled before dispatch");
            continue;
        }

        let outcome =
            std::panic::catch_unwind(AssertUnwindSafe(|| probe(&req))).unwrap_or_else(|_| {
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
            let mut e = lock_expected(expected);
            if e.get(&owner).copied() == Some(correlation) {
                e.remove(&owner);
            }
        }

        let response = ProbeResponse { owner, correlation, outcome };
        if out.send(response).is_err() {
            tracing::debug!("prober response sink disconnected; worker exiting");
            return;
        }
    }
    // `Err(Disconnected)`: queue sender dropped (clean shutdown).
}

#[cfg(test)]
mod tests {
    //! The tests drive `run_worker` directly with synchronous crossbeam channels and a custom probe
    //! closure: that's how cancellation, panic recovery, and post-run cleanup get deterministic
    //! coverage without relying on multi-thread scheduling.

    use super::{ExpectedMap, WorkerProber, lock_expected, run_probe, run_worker};
    use crate::{Prober, ProberResponseSender, SendError};
    use compact_str::CompactString;
    use crossbeam::channel::{Receiver, Sender, unbounded};
    use specter_core::testkit::fresh_profile_ids;
    use specter_core::{
        EntryKind, Input, ProbeCorrelation, ProbeFailure, ProbeOutcome, ProbeRequest,
        ProbeResponse, ProfileId, ProofObligation, ScanConfig, SubtreeScan,
    };
    use std::collections::BTreeMap;
    use std::num::NonZeroUsize;
    use std::path::Path;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tempfile::TempDir;

    const fn nz(n: usize) -> NonZeroUsize {
        NonZeroUsize::new(n).expect("non-zero literal in test fixture")
    }

    fn fresh_expected() -> ExpectedMap {
        Arc::new(Mutex::new(BTreeMap::new()))
    }

    fn seed(map: &ExpectedMap, p: ProfileId, c: u64) {
        map.lock().unwrap().insert(p, ProbeCorrelation::from(c));
    }

    /// Test-side [`ProberResponseSender`] — wraps a single `Sender<Input>` clone and forwards each
    /// `ProbeResponse` wrapped in `Input::ProbeResponse(_)`, mirroring the bin's
    /// `DriverProberSender`. Sender refcount is identical to production: one clone per sink, no
    /// per-worker fan-out.
    struct TestProberSink {
        tx: Sender<Input>,
    }

    impl ProberResponseSender for TestProberSink {
        fn send(&self, response: ProbeResponse) -> Result<(), SendError> {
            self.tx.send(Input::ProbeResponse(response)).map_err(|_| SendError::Disconnected)
        }
    }

    // ---------------------------------------------------------------- helpers

    fn req_anchor(profile: ProfileId, correlation: u64) -> ProbeRequest {
        ProbeRequest::AnchorFile {
            owner: profile,
            correlation: ProbeCorrelation::from(correlation),
            target_path: Arc::from(Path::new("/dev/null")),
        }
    }

    // ---------------------------------------------------------------- run_probe dispatch
    //
    // `run_probe` is the variant-dispatch glue between `WorkerProber` and the three walker entry
    // points. The cases below pin that each variant reaches the right walker.

    #[test]
    fn run_probe_dispatches_anchor_file_to_probe_anchor_file() {
        let pids = fresh_profile_ids(1);
        let p = pids[0];
        let tmp = TempDir::new().unwrap();
        let file_path = tmp.path().join("foo.c");
        std::fs::write(&file_path, b"hi").unwrap();

        let leaf_req = ProbeRequest::AnchorFile {
            owner: p,
            correlation: ProbeCorrelation::from(1),
            target_path: Arc::from(file_path.as_path()),
        };
        assert!(matches!(run_probe(&leaf_req), ProbeOutcome::AnchorOk(_)));

        // AnchorFile against a directory: kind mismatch ⇒ Vanished.
        let dir_req = ProbeRequest::AnchorFile {
            owner: p,
            correlation: ProbeCorrelation::from(2),
            target_path: Arc::from(tmp.path()),
        };
        assert!(matches!(run_probe(&dir_req), ProbeOutcome::Vanished));
    }

    #[test]
    fn run_probe_dispatches_descent_to_probe_descent() {
        let pids = fresh_profile_ids(1);
        let p = pids[0];
        let tmp = TempDir::new().unwrap();
        std::fs::write(tmp.path().join("alpha"), b"x").unwrap();

        let req = ProbeRequest::Descent {
            owner: p,
            correlation: ProbeCorrelation::from(1),
            target_path: Arc::from(tmp.path()),
            segment: CompactString::new("alpha"),
        };
        assert!(
            matches!(
                run_probe(&req),
                ProbeOutcome::SegmentObserved { kind: Some(EntryKind::File) }
            ),
            "the wire's named segment reaches probe_descent and is observed present",
        );
    }

    // ---------------------------------------------------------------- run_worker

    /// Drive a synchronous run of `run_worker` until `rx` disconnects; returns every `ProbeResponse`
    /// shipped through the sink. The helper moves `out_tx` into a [`TestProberSink`] that survives
    /// `run_worker`, then explicitly drops the sink before draining `out_rx` so the receive loop
    /// terminates on `Disconnected` rather than blocking on a still-live sender.
    fn drain_worker_with<F>(
        rx: &Receiver<ProbeRequest>, out_tx: Sender<Input>, out_rx: &Receiver<Input>,
        expected: &ExpectedMap, probe: F,
    ) -> Vec<ProbeResponse>
    where
        F: Fn(&ProbeRequest) -> ProbeOutcome,
    {
        let sink = TestProberSink { tx: out_tx };
        run_worker(rx, &sink, expected, probe);
        drop(sink);
        let mut responses = Vec::new();
        while let Ok(input) = out_rx.recv() {
            if let Input::ProbeResponse(r) = input {
                responses.push(r);
            }
        }
        responses
    }

    #[test]
    fn run_worker_skips_when_correlation_does_not_match() {
        let pids = fresh_profile_ids(1);
        let p = pids[0];

        let (in_tx, in_rx) = unbounded::<ProbeRequest>();
        let (out_tx, out_rx) = unbounded::<Input>();
        let expected = fresh_expected();

        // Pre-seed expected with a different correlation than the request carries — simulates "cancel
        // ran between submit and dequeue".
        seed(&expected, p, 99);

        in_tx.send(req_anchor(p, 1)).unwrap();
        drop(in_tx);

        let probe_calls = Arc::new(AtomicUsize::new(0));
        let probe_calls_clone = Arc::clone(&probe_calls);
        let responses = drain_worker_with(&in_rx, out_tx, &out_rx, &expected, move |_req| {
            probe_calls_clone.fetch_add(1, Ordering::SeqCst);
            ProbeOutcome::Vanished
        });

        assert_eq!(probe_calls.load(Ordering::SeqCst), 0, "probe must be skipped");
        assert!(responses.is_empty(), "no response on pre-run cancel");
    }

    #[test]
    fn run_worker_runs_when_correlation_matches() {
        let pids = fresh_profile_ids(1);
        let p = pids[0];

        let (in_tx, in_rx) = unbounded::<ProbeRequest>();
        let (out_tx, out_rx) = unbounded::<Input>();
        let expected = fresh_expected();

        seed(&expected, p, 7);
        in_tx.send(req_anchor(p, 7)).unwrap();
        drop(in_tx);

        let responses =
            drain_worker_with(&in_rx, out_tx, &out_rx, &expected, |_| ProbeOutcome::Vanished);
        assert_eq!(responses.len(), 1);
        assert_eq!(responses[0].owner, p);
        assert_eq!(responses[0].correlation, ProbeCorrelation::from(7));
        assert!(matches!(responses[0].outcome, ProbeOutcome::Vanished));
    }

    #[test]
    fn run_worker_panic_in_probe_emits_failed_eio() {
        let pids = fresh_profile_ids(1);
        let p = pids[0];

        let (in_tx, in_rx) = unbounded::<ProbeRequest>();
        let (out_tx, out_rx) = unbounded::<Input>();
        let expected = fresh_expected();
        seed(&expected, p, 1);

        in_tx.send(req_anchor(p, 1)).unwrap();
        drop(in_tx);

        let responses = drain_worker_with(&in_rx, out_tx, &out_rx, &expected, |_| {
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
        let pids = fresh_profile_ids(2);

        let (in_tx, in_rx) = unbounded::<ProbeRequest>();
        let (out_tx, out_rx) = unbounded::<Input>();
        let expected = fresh_expected();
        seed(&expected, pids[0], 1);
        seed(&expected, pids[1], 2);

        in_tx.send(req_anchor(pids[0], 1)).unwrap();
        in_tx.send(req_anchor(pids[1], 2)).unwrap();
        drop(in_tx);

        let panic_for = pids[0];
        let responses = drain_worker_with(&in_rx, out_tx, &out_rx, &expected, move |req| {
            assert!(req.owner() != panic_for, "simulated panic on first request");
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
        let pids = fresh_profile_ids(1);
        let p = pids[0];

        let (in_tx, in_rx) = unbounded::<ProbeRequest>();
        let (out_tx, out_rx) = unbounded::<Input>();
        let expected = fresh_expected();
        seed(&expected, p, 5);

        in_tx.send(req_anchor(p, 5)).unwrap();
        drop(in_tx);

        let inner = Arc::clone(&expected);
        let responses =
            drain_worker_with(&in_rx, out_tx, &out_rx, &expected, |_| ProbeOutcome::Vanished);
        assert_eq!(responses.len(), 1);
        // Cleanup removed the entry.
        assert_eq!(inner.lock().unwrap().len(), 0);
    }

    #[test]
    fn run_worker_post_run_cleanup_preserves_resubmit() {
        let pids = fresh_profile_ids(1);
        let p = pids[0];

        let (in_tx, in_rx) = unbounded::<ProbeRequest>();
        let (out_tx, out_rx) = unbounded::<Input>();
        let expected = fresh_expected();
        seed(&expected, p, 1);

        in_tx.send(req_anchor(p, 1)).unwrap();
        drop(in_tx);

        let inner = Arc::clone(&expected);
        let inner_for_probe = Arc::clone(&inner);
        // Inside the probe, simulate a fresh `submit(c2)` that overwrites the expectation. Post-run
        // cleanup must NOT clobber c2.
        let responses = drain_worker_with(&in_rx, out_tx, &out_rx, &expected, move |_req| {
            inner_for_probe.lock().unwrap().insert(p, ProbeCorrelation::from(2));
            ProbeOutcome::Vanished
        });
        assert_eq!(responses.len(), 1);
        assert_eq!(inner.lock().unwrap().get(&p).copied(), Some(ProbeCorrelation::from(2)));
    }

    // ---------------------------------------------------------------- run_worker sink disconnect
    //
    // The `out.send` failure path is a single branch — log at `debug!` and unwind the worker loop.
    // The bin owns whatever shutdown-cause logging the operator needs (signal, panic, IPC error) at
    // the appropriate severity, on its own thread; the prober's exit is a structural consequence,
    // not a place that decides severity.

    #[test]
    fn run_worker_exits_cleanly_when_sink_disconnects() {
        let pids = fresh_profile_ids(1);
        let p = pids[0];
        let (in_tx, in_rx) = unbounded::<ProbeRequest>();
        let (out_tx, out_rx) = unbounded::<Input>();
        let expected = fresh_expected();
        seed(&expected, p, 1);

        in_tx.send(req_anchor(p, 1)).unwrap();
        drop(in_tx);
        // Close the receiver before the worker tries to ship its response.
        drop(out_rx);

        let sink = TestProberSink { tx: out_tx };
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
        let pid = fresh_profile_ids(1)[0];
        {
            let mut guard = lock_expected(&map);
            guard.insert(pid, ProbeCorrelation::from(42));
        }

        // A second call observes the post-poison write — the map is structurally consistent across
        // the recovery boundary. Lift the value out so the guard drops at end-of-statement.
        let recovered = lock_expected(&map).get(&pid).copied();
        assert_eq!(recovered, Some(ProbeCorrelation::from(42)));
    }

    // ---------------------------------------------------------------- WorkerProber

    /// One-call wrapper that builds the production-shaped sink the `WorkerProber` constructor
    /// expects. Sibling tests instantiate it inline (the bin's `DriverProberSender` is the structural
    /// twin), so keeping the helper local to the test module avoids a testkit-feature dependency
    /// for one type.
    fn sink(tx: Sender<Input>) -> Arc<dyn ProberResponseSender> {
        Arc::new(TestProberSink { tx })
    }

    #[test]
    fn worker_prober_submit_records_expectation_and_runs_probe() {
        let pids = fresh_profile_ids(1);
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("file.c");
        std::fs::write(&path, b"x").unwrap();

        let (out_tx, out_rx) = unbounded::<Input>();
        let mut prober = WorkerProber::new(sink(out_tx), nz(1)).unwrap();

        let request = ProbeRequest::AnchorFile {
            owner: pids[0],
            correlation: ProbeCorrelation::from(42),
            target_path: Arc::from(path.as_path()),
        };
        prober.submit(request);

        let resp =
            match out_rx.recv_timeout(Duration::from_secs(2)).expect("response within timeout") {
                Input::ProbeResponse(r) => r,
                other => panic!("unexpected: {other:?}"),
            };
        assert_eq!(resp.owner, pids[0]);
        assert_eq!(resp.correlation, ProbeCorrelation::from(42));
        assert!(matches!(resp.outcome, ProbeOutcome::AnchorOk(_)));

        // Cleanup ran.
        assert_eq!(prober.expected_len(), 0);

        let _ = prober.shutdown();
    }

    #[test]
    fn worker_prober_cancel_removes_expectation() {
        let pids = fresh_profile_ids(1);
        let (out_tx, _out_rx) = unbounded::<Input>();
        let mut prober = WorkerProber::new(sink(out_tx), nz(1)).unwrap();

        // Cancel without submit is a no-op — verify no panic.
        prober.cancel(pids[0]);
        assert_eq!(prober.expected_len(), 0);

        let _ = prober.shutdown();
    }

    #[test]
    fn worker_prober_shutdown_returns_indexed_join_results() {
        let (out_tx, _out_rx) = unbounded::<Input>();
        let mut prober = WorkerProber::new(sink(out_tx), nz(4)).expect("spawn 4 workers");
        let results = prober.shutdown();
        assert_eq!(results.len(), 4);
        let indices: Vec<usize> = results.iter().map(|(i, _)| *i).collect();
        assert_eq!(
            indices,
            vec![0, 1, 2, 3],
            "shutdown must hand back workers in spawn order so each index \
             lines up with its `sp-prober-N` thread name",
        );
        for (i, r) in results {
            r.unwrap_or_else(|_| panic!("worker {i} panicked during clean shutdown"));
        }
    }

    #[test]
    fn worker_prober_resubmit_after_cancel_runs() {
        let pids = fresh_profile_ids(1);
        let p = pids[0];
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("file.c");
        std::fs::write(&path, b"x").unwrap();

        let (out_tx, out_rx) = unbounded::<Input>();
        let mut prober = WorkerProber::new(sink(out_tx), nz(1)).unwrap();

        // Submit c1, cancel, submit c2. Expect: c1 either runs or skips (race), c2 runs
        // deterministically (its expectation is fresh and won't be cleared by anything before the
        // worker pops it).
        let mk_req = |c: u64| ProbeRequest::AnchorFile {
            owner: p,
            correlation: ProbeCorrelation::from(c),
            target_path: Arc::from(path.as_path()),
        };
        prober.submit(mk_req(1));
        prober.cancel(p);
        prober.submit(mk_req(2));

        let mut got_c2 = false;
        let mut total = 0;
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while std::time::Instant::now() < deadline && !got_c2 {
            if let Ok(Input::ProbeResponse(r)) = out_rx.recv_timeout(Duration::from_millis(200)) {
                total += 1;
                if r.correlation == ProbeCorrelation::from(2) {
                    got_c2 = true;
                }
            }
        }
        assert!(got_c2, "expected c2's response (got {total} total)");

        let _ = prober.shutdown();
    }

    #[test]
    fn worker_prober_concurrent_submit_is_safe() {
        let (out_tx, out_rx) = unbounded::<Input>();
        let prober = Arc::new(WorkerProber::new(sink(out_tx), nz(2)).unwrap());
        let tmp = Arc::new(TempDir::new().unwrap());
        let path = tmp.path().join("f.c");
        std::fs::write(&path, b"x").unwrap();

        // Three sender threads × 5 submits each = 15 total. Allocate the ProfileIds up front from a
        // single SlotMap so each request hits a distinct expectation slot — fresh per-thread SlotMaps
        // would hand out colliding keys (each starts from `(0, 1)`).
        let pids = fresh_profile_ids(15);
        let pid_chunks: Vec<Vec<ProfileId>> = pids.chunks(5).map(<[ProfileId]>::to_vec).collect();

        let mut senders = Vec::new();
        let counter = Arc::new(Mutex::new(0u64));
        for chunk in pid_chunks {
            let prober = Arc::clone(&prober);
            let path = path.clone();
            let counter = Arc::clone(&counter);
            senders.push(std::thread::spawn(move || {
                for p in chunk {
                    let c = {
                        let mut g = counter.lock().unwrap();
                        *g += 1;
                        *g
                    };
                    prober.submit(ProbeRequest::AnchorFile {
                        owner: p,
                        correlation: ProbeCorrelation::from(c),
                        target_path: Arc::from(path.as_path()),
                    });
                }
            }));
        }
        for t in senders {
            t.join().unwrap();
        }

        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        let mut received = 0;
        while std::time::Instant::now() < deadline && received < 15 {
            if let Ok(Input::ProbeResponse(_)) = out_rx.recv_timeout(Duration::from_millis(200)) {
                received += 1;
            }
        }
        assert_eq!(received, 15, "all submits delivered");
        let mut prober = Arc::try_unwrap(prober).expect("only one strong ref");
        let _ = prober.shutdown();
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
        let tmp = TempDir::new().unwrap();
        let mut path = tmp.path().to_path_buf();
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

        let (out_tx, out_rx) = unbounded::<Input>();
        let mut prober = WorkerProber::new(sink(out_tx), nz(1)).unwrap();
        let p = fresh_profile_ids(1)[0];
        let root: Arc<Path> = Arc::from(tmp.path());
        prober.submit(ProbeRequest::Subtree {
            owner: p,
            correlation: ProbeCorrelation::from(1),
            target_path: Arc::clone(&root),
            anchor_path: root,
            scan_config: Arc::new(ScanConfig::from(SubtreeScan::builder().build())),
            captured_with: 0,
            prior: None,
            obligation: ProofObligation::WholeSubtree,
        });

        let recv_result = out_rx.recv_timeout(Duration::from_secs(20));
        let _ = prober.shutdown();
        // Tear the deep chain down bottom-up (iteratively) so neither TempDir's drop nor std's
        // recursive remove_dir_all recurses PATH_MAX levels on this modest test-thread stack.
        while path.as_path() != tmp.path() {
            let _ = std::fs::remove_dir(&path);
            if !path.pop() {
                break;
            }
        }

        let resp = match recv_result {
            Ok(Input::ProbeResponse(r)) => r,
            Ok(other) => panic!("unexpected input: {other:?}"),
            Err(e) => panic!(
                "deep-tree probe did not complete ({e:?}); a worker stack overflow \
                 aborts the whole process, so reaching this means the walk is wedged \
                 rather than overflowed",
            ),
        };
        assert!(
            matches!(resp.outcome, ProbeOutcome::SubtreeProven { .. }),
            "deep recursive walk completes on the 32 MiB worker stack; got {:?}",
            resp.outcome,
        );
    }
}
