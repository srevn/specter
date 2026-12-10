//! Downstream dispatch — the terminal-consumer drain of a [`StepOutput`]: each diagnostic logged as
//! the line `tail` prints, and sent to operator-IPC subscribers.
//!
//! [`EngineDriver::forward`] ships every [`StepOutput`] onward: `watch_ops` → [`answer_watch_ops`]
//! (inline against the owned watcher, each refusal stepped at once and its output taken in);
//! `probe_ops` → `prober.submit` / `cancel`; `effects` → `actuator_io.effects_tx`; `diagnostics` →
//! one [`WireDiagnostic`] each, which [`log`] writes at its level and
//! [`crate::driver::Hub::dispatch_to_subscribers`] sends to live IPC subscribers.
//!
//! **No `shutdown_engine_rx` arm.** Signals dispatch inline on the reactor thread via
//! [`super::EngineDriver::dispatch_signal`], and a send on the effects channel, which has no bound,
//! never blocks the reactor mid-tick. Per-channel disconnect policy is explicit at the call site;
//! the rationale lives on the method.

use super::EngineDriver;
use super::ipc::conns::DiagnosticSub;
use crate::ipc::wire::{WireDiagnostic, WireLevel, WireLine, WireTime};
use specter_core::{Diagnostic, Input, ProbeOp, StepOutput, WatchOp, WatchOutcome, WatchResponse};
use specter_engine::Engine;
use specter_sensor::FsWatcher;
use std::mem;
use std::ops::ControlFlow;
use std::time::{Instant, SystemTime};

impl<W: FsWatcher> EngineDriver<W> {
    /// Step `input` at `now`, and forward what it emits at the same instant.
    pub(super) fn step(&mut self, input: Input, now: Instant) -> ControlFlow<()> {
        let out = self.engine.step(input, now);
        self.forward(out, now)
    }

    /// Push a [`StepOutput`], emitted at `now`, to its downstream consumers.
    ///
    /// **`watch_ops` are answered first, at `now`** ([`answer_watch_ops`]), against the watcher the
    /// driver thread owns — no channel between them. No later input is stepped by an engine that
    /// holds a watch the sensor refused, and what leaves below carries the refusals' outputs: a walk
    /// emitted beside a refused watch never leaves, its refusal's cancel in its place.
    ///
    /// **Every Effect reaches `effects_tx`, in the step's order.** The channel has no bound
    /// ([`crate::actuator::ActuatorIO::pair`]), so a send never blocks and never drops; its one
    /// error, `Disconnected`, is terminal (the actuator thread is gone — no recovery possible).
    ///
    /// **Probe ops dispatch directly.** [`StepOutput::into_parts`] yields an owner-keyed map (at
    /// most one op per owner by construction), the producer-side image of the prober's own `expected`
    /// map. So the prober's non-commuting `submit` / `cancel` never see a superseded same-owner pair:
    /// the shape collapses it before the wire. Probe *correctness* is the engine's — a stale or
    /// superseded response folds to `StaleProbeResponse` at its response gate, never this drain's.
    ///
    /// **Diagnostic fan-out lives on [`Self::forward_diagnostics`].** The wall-clock + per-subscriber
    /// byte-identical `at` contract is documented there; the call site below is one line so the
    /// terminal-drain ordering above is unobstructed by it.
    pub(super) fn forward(&mut self, mut out: StepOutput, now: Instant) -> ControlFlow<()> {
        answer_watch_ops(&mut self.engine, self.reactor.watcher_mut(), &mut out, now);
        // Terminal-consumer drain: `out` is already resealed (every `StepOutput`-returning entry
        // point sorts before returning), so a single by-value destructure preserves the sort and
        // the dispatch order below without one clone per Effect.
        let (_, probe_ops, effects, diagnostics) = out.into_parts();

        for op in probe_ops.into_values() {
            match op {
                ProbeOp::Probe { request } => self.prober.submit(request),
                ProbeOp::Cancel { owner } => self.prober.cancel(owner),
            }
        }

        for effect in effects {
            if self.actuator_io.effects_tx.send(effect).is_err() {
                tracing::error!("actuator disconnected; shutting down");
                return ControlFlow::Break(());
            }
        }

        self.forward_diagnostics(&diagnostics);

        ControlFlow::Continue(())
    }

    /// Log each [`Diagnostic`] as the line `tail` prints, and send that line to live IPC subscribers
    /// through [`crate::driver::Hub::dispatch_to_subscribers`].
    ///
    /// **One projection a diagnostic.** The log and the stream read one [`WireDiagnostic`]: the log
    /// formats it only where it takes the line's level, the stream serializes it once for every
    /// subscriber.
    ///
    /// **One time a call.** The wall clock is read and rendered once: every line of one engine
    /// emission carries the same `at`, a clone of one `Arc<str>`, whatever each subscriber's delivery
    /// cadence. A slow client cannot rewrite history; a fast client cannot observe a slower client's
    /// `at`.
    ///
    /// **Empty-slice short-circuit.** Most ticks emit zero diagnostics; the early return keeps the
    /// [`SystemTime::now`] syscall and the time's rendering off the common path.
    ///
    /// **Subscriber-empty short-circuit.** When no operator is subscribed
    /// ([`crate::driver::Hub::has_any_subscriber`] → `false`), the stream has no time: the clock is
    /// not read, and no line is built, nor [`diagnostic_sub`] asked, nor `dispatch_to_subscribers`
    /// called. For a `StepOutput` carrying N diagnostics on a quiet daemon this collapses to N
    /// projections and tracing emits plus one conn-map walk, rather than N times the same walk inside
    /// the dispatch path's defensive inner gate.
    fn forward_diagnostics(&mut self, diagnostics: &[Diagnostic]) {
        if diagnostics.is_empty() {
            return;
        }
        let stream_at = self.ipc.has_any_subscriber().then(|| WireTime::from(SystemTime::now()));
        for diagnostic in diagnostics {
            let wire = WireDiagnostic::from(diagnostic);
            log(&wire);
            if let Some(at) = &stream_at {
                self.ipc.dispatch_to_subscribers(
                    &WireLine::new(at.clone(), wire),
                    diagnostic_sub(diagnostic),
                );
            }
        }
    }
}

/// Apply `out`'s watch ops to `watcher`, and step each answer at `now`, until no op is left: an
/// answer's output is taken into `out` (`StepOutput`'s [`Extend`]), and its watch ops are the next
/// round's.
///
/// A round applies its whole batch before it steps an answer: an answer's step may let go of what a
/// later op of its batch asked for, and its op for that slot must land after the batch's.
///
/// It ends. An answer's step asks for a watch in two ways only. It lets a claim go — an anchor's
/// loss, a refusal's purge, a descent's rewind from a slot — and removes one of the contributions
/// that exist; or a descent arrives at a slot — at an anchor's loss, which comes to a Profile once,
/// since nothing in the loop anchors one; at a rewind, a segment toward `/`, which nothing in the
/// loop undoes; or at a park's end, which an answer at the park's parent or anchor slot brings —
/// once to a park from before the loop, and to one the loop made only after the loss or rewind that
/// made it. No step commits a view or fires. So the rounds are bounded by what each Profile can
/// climb, and the loop asserts, in debug builds, a bound only a spin reaches: a climb from every
/// slot, for every Profile, and back.
pub(crate) fn answer_watch_ops<W: FsWatcher>(
    engine: &mut Engine, watcher: &mut W, out: &mut StepOutput, now: Instant,
) {
    let bound = 2 * (engine.tree().len() + 1) * (engine.profiles().len() + 1);
    let mut rounds = 0;
    while !out.watch_ops.is_empty() {
        rounds += 1;
        debug_assert!(rounds <= bound, "the answers' steps keep asking: {rounds} rounds");
        let answers: Vec<WatchResponse> =
            mem::take(&mut out.watch_ops).into_iter().filter_map(|op| apply(watcher, op)).collect();
        out.extend(
            answers.into_iter().map(|answer| engine.step(Input::WatchResponse(answer), now)),
        );
    }
}

/// Apply `op` to `watcher`: the answer to step, where it asks for a watch.
fn apply<W: FsWatcher>(watcher: &mut W, op: WatchOp) -> Option<WatchResponse> {
    match op {
        WatchOp::Watch { resource, path, events, asker } => {
            let outcome = watcher.watch(resource, &path, events);
            if outcome == WatchOutcome::Vanished {
                tracing::debug!(
                    %resource,
                    ?path,
                    "watch found nothing at its name, or another object since"
                );
            }
            Some(WatchResponse { resource, asker, outcome })
        }
        WatchOp::Unwatch { resource } => {
            watcher.unwatch(resource);
            None
        }
    }
}

/// Log `wire` as the line `tail` prints, at its level. `tracing` fixes a callsite's level at compile
/// time, so each level is an arm; the line is formatted where the log takes it, and never else.
fn log(wire: &WireDiagnostic) {
    match wire.level() {
        WireLevel::Error => tracing::error!("{wire}"),
        WireLevel::Warn => tracing::warn!("{wire}"),
        WireLevel::Info => tracing::info!("{wire}"),
        WireLevel::Debug => tracing::debug!("{wire}"),
        WireLevel::Trace => tracing::trace!("{wire}"),
    }
}

/// What a [`Diagnostic`] is about, as a filtered stream reads it ([`DiagnosticSub`]): the `about`
/// [`super::Hub::dispatch_to_subscribers`] takes, projected here so the hub never names
/// [`Diagnostic`] internals. A Profile-keyed line (`ProfileReaped`, `ReapPendingCancelled`, …) is
/// about no Sub and reaches unfiltered subscribers only.
///
/// Total over the [`Diagnostic`] enum — a new core variant is a compile error here (the exhaustive
/// `match` is the structural wall, same discipline as [`crate::ipc::wire::WireDiagnostic::from`]).
/// The verbose `None`-arm enumeration is deliberate: a future variant carrying a Sub that this
/// function silently projects to `None` would be a `wait` bug; the exhaustive `match` forces the
/// author to pick a side at the point of variant introduction.
pub(super) const fn diagnostic_sub(diagnostic: &Diagnostic) -> Option<DiagnosticSub> {
    use Diagnostic as D;
    match diagnostic {
        D::SubAttached { sub, .. }
        | D::SubFired { sub, .. }
        | D::RunFailed { sub, .. }
        | D::SubDetached { sub, .. }
        | D::SubRebound { sub }
        | D::EffectCompleteUnawaited { sub, .. } => {
            Some(DiagnosticSub { sub: sub.id, minted_by: sub.minted_by })
        }

        // A Sub the engine no longer holds names no template.
        D::DetachUnknownSub { sub }
        | D::RebindUnknownSub { sub }
        | D::EffectCompleteForUnknownSub { sub, .. } => {
            Some(DiagnosticSub { sub: *sub, minted_by: None })
        }

        // A reap is about the match, and so the template that minted it.
        D::DiscoverySubReaped { template, sub, .. } => {
            Some(DiagnosticSub { sub: *sub, minted_by: Some(*template) })
        }

        // A pass's lines are about the template that runs it.
        D::DiscoveryMinted { template, .. }
        | D::DiscoveryUnsupportedAnchorKind { template, .. }
        | D::DiscoveryFanoutThreshold { template, .. }
        | D::DiscoveryDenied { template, .. } => {
            Some(DiagnosticSub { sub: *template, minted_by: None })
        }

        D::StaleProbeResponse { .. }
        | D::StaleTimer { .. }
        | D::ConfigDiffUnknownSub { .. }
        | D::ConfigDiffRebindFallbackAttach { .. }
        | D::ProbeVanished { .. }
        | D::ProbeFailed { .. }
        | D::EventClassDropped { .. }
        | D::EventOutsideProofObject { .. }
        | D::EventOnUnwatchedResource { .. }
        | D::EventNoConsumer { .. }
        | D::WatchOpRejected { .. }
        | D::BoundNotAsRead { .. }
        | D::PendingPathProbeVanished { .. }
        | D::PendingPathProbeFailed { .. }
        | D::PendingPathAwaitingSegment { .. }
        | D::PendingPathUnwatchable { .. }
        | D::PendingPathRetriesExhausted { .. }
        | D::PendingPathMaterialized { .. }
        | D::ReapPendingCancelled { .. }
        | D::ProfileReaped { .. }
        | D::ProfileParked { .. }
        | D::ProfileClaimPurged { .. }
        | D::AttachPathInvalid { .. }
        | D::AttachResourceStale { .. }
        | D::AnchorKindMismatch { .. }
        | D::SpliceCrossedUncovered { .. }
        | D::EventAbsorbedByRun { .. }
        | D::QuiescenceCeilingUnreadable { .. }
        | D::QuiescenceUnreadable { .. }
        | D::SensorOverflow
        | D::QuiescenceAbsorbed { .. }
        | D::AbsorbArmed { .. }
        | D::InvalidBurstTransition { .. }
        | D::WalkerContractViolated { .. } => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{answer_watch_ops, diagnostic_sub, log};
    use crate::driver::ipc::conns::DiagnosticSub;
    use crate::ipc::wire::WireDiagnostic;
    use crate::testkit::diagnostic_lines;
    use compact_str::CompactString;
    use specter_core::testkit::key;
    use specter_core::{
        CorrelationId, DetachReason, Diagnostic, EffectOutcome, Failures, LossyPath,
        ProbeCorrelation, StateLabel, SubAttachAnchor, SubRef, SubtreeScan, Termination,
        WatchOutcome,
    };
    use specter_engine::Engine;
    use specter_engine::testkit::{MAX_SETTLE, NO_EVENTS, attach_returning, pre_place_dir};
    use specter_sensor::testkit::MockFsWatcher;
    use std::fmt::Debug;
    use std::num::NonZeroU32;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};
    use std::time::Instant;
    use tracing::field::{Field, Visit};
    use tracing::{Event, Level, Metadata, Subscriber, span};

    /// Every event the log takes: its level and its message.
    #[derive(Clone, Default)]
    struct Logged(Arc<Mutex<Vec<(Level, String)>>>);

    /// An event's message, as the log's formatter writes it.
    struct Message(String);

    impl Visit for Message {
        fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
            if field.name() == "message" {
                self.0 = format!("{value:?}");
            }
        }
    }

    impl Subscriber for Logged {
        fn enabled(&self, _: &Metadata<'_>) -> bool {
            true
        }

        fn event(&self, event: &Event<'_>) {
            let mut message = Message(String::new());
            event.record(&mut message);
            self.0.lock().expect("one test thread").push((*event.metadata().level(), message.0));
        }

        // No span is kept: each is the one id, and nothing reads it.
        fn new_span(&self, _: &span::Attributes<'_>) -> span::Id {
            span::Id::from_u64(1)
        }
        fn record(&self, _: &span::Id, _: &span::Record<'_>) {}
        fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}
        fn enter(&self, _: &span::Id) {}
        fn exit(&self, _: &span::Id) {}
    }

    /// The log takes each line at its level, its message the line's tag and fields as `tail` prints
    /// them after its time and level.
    #[test]
    fn the_log_takes_each_line_at_its_level() {
        let logged = Logged::default();
        let lines = diagnostic_lines();
        tracing::subscriber::with_default(logged.clone(), || {
            for (diagnostic, _, _) in &lines {
                log(&WireDiagnostic::from(diagnostic));
            }
        });
        let expected: Vec<(Level, String)> = lines
            .iter()
            .map(|(_, line, fields)| {
                let level = line["level"].as_str().and_then(|l| l.parse().ok());
                let tag = line["diag"].as_str().expect("a line names its tag");
                let separator = if fields.is_empty() { "" } else { "  " };
                (level.expect("a line's level is tracing's"), format!("{tag}{separator}{fields}"))
            })
            .collect();
        assert_eq!(*logged.0.lock().expect("one test thread"), expected);
    }

    /// Every watch op finds nothing at its name. A descent rewinds a segment toward `/` at each
    /// answer, and at `/`, which has no parent, it parks — once: the park is no carrier of the
    /// departure that made it, so the loop ends with answers to spare.
    #[test]
    fn the_answer_loop_ends_where_no_watch_finds_anything() {
        let mut engine = Engine::new();
        let now = Instant::now();
        let _ = pre_place_dir(&mut engine, &["x", "y"]);
        let (_, profile, mut out) = attach_returning(
            &mut engine,
            "a",
            SubAttachAnchor::Path(PathBuf::from("/x/y/a")),
            SubtreeScan::builder().build(),
            NO_EVENTS,
            MAX_SETTLE,
            now,
        );
        let mut watcher = MockFsWatcher::new();
        for _ in 0..16 {
            watcher.answer_next_watch(WatchOutcome::Vanished);
        }

        answer_watch_ops(&mut engine, &mut watcher, &mut out, now);

        let state = engine.profiles().get(profile).expect("the watch's Profile").state().label();
        assert_eq!(state, StateLabel::Parked);
        assert_eq!(watcher.answers.len(), 13, "y, x and `/` each found empty, once");
        let _ = engine.cancel_all_probes();
    }

    /// Every per-Sub [`Diagnostic`] variant projects to its Sub, a line about a Sub the engine holds
    /// with the template that minted it, a reap with both the match and its template, and a pass's
    /// line to its template. A regression here is a `wait <name>` bug.
    #[test]
    fn diagnostic_sub_pairs_each_line_with_its_template() {
        let (sub, template, profile) = (key(1), key(2), key(0xAA));
        let about = |sub, minted_by| Some(DiagnosticSub { sub, minted_by });
        let held = SubRef {
            id: sub,
            name: CompactString::const_new("t@/srv/a"),
            minted_by: Some(template),
        };
        for line in [
            Diagnostic::SubAttached { sub: held.clone(), profile },
            Diagnostic::SubFired {
                sub: held.clone(),
                profile,
                count: NonZeroU32::MIN,
                forced: None,
            },
            Diagnostic::RunFailed {
                sub: held.clone(),
                profile,
                commands: NonZeroU32::MIN,
                failures: Failures { count: NonZeroU32::MIN, last: Termination::Exit { code: 1 } },
            },
            Diagnostic::SubDetached {
                sub: held.clone(),
                profile,
                reason: DetachReason::TemplateDetached,
            },
            Diagnostic::SubRebound { sub: held.clone() },
            Diagnostic::EffectCompleteUnawaited {
                sub: held,
                profile,
                correlation: CorrelationId::default(),
                outcome: EffectOutcome::Ok,
            },
        ] {
            assert_eq!(diagnostic_sub(&line), about(sub, Some(template)), "{line:?}");
        }
        // A Sub the engine no longer holds names no template.
        for gone in [
            Diagnostic::DetachUnknownSub { sub },
            Diagnostic::RebindUnknownSub { sub },
            Diagnostic::EffectCompleteForUnknownSub {
                sub,
                correlation: CorrelationId::default(),
                outcome: EffectOutcome::Ok,
            },
        ] {
            assert_eq!(diagnostic_sub(&gone), about(sub, None), "{gone:?}");
        }
        let path = LossyPath::from(Path::new("/srv/a"));
        assert_eq!(
            diagnostic_sub(&Diagnostic::DiscoverySubReaped { template, sub, path: path.clone() }),
            about(sub, Some(template)),
        );
        assert_eq!(
            diagnostic_sub(&Diagnostic::DiscoveryDenied { template, path }),
            about(template, None)
        );
    }

    /// Profile-keyed and metadata-only variants project to `None` — they reach unfiltered
    /// subscribers, never filtered ones. Catches a future variant that carries a [`SubId`] but lands
    /// in the wrong arm.
    #[test]
    fn diagnostic_sub_profile_keyed_returns_none() {
        let profile = key(0xAA);
        assert_eq!(
            diagnostic_sub(&Diagnostic::ProfileReaped {
                profile,
                via: specter_core::ReapTrigger::Immediate,
            }),
            None
        );
        assert_eq!(diagnostic_sub(&Diagnostic::ReapPendingCancelled { profile }), None);
        assert_eq!(diagnostic_sub(&Diagnostic::ProbeVanished { profile }), None);
        assert_eq!(
            diagnostic_sub(&Diagnostic::StaleProbeResponse {
                owner: profile,
                correlation: ProbeCorrelation::from(7),
            }),
            None
        );
    }
}
