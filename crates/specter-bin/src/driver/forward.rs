//! Downstream dispatch — the terminal-consumer drain of a [`StepOutput`]: each diagnostic logged as
//! `tail` prints it after its time and level, and sent to operator-IPC subscribers.
//!
//! [`EngineDriver::step`] steps the engine lent the owned watcher ([`specter_engine::Engine::step`]),
//! and [`EngineDriver::forward`] ships what the step hands on: `diagnostics` → [`log`], each at its
//! level, and, where an IPC subscriber stands, a [`WireLine`] each, which
//! [`crate::driver::Hub::dispatch_to_subscribers`] sends; `probe_ops` → `prober.submit` / `cancel`;
//! `effects` → `actuator_io.effects_tx`, the config file's own watch's to the driver's reload.

use super::EngineDriver;
use super::ipc::conns::DiagnosticSub;
use crate::ipc::protocol::ReloadTrigger;
use crate::ipc::render::diagnostic::message;
use crate::ipc::wire::{self, WireLevel, WireLine, WireTime};
use crate::loader::CONFIG_WATCH;
use specter_core::{Diagnostic, EffectCompletion, EffectOutcome, Termination};
use specter_engine::{Input, ProbeOp, StepOutput, StepOutputParts};
use specter_sensor::FsWatcher;
use std::time::{Instant, SystemTime};

impl<W: FsWatcher> EngineDriver<W> {
    /// Step `input` at `now`, lent the watcher the driver thread owns — no channel between them
    /// ([`specter_engine::Engine::step`]) — and hand on what the step hands back ([`Self::forward`]).
    pub(super) fn step(&mut self, input: Input, now: Instant) {
        let out = self.engine.step(input, now, self.reactor.watcher_mut());
        self.forward(out, now);
    }

    /// Push a [`StepOutput`] to its downstream consumers: its lines, then its reads, then its runs.
    ///
    /// **The step's lines are said first**, whatever its sends then meet: a line the prober or the
    /// actuator says, on its own thread, of a read or a run the step sent follows them, and so do
    /// the lines of the daemon's own run, said here.
    ///
    /// **Probe ops dispatch directly.** [`StepOutput::into_parts`] yields an owner-keyed map (at
    /// most one op per owner by construction), the producer-side image of the prober's own `expected`
    /// map. So the prober's non-commuting `submit` / `cancel` never see a superseded same-owner pair:
    /// the shape collapses it before the wire. Probe *correctness* is the engine's — a stale or
    /// superseded response folds to `StaleProbeResponse` at its response gate, never this drain's.
    ///
    /// **Every Effect reaches `effects_tx`, in the step's order, until a send fails**, but the config
    /// file's own watch's ([`CONFIG_WATCH`]): the driver performs that run itself, a reload at `now`,
    /// and steps its completion before the next Effect is met. The watch's baseline moves at its
    /// own runs alone, so an edit a SIGHUP or `specter reload` took inside its settle is reloaded
    /// once more by the run, which moves no watch. The channel has no bound
    /// ([`crate::actuator::ActuatorIO::pair`]), so a send never blocks and never drops: it fails
    /// only once the actuator's run is over.
    pub(super) fn forward(&mut self, out: StepOutput, now: Instant) {
        let StepOutputParts { probe_ops, effects, diagnostics } = out.into_parts();

        self.forward_diagnostics(&diagnostics);

        for op in probe_ops.into_values() {
            match op {
                ProbeOp::Probe { request } => self.prober.submit(request),
                ProbeOp::Cancel { owner } => self.prober.cancel(owner),
            }
        }

        for effect in effects {
            if effect.sub_name == CONFIG_WATCH {
                // The config file settled on a change. A refusal keeps the watch's baseline, so the
                // next change heard of the file reads it again.
                let outcome = match self.reload(ReloadTrigger::Auto, now) {
                    Ok(()) => EffectOutcome::Ok,
                    Err(_) => EffectOutcome::Failed(Termination::Internal),
                };
                // Completed in the forward that met it: no note is stepped while the run is awaited,
                // so none is taken as the run's own.
                self.step(Input::EffectComplete(EffectCompletion::new(&effect, outcome)), now);
            } else if self.actuator_io.effects_tx.send(effect).is_err() {
                // Each later send fails too: the actuator's run is over. Its sink drops next, closing
                // the completions' channel, and the tick stops where it reads that. The daemon's
                // own run goes unperformed with them: a reload taken now would attach watches no
                // one runs.
                tracing::error!("actuator disconnected; shutting down");
                break;
            }
        }
    }

    /// Log each [`Diagnostic`] as `tail` prints it after its time and level, and send its line to
    /// live IPC subscribers through [`crate::driver::Hub::dispatch_to_subscribers`].
    ///
    /// **Nothing is built for the log.** The log formats a diagnostic only where it takes its level;
    /// the stream lends each to one line, serialized once for every subscriber.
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
    /// tracing emits plus one conn-map walk, rather than N times the same walk inside the dispatch
    /// path's defensive inner gate.
    fn forward_diagnostics(&mut self, diagnostics: &[Diagnostic]) {
        if diagnostics.is_empty() {
            return;
        }
        let stream_at = self.ipc.has_any_subscriber().then(|| WireTime::from(SystemTime::now()));
        for diagnostic in diagnostics {
            log(diagnostic);
            if let Some(at) = &stream_at {
                self.ipc.dispatch_to_subscribers(
                    &WireLine::new(at.clone(), diagnostic),
                    diagnostic_sub(diagnostic),
                );
            }
        }
    }
}

/// Log `diagnostic` as `tail` prints its line after its time and level, at the level it is judged
/// ([`wire::level`]). `tracing` fixes a callsite's level at compile time, so each level is an arm;
/// the message is formatted where the log takes it, and never else.
fn log(diagnostic: &Diagnostic) {
    let message = message(diagnostic);
    match wire::level(diagnostic) {
        WireLevel::Error => tracing::error!("{message}"),
        WireLevel::Warn => tracing::warn!("{message}"),
        WireLevel::Info => tracing::info!("{message}"),
        WireLevel::Debug => tracing::debug!("{message}"),
        WireLevel::Trace => tracing::trace!("{message}"),
    }
}

/// What a [`Diagnostic`] is about, as a filtered stream reads it ([`DiagnosticSub`]): the `about`
/// [`super::Hub::dispatch_to_subscribers`] takes, projected here so the hub never names
/// [`Diagnostic`] internals. A Profile-keyed line (`ProfileReaped`, `ReapPendingCancelled`, …) is
/// about no Sub and reaches unfiltered subscribers only.
///
/// Total over the [`Diagnostic`] enum — a new core variant is a compile error here. The verbose
/// `None`-arm enumeration is deliberate: a future variant carrying a Sub that this function silently
/// projects to `None` would be a `wait` bug; the exhaustive `match` forces the author to pick a side
/// at the point of variant introduction.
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
        D::EffectCompleteForUnknownSub { sub, .. } => {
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
        | D::ProbeVanished { .. }
        | D::ProbeFailed { .. }
        | D::EventClassDropped { .. }
        | D::EventOutsideProofObject { .. }
        | D::EventOnUnwatchedResource { .. }
        | D::EventNoConsumer { .. }
        | D::WatchOpRejected { .. }
        | D::BoundNotAsRead { .. }
        | D::PendingPathLookFailed { .. }
        | D::PendingPathAwaitingSegment { .. }
        | D::PendingPathUnwatchable { .. }
        | D::PendingPathMaterialized { .. }
        | D::ReapPendingCancelled { .. }
        | D::ProfileReaped { .. }
        | D::ProfileParked { .. }
        | D::ProfileClaimPurged { .. }
        | D::AnchorKindMismatch { .. }
        | D::SpliceCrossedUncovered { .. }
        | D::EventAbsorbedByRun { .. }
        | D::QuiescenceCeilingUnreadable { .. }
        | D::QuiescenceUnreadable { .. }
        | D::SensorOverflow
        | D::QuiescenceAbsorbed { .. }
        | D::AbsorbArmed { .. }
        | D::InvalidBurstTransition { .. } => None,
    }
}

#[cfg(test)]
mod tests {
    use super::diagnostic_sub;
    use crate::driver::ipc::conns::DiagnosticSub;
    use crate::testkit::{MockLog, diagnostic_lines};
    use compact_str::CompactString;
    use specter_core::testkit::key;
    use specter_core::{
        CorrelationId, DetachReason, Diagnostic, EffectOutcome, Failures, LossyPath,
        ProbeCorrelation, SubRef, Termination,
    };
    use std::num::NonZeroU32;
    use std::path::Path;
    use tracing::Level;

    /// The log takes each line at its level, its message the line's tag and fields as `tail` prints
    /// them after its time and level.
    #[test]
    fn the_log_takes_each_line_at_its_level() {
        let log = MockLog::default();
        let lines = diagnostic_lines();
        tracing::subscriber::with_default(log.clone(), || {
            for (diagnostic, _, _) in &lines {
                super::log(diagnostic);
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
        assert_eq!(log.take_lines(), expected);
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
        assert_eq!(
            diagnostic_sub(&Diagnostic::EffectCompleteForUnknownSub {
                sub,
                correlation: CorrelationId::default(),
                outcome: EffectOutcome::Ok,
            }),
            about(sub, None),
        );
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
