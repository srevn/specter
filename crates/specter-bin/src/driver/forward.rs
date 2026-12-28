//! Downstream dispatch — the terminal-consumer drain of a [`StepOutput`], and where every line is
//! said, a step's or the driver's own: each diagnostic logged as `tail` prints it after its time
//! and level, and sent to operator-IPC subscribers.
//!
//! [`EngineDriver::step`] steps the engine lent the owned watcher ([`specter_engine::Engine::step`]),
//! and [`EngineDriver::forward`] ships what the step hands on: `diagnostics` → [`log`], each at its
//! level, and, where an IPC subscriber stands, a [`WireLine`] each, which
//! [`crate::driver::Hub::dispatch_to_subscribers`] sends; `probe_ops` → `prober.submit` / `cancel`;
//! `effects` → `actuator_io.effects_tx`, the config file's own watch's to the driver's reload.

use super::EngineDriver;
use crate::ipc::render::diagnostic::message;
use crate::ipc::wire::{self, WireLevel, WireLine, WireTime};
use crate::loader::CONFIG_WATCH;
use specter_core::{Diagnostic, EffectCompletion, EffectOutcome, ReloadTrigger, Termination};
use specter_engine::{Input, Moment, ProbeOp, StepOutput};
use specter_sensor::{FsWatcher, Prober};
use std::time::SystemTime;

impl<W: FsWatcher, P: Prober> EngineDriver<W, P> {
    /// Step `input` at `now`, lent the watcher the driver thread owns — no channel between them
    /// ([`specter_engine::Engine::step`]) — and hand on what the step hands back ([`Self::forward`]).
    pub(super) fn step(&mut self, input: Input, now: Moment) {
        let out = self.engine.step(input, now, self.reactor.watcher_mut());
        self.forward(out, now);
    }

    /// Push a [`StepOutput`] to its downstream consumers: its lines, then its reads, then its runs.
    ///
    /// **The step's lines are said first**, whatever its sends then meet: a line the prober or the
    /// actuator says, on its own thread, of a read or a run the step sent follows them, and so do
    /// the lines of the daemon's own run, said here.
    ///
    /// **Probe ops dispatch directly.** [`StepOutput::probe_ops`] is an owner-keyed map (at most
    /// one op per owner by construction), the producer-side image of the prober's own `expected`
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
    pub(super) fn forward(&mut self, out: StepOutput, now: Moment) {
        let StepOutput { probe_ops, effects, diagnostics } = out;

        self.forward_diagnostics(&diagnostics, now.wall);

        for op in probe_ops.into_values() {
            match op {
                ProbeOp::Probe { request } => self.prober.submit(request),
                ProbeOp::Cancel { owner } => self.prober.cancel(owner),
            }
        }

        for effect in effects {
            if &*effect.watch_name == CONFIG_WATCH {
                // The config file settled on a change. A refusal keeps the watch's baseline, so the
                // next change heard of the file reads it again.
                let outcome = match self.reload(ReloadTrigger::Auto, now) {
                    Ok(()) => EffectOutcome::Ok,
                    Err(_) => EffectOutcome::Failed(Termination::Internal),
                };
                // Completed in the forward that met it: no drain is stepped while the run is awaited,
                // so no event is taken as the run's own. What the reload's own asks find of the file
                // is, for it may attach another watch there.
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

    /// Say `diagnostics`, a step's or a reload's ([`Self::reload`]): log each as `tail` prints it
    /// after its time and level, and send its line to live IPC subscribers through
    /// [`crate::driver::Hub::dispatch_to_subscribers`].
    ///
    /// **Nothing is built for the log.** The log formats a diagnostic only where it takes its level;
    /// the stream lends each to one line, serialized once for the subscribers that take it.
    ///
    /// **One time a step, or a reload**: `at`, by which what the step's runs leave and what the
    /// reload came to is kept, so `tail`, `list`, `show` and `status` tell each by one time. It is
    /// rendered once: every line carries a clone of one `Arc<str>`, whatever each subscriber's
    /// delivery cadence.
    ///
    /// **Empty-slice short-circuit.** Most ticks emit zero diagnostics; the early return keeps the
    /// conn-map walk and the time's rendering off the common path.
    ///
    /// **Subscriber-empty short-circuit.** When no operator is subscribed
    /// ([`crate::driver::Hub::has_any_subscriber`] → `false`), no time is rendered, and no line is
    /// built nor dispatched. For a `StepOutput` carrying N diagnostics on a quiet daemon this
    /// collapses to N tracing emits plus one conn-map walk, rather than N walks of the dispatch.
    pub(super) fn forward_diagnostics(&mut self, diagnostics: &[Diagnostic], at: SystemTime) {
        if diagnostics.is_empty() {
            return;
        }
        let at = self.ipc.has_any_subscriber().then(|| WireTime::from(at));
        for diagnostic in diagnostics {
            log(diagnostic);
            if let Some(at) = &at {
                self.ipc.dispatch_to_subscribers(&WireLine::new(at.clone(), diagnostic));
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

#[cfg(test)]
mod tests {
    use crate::testkit::{MockLog, diagnostic_lines};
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
}
