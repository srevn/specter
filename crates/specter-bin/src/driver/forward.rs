//! What a step hands on ([`StepOutput`]), and where each thing goes: its lines into the log and the
//! queues of the clients subscribed, its reads to the prober, and its Effects to the actuator, but
//! for the config file's own watch's: a reload, which the driver performs.

use super::EngineDriver;
use crate::ipc::render::diagnostic::message;
use crate::ipc::wire::{self, WireLevel, WireLine, WireTime};
use crate::loader::CONFIG_WATCH;
use specter_core::{EffectCompletion, EffectOutcome, Line, ReloadTrigger, Termination};
use specter_engine::{Input, Moment, ProbeOp, StepOutput};
use specter_sensor::{FsWatcher, Prober};
use std::time::SystemTime;

impl<W: FsWatcher, P: Prober> EngineDriver<W, P> {
    /// Step the engine through `input` at `now`, lent the watcher ([`specter_engine::Engine::step`]),
    /// and send on what the step hands on ([`Self::forward`]).
    pub(super) fn step(&mut self, input: Input, now: Moment) {
        let out = self.engine.step(input, now, self.watcher.lend());
        self.forward(out, now);
    }

    /// Send on what a step hands on: its lines, then its reads, then its Effects, which are one
    /// fire's.
    ///
    /// A fire of the config file's own watch ([`CONFIG_WATCH`]) is the driver's to run: a reload at
    /// `now`. So an edit's reload goes ahead of what its tick steps behind the answer, where one
    /// that is asked for goes last ([`Input`]). The watch's baseline moves at its own runs alone,
    /// so an edit a SIGHUP or `specter reload` took inside its settle is reloaded once more by the
    /// run, which moves no watch.
    pub(super) fn forward(&mut self, out: StepOutput, now: Moment) {
        let StepOutput { probe_ops, effects, lines } = out;

        // First: a line said of what the step sends, by the prober or the actuator on a thread of
        // its own or by the reload below, comes behind the step's.
        self.forward_lines(&lines, now.wall);

        for op in probe_ops.into_values() {
            match op {
                ProbeOp::Probe { request } => self.prober.submit(request),
                ProbeOp::Cancel { owner } => self.prober.cancel(owner),
            }
        }

        for effect in effects {
            if &*effect.watch_name == CONFIG_WATCH {
                // A refusal fails the run, which keeps the watch's baseline: the next change heard
                // of the file reads it again.
                let outcome = match self.reload(ReloadTrigger::Auto, now) {
                    Ok(()) => EffectOutcome::Ok,
                    Err(_) => EffectOutcome::Failed(Termination::Internal),
                };
                // Completed here, before another drain is stepped: an event told while the run is
                // awaited is taken as its own. So is what the reload's own asks find of the file,
                // for it may attach another watch there.
                self.step(Input::EffectComplete(EffectCompletion::new(&effect, outcome)), now);
            } else if self.actuator_io.effects.send(effect).is_err() {
                // Each later send fails too: the actuator's run is over. Its sink drops next, closing
                // the completions' channel, and the loop ends once a tick reads that.
                break;
            }
        }
    }

    /// Say `lines`, a step's or a reload's ([`Self::reload`]): each in the log, and queued for each
    /// client whose subscription takes it ([`super::Hub::dispatch_to_subscribers`]).
    ///
    /// `at` is their one time. What the step's runs leave, and what the reload came to, is kept by
    /// it too, so `tail`, `list`, `show` and `status` tell of each by one time.
    pub(super) fn forward_lines(&mut self, lines: &[Line], at: SystemTime) {
        if lines.is_empty() {
            return;
        }
        let at = self.hub.has_any_subscriber().then(|| WireTime::from(at));
        for line in lines {
            log(line);
            if let Some(at) = &at {
                self.hub.dispatch_to_subscribers(&WireLine::new(at.clone(), line));
            }
        }
    }
}

/// Log `line` as `tail` prints it after its time and level, at the level it is judged
/// ([`wire::level`]). `tracing` fixes a callsite's level at compile time, so each level is an arm;
/// the message is formatted where the log takes it, and never else.
fn log(line: &Line) {
    let message = message(line);
    match wire::level(&line.diagnostic) {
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
            for (line, _, _) in &lines {
                super::log(line);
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
