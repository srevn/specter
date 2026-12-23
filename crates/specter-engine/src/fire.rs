//! What a concluded burst does: it runs where its view differs from its baseline, its run said as
//! it starts, pins where it starts none, and drains where another's run holds it back, resting once
//! nothing does.

use crate::Engine;
use crate::step::Step;
use crate::watch::{Reaction, Run, StableReason};
use smallvec::SmallVec;
use specter_core::{
    Diagnostic, Diff, Effect, EffectScope, EffectTarget, EntryKind, EntryPath, WatchId,
};
use std::cell::LazyCell;
use std::sync::Arc;

impl Engine {
    /// `id`'s burst concluded by `reason` ([`crate::watch::PreFireBurst::verdict`]) over the view
    /// its closing read was committed to. Its reaction decides what it does. A dynamic watch
    /// reconciles its matches ([`Self::reconcile_matches`]), and pins. A watch that runs, its
    /// baseline decides:
    ///
    /// - a view the baseline holds pins, counted where something asked the burst for quiet
    ///   ([`crate::watch::WatchState::note_suppressed`]);
    /// - a burst an `absorb` window takes in ([`crate::watch::WatchState::folds`]) folds,
    ///   [`Diagnostic::QuiescenceAbsorbed`], and pins: the window is spent by the first burst that
    ///   would have run;
    /// - before its deadline, a covered descendant that may still run a command, or a run kept past
    ///   one or past a watch of its name, holds it in `Draining` ([`crate::coverage::is_held`]),
    ///   whose end rests it for the closing read that concludes it again;
    /// - otherwise it is handed the difference ([`Self::emit`]): the burst awaits its run, or pins
    ///   where none started.
    ///
    /// While it is held in `Draining` all it read is owed still. Otherwise it ends here, and what
    /// its conclusion proved is discharged first ([`crate::watch::ViewDebt::discharge`]): the fire
    /// takes its place, or a pin moves the baseline to the view ([`Self::rebase_baseline`]) and it
    /// ends, another born on what is owed still ([`Self::end_burst`]).
    pub(crate) fn conclude(&mut self, id: WatchId, reason: &StableReason, step: &mut Step) {
        let Some(watch) = self.watches.get_mut(id) else {
            return;
        };
        let run = match watch.state.reaction() {
            // The pass reads the baseline as its prior, so it runs before the pin moves it.
            Reaction::Mint { .. } => {
                self.reconcile_matches(id, step);
                None
            }
            Reaction::Spawn(_) => {
                if !watch.state.differs() {
                    watch.state.note_suppressed();
                    None
                } else if watch.state.folds() {
                    step.say(Diagnostic::QuiescenceAbsorbed { watch: watch.reference(id) });
                    watch.state.note_absorb_fold();
                    None
                } else if !self.is_deadline_reached(id)
                    && let Some(ancestor) = self.watches.get(id)
                    && crate::coverage::is_held(
                        &self.tree,
                        &self.watches,
                        ancestor,
                        &mut self.coverage_scratch,
                    )
                {
                    self.write_burst(id, step, |held, _, _| held.drain_burst());
                    return;
                } else {
                    self.emit(id, reason, step)
                }
            }
        };
        self.write_burst(id, step, |held, _, _| held.debt_mut().discharge(reason));
        match run {
            Some(run) => {
                self.write_burst(id, step, |held, _, _| held.fire_burst(run, reason));
            }
            None => {
                self.rebase_baseline(id);
                self.end_burst(id, step);
            }
        }
    }

    /// Hand `id`, a watch that runs, the view's difference from its baseline
    /// ([`crate::watch::WatchState::net_diff`]), by the scope of what it runs: a subtree's one Effect
    /// at the anchor, carrying the diff where its program reads one; a per-file run's one Effect
    /// for each file [`stable_files`] gives, each taking the next number in their order. The diff
    /// is built where an Effect first reads it and shared through one `Arc`. Where the deadline
    /// forced the conclusion (`reason`), every Effect is told so, and its line says what last opened
    /// the window the deadline cut short.
    ///
    /// Returns the [`Run`] of the Effects the step then runs, or `None` where it runs none. A watch
    /// that ran is counted ([`crate::watch::WatchState::record_fired`]) and narrated once
    /// ([`Diagnostic::WatchFired`], counting a per-file run's files); its run ends as its commands
    /// do ([`crate::watch::WatchState::on_effect_complete`]).
    #[must_use = "a fire that emitted Effects owes the wait for their run"]
    fn emit(&mut self, id: WatchId, reason: &StableReason, step: &mut Step) -> Option<Run> {
        let watch = self.watches.get(id)?;
        // A conclusion hands over a watch that runs: a breach runs nothing, loud in dev, never
        // daemon-fatal in release. Asked before its parameters are, for a dynamic watch has some
        // too, its matches' to run.
        let Reaction::Spawn(_) = watch.state.reaction() else {
            debug_assert!(false, "emit reached a dynamic watch (watch = {id:?})");
            return None;
        };
        let spec = &self.watches.parameters(watch).spawn;
        let forced = match reason {
            StableReason::Natural => None,
            StableReason::Forced(origin) => Some(origin.clone()),
        };
        let anchor_kind = watch.state.held()?.kind();
        // The scan's own list, shared. A chain's scan holds none, and no conclusion fires a chain.
        let exclude = watch
            .seat
            .scan_config
            .subtree()
            .map_or_default(|scan| Arc::clone(scan.exclude_globs()));
        let diff = LazyCell::new(|| Arc::new(watch.state.net_diff()));
        // Each Effect takes the next correlation, in its run's order, so the run's nth is `first`
        // plus n.
        let first = self.effect_correlations.upcoming();
        let effect = |correlation, target| Effect {
            watch: id,
            correlation,
            forced: forced.is_some(),
            watch_name: Arc::clone(&watch.seat.name),
            program: Arc::clone(spec.program()),
            anchor_path: Arc::clone(&watch.seat.path),
            anchor_kind,
            exclude: Arc::clone(&exclude),
            target,
        };
        let run = match spec.scope() {
            EffectScope::SubtreeRoot => {
                step.push_effect(effect(
                    self.effect_correlations.next(),
                    EffectTarget::Subtree { diff: spec.needs_diff().then(|| Arc::clone(&*diff)) },
                ));
                Run::new(first)
            }
            EffectScope::PerStableFile => {
                let run = Run::with_files(first, stable_files(&diff))?;
                for relative in run.files() {
                    step.push_effect(effect(
                        self.effect_correlations.next(),
                        EffectTarget::PerFile {
                            relative: relative.clone(),
                            diff: Arc::clone(&*diff),
                        },
                    ));
                }
                run
            }
        };
        step.say(Diagnostic::WatchFired { watch: watch.reference(id), count: run.len(), forced });
        if let Some(watch) = self.watches.get_mut(id) {
            watch.state.record_fired(run.len(), step.now);
        }
        Some(run)
    }

    /// Move `id`'s baseline to its view, but for what is kept of it
    /// ([`crate::watch::WatchState::rebase_baseline`]).
    pub(crate) fn rebase_baseline(&mut self, id: WatchId) {
        if let Some(watch) = self.watches.get_mut(id) {
            watch.state.rebase_baseline(&watch.seat.path);
        }
    }

    /// Rest each draining watch ([`crate::watch::Watches::draining`]) that nothing holds
    /// ([`crate::coverage::is_held`]): it rests for its reconfirm read, taken in this tick or the
    /// next where its window has closed already. The query is the judge, so a call where no hold
    /// dropped rests nothing; but it reads every watch for each that drains, which a step that
    /// dropped none is spared ([`Step::hold_dropped`]).
    ///
    /// The query is asked of every draining watch, not of the chain above the watch whose hold
    /// dropped: the removal of a watch between them takes a draining watch off that chain, and a
    /// run kept past a watch holds a watch of its name wherever that one stands.
    pub(crate) fn sweep_draining(&mut self, step: &mut Step) {
        // Collected before the first rest, which takes a watch of the registry the query reads. A
        // rest drops no hold: what drained goes on holding those above it.
        let reconfirm: SmallVec<[WatchId; 4]> = self
            .watches
            .draining()
            .filter(|(_, watch)| {
                !crate::coverage::is_held(
                    &self.tree,
                    &self.watches,
                    watch,
                    &mut self.coverage_scratch,
                )
            })
            .map(|(id, _)| id)
            .collect();
        for id in reconfirm {
            self.write_burst(id, step, |held, _, spec| held.rest_burst(spec));
        }
    }
}

/// The files a per-file run is handed, in their paths' order: each file or symlink `diff` created,
/// modified or renamed to. A deleted entry runs nothing, nor does a directory or a special file; a
/// symlink does, as it targets a file in practice.
fn stable_files(diff: &Diff) -> Box<[EntryPath]> {
    let mut files: Box<[EntryPath]> = diff
        .created
        .iter()
        .chain(&diff.modified)
        .chain(diff.renamed.iter().map(|r| &r.to))
        .filter(|entry| matches!(entry.kind, EntryKind::File | EntryKind::Symlink))
        .map(|entry| entry.relative.clone())
        .collect();
    // Stable: `created` and `modified` each come in this order, so it merges two runs.
    files.sort();
    files
}
