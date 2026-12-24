//! The run a concluded burst owes: held back, its watch draining until nothing holds it, or started,
//! its Effects handed the view's difference from the baseline and its line said.

use crate::Engine;
use crate::counter::MonotonicCounter;
use crate::coverage::is_held;
use crate::step::Step;
use crate::watch::{Run, StableReason, Watch, WatchState};
use smallvec::SmallVec;
use specter_core::{
    CorrelationId, Diagnostic, Diff, Effect, EffectScope, EffectTarget, EntryKind, EntryPath,
    ResourceKind, SpawnSpec, WatchId,
};
use std::cell::LazyCell;
use std::sync::Arc;

impl Engine {
    /// `id`'s burst concluded by `reason` on a run ([`crate::watch::AnswerVerdict::OwesRun`]), and
    /// the watch is told which it comes to:
    ///
    /// - before its deadline, a covered descendant that may still run a command, or a run kept past
    ///   one or past a watch of its name, holds the run back ([`is_held`]): the burst drains, all
    ///   it read owed still, until nothing holds it, and rests then for the closing read that
    ///   concludes it again ([`Self::sweep_draining`]);
    /// - otherwise the run is handed the difference ([`emit`]), and awaited; where that holds no
    ///   file to hand, the burst pins.
    ///
    /// The Effects are out before the watch is told of them, so nothing past them could refuse a
    /// burst that had not concluded: `reason` says that it did ([`StableReason`]).
    pub(crate) fn fire(&mut self, id: WatchId, reason: &StableReason, step: &mut Step) {
        let Some((watch, held)) =
            self.watches.get(id).and_then(|watch| Some((watch, watch.state.held()?)))
        else {
            debug_assert!(false, "fire: no watch that holds its anchor (watch = {id:?})");
            return;
        };
        if !held.is_deadline_reached()
            && is_held(&self.tree, &self.watches, watch, &mut self.coverage_scratch)
        {
            self.lend(id, step, |state, turn| state.drain_burst(turn));
        } else {
            let spawn = &self.watches.parameters(watch).spawn;
            let correlations = &mut self.effect_correlations;
            let run = emit(id, watch, held.kind(), spawn, reason, correlations, step);
            self.lend(id, step, |state, turn| match run {
                Some(run) => state.fire_burst(run, reason, turn),
                None => state.pin_burst(reason, turn),
            });
        }
    }

    /// Rest each draining watch ([`crate::watch::Watches::draining`]) that nothing holds
    /// ([`is_held`]): it rests for its reconfirm read, taken in this tick or the next where its
    /// window has closed already. The query is the judge, so a call where no hold dropped rests
    /// nothing; but it reads every watch for each that drains, which a step that dropped none is
    /// spared ([`Step::hold_dropped`]).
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
                !is_held(&self.tree, &self.watches, watch, &mut self.coverage_scratch)
            })
            .map(|(id, _)| id)
            .collect();
        for id in reconfirm {
            self.lend(id, step, WatchState::read_on);
        }
    }
}

/// Hand `watch`, numbered `id`, its view's difference from its baseline ([`WatchState::net_diff`]),
/// by the scope of `spawn`, what it runs: a subtree's one Effect at the anchor, an object of
/// `anchor_kind`, carrying the diff where its program reads one; a per-file run's one Effect for
/// each file [`stable_files`] gives, each taking the next of `correlations` in their order. The diff
/// is built where an Effect first reads it and shared through one `Arc`. Where the deadline forced
/// the conclusion ([`StableReason::forced`]), every Effect is told so, and its line says what last
/// opened the window the deadline cut short.
///
/// Returns the [`Run`] of the Effects the step then runs, said in one line
/// ([`Diagnostic::WatchFired`], counting a per-file run's files), or `None` where a per-file run
/// has no file to hand.
#[must_use = "a fire that emitted Effects owes the wait for their run"]
fn emit(
    id: WatchId, watch: &Watch, anchor_kind: ResourceKind, spawn: &SpawnSpec,
    reason: &StableReason, correlations: &mut MonotonicCounter<CorrelationId>, step: &mut Step,
) -> Option<Run> {
    let forced = reason.forced().cloned();
    // The scan's own list, shared. A chain's scan holds none, and no conclusion fires a chain.
    let exclude =
        watch.seat.scan_config.subtree().map_or_default(|scan| Arc::clone(scan.exclude_globs()));
    let diff = LazyCell::new(|| Arc::new(watch.state.net_diff()));
    // Each Effect takes the next correlation, in its run's order, so the run's nth is `first` plus n.
    let first = correlations.upcoming();
    let effect = |correlation, target| Effect {
        watch: id,
        correlation,
        forced: forced.is_some(),
        watch_name: Arc::clone(&watch.seat.name),
        program: Arc::clone(spawn.program()),
        anchor_path: Arc::clone(&watch.seat.path),
        anchor_kind,
        exclude: Arc::clone(&exclude),
        target,
    };
    let run = match spawn.scope() {
        EffectScope::SubtreeRoot => {
            step.push_effect(effect(
                correlations.next(),
                EffectTarget::Subtree { diff: spawn.needs_diff().then(|| Arc::clone(&*diff)) },
            ));
            Run::new(first)
        }
        EffectScope::PerStableFile => {
            let run = Run::with_files(first, stable_files(&diff))?;
            for relative in run.files() {
                step.push_effect(effect(
                    correlations.next(),
                    EffectTarget::PerFile { relative: relative.clone(), diff: Arc::clone(&*diff) },
                ));
            }
            run
        }
    };
    step.say(Diagnostic::WatchFired { watch: watch.reference(id), count: run.len(), forced });
    Some(run)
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
