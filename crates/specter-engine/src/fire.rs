//! What a concluded burst does: it runs where its view differs from its baseline, each Sub's share
//! of the run said as it starts and kept as it ends, and pins where it starts no run.

use crate::Engine;
use crate::graft::{ensure_descendant, find_descendant};
use crate::model::{Run, RunEnd, StableReason, SubRun, Tree};
use crate::output::StepOutput;
use crate::path::empty_path;
use compact_str::CompactString;
use smallvec::SmallVec;
use specter_core::{
    Diagnostic, Diff, Effect, EffectScope, EffectTarget, EntryKind, ForcedWindow, LossyPath,
    ProfileId, ResourceId, ResourceKind, ScanConfig, SubId, SubRef,
};
use std::cell::LazyCell;
use std::num::NonZeroU32;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

impl Engine {
    /// `id`'s burst concluded `Stable(reason)` over the view its closing read was committed to. A
    /// burst no watch is left on concludes on nothing, whatever its shape: it pins. Otherwise its
    /// scan's shape decides what it does. A chain Profile reconciles its match set
    /// ([`Self::reconcile_matches`]), and pins. Over a subtree, its baseline decides:
    ///
    /// - a view the baseline holds pins, counted where something asked the burst for quiet
    ///   ([`crate::model::Profile::note_suppressed`]);
    /// - a burst born under an `absorb` window ([`crate::model::ProfileState::is_fold_latched`])
    ///   folds, [`Diagnostic::QuiescenceAbsorbed`], and pins: the window is spent by the first burst
    ///   that would have run;
    /// - before its deadline, a covered descendant that may still run a command holds it in
    ///   `Draining` ([`crate::coverage::has_holding_descendant`]), whose finish rests it for the
    ///   closing read that concludes it again;
    /// - otherwise each Sub is handed the difference ([`Self::emit`]): the burst awaits its run, or
    ///   pins where none started.
    ///
    /// Held in `Draining`, the burst still owes all it read. Otherwise it ends here, and first
    /// discharges what its conclusion proved ([`Self::discharge`]): what is left crosses the fire,
    /// or a pin moves the baseline to the view ([`Self::rebase_baseline`]) and the burst ends
    /// ([`Self::restart_or_finish`]), restarting on it.
    pub(crate) fn conclude(
        &mut self, id: ProfileId, reason: StableReason, now: Instant, out: &mut StepOutput,
    ) {
        let Some(profile) = self.profiles.get_mut(id) else {
            return;
        };
        let run = match profile.config() {
            // Asked of the registry, whose list is what every arm below hands its conclusion to:
            // with none left, a burst would run, fold, hold or reconcile for no one.
            _ if self.subs.at(id).is_empty() => None,
            // The pass reads the baseline as its prior, so it runs before the pin moves it.
            ScanConfig::MatchChain(_) => {
                self.reconcile_matches(id, now, out);
                None
            }
            ScanConfig::Subtree(_) => {
                if !profile.differs() {
                    profile.note_suppressed();
                    None
                } else if profile.state().is_fold_latched() {
                    out.diagnostics.push(Diagnostic::QuiescenceAbsorbed { profile: id });
                    profile.note_absorb_fold();
                    None
                } else if !self.is_deadline_reached(id)
                    && self.profiles.get(id).is_some_and(|ancestor| {
                        crate::coverage::has_holding_descendant(
                            &self.tree,
                            &self.profiles,
                            ancestor,
                            &mut self.coverage_scratch,
                        )
                    })
                {
                    self.transition_to_draining(id, out);
                    return;
                } else {
                    self.emit(id, reason, now, out)
                }
            }
        };
        self.discharge(id, reason);
        match run {
            Some(run) => self.transition_to_awaiting(id, run, out),
            None => {
                self.rebase_baseline(id);
                self.restart_or_finish(id, now, out);
            }
        }
    }

    /// Hand each Sub of `id` the view's difference from its baseline
    /// ([`crate::model::Profile::net_diff`]), by its scope: a subtree Sub one Effect at the anchor,
    /// carrying the diff where its program reads one; a per-file Sub one Effect for each file
    /// [`stable_file_targets`] yields. The diff is built at the first Sub that reads it and shared
    /// through one `Arc`. Where the deadline forced the conclusion (`reason`), every Effect is told
    /// so, and each Sub's line says what the deadline cut short ([`ForcedWindow`]).
    ///
    /// Returns the [`Run`] of the Effects it appended to `out`, a share for each Sub that ran, or
    /// `None` where it appended none. Each Sub that ran is counted
    /// ([`crate::model::SubRegistry::record_fired`]) and narrated once ([`Diagnostic::SubFired`],
    /// counting a per-file Sub's files), so the wire stream stays linear in Subs; its share ends at
    /// [`Self::end_sub_run`].
    #[must_use = "a fire that emitted Effects owes the wait for their run"]
    fn emit(
        &mut self, id: ProfileId, reason: StableReason, now: Instant, out: &mut StepOutput,
    ) -> Option<Run> {
        let profile = self.profiles.get(id)?;
        // `by` is the verdict's reading of the burst's `opened` (`PreFireBurst::window`), which the
        // fire transition drops only after this: its entry is read off the same window.
        let forced = match reason {
            StableReason::Natural => None,
            StableReason::Forced(by) => {
                let path =
                    profile.pre_fire_burst().and_then(|burst| burst.opened.as_ref()?.path.clone());
                Some(ForcedWindow { by, path: path.map(LossyPath::from) })
            }
        };
        let anchor = profile.resource();
        // A commit classifies the anchor before any burst concludes; the fallback anchors the
        // actuator's `chdir` at the path itself, and an anchor that is no directory fails its Effect.
        let anchor_kind = profile.kind().unwrap_or(ResourceKind::Dir);
        // The exclude list's build-time canonical form, which `Profile::new` copies out verbatim.
        let exclude_strings = Arc::clone(profile.exclude_strings());
        let anchor_path: Arc<Path> = self.tree.path_of(anchor).unwrap_or_else(empty_path);
        let diff = LazyCell::new(|| Arc::new(profile.net_diff()));
        // A copy of the registry's own list, inline-2 as its storage: the loop borrows `self.subs`
        // again, `&mut` to count each run.
        let firing: SmallVec<[SubId; 2]> = self.subs.at(id).into();
        let mut sub_runs: SmallVec<[SubRun; 2]> = SmallVec::new();
        for sub in firing {
            let Some((name, spec, minted_by)) =
                self.subs.get(sub).and_then(|s| Some((&s.name, s.spawn_spec()?, s.minted_by())))
            else {
                // Neither a stale id nor a template reaches here: `firing` is the registry's own
                // list, which nothing in this loop shrinks, and a template's Profile reconciles
                // before any emit. A breach degrades to a skip — a template must never fire — loud
                // in dev, never daemon-fatal in release.
                debug_assert!(
                    false,
                    "emit reached no firing Sub (sub = {sub:?}, profile = {id:?})",
                );
                continue;
            };
            // Each Effect of this Sub takes the next correlation: its share is the `pushed` that
            // follow from here.
            let first = self.effect_correlations.upcoming();
            let effect = |correlation, target| Effect {
                sub,
                profile: id,
                anchor,
                correlation,
                forced: forced.is_some(),
                sub_name: name.clone(),
                program: Arc::clone(spec.program()),
                anchor_path: Arc::clone(&anchor_path),
                anchor_kind,
                exclude: Arc::clone(&exclude_strings),
                target,
            };
            let pushed: u32 = match spec.scope() {
                EffectScope::SubtreeRoot => {
                    out.push_effect(effect(
                        self.effect_correlations.next(),
                        EffectTarget::Subtree {
                            diff: spec.needs_diff().then(|| Arc::clone(&*diff)),
                        },
                    ));
                    1
                }
                EffectScope::PerStableFile => {
                    let mut files: u32 = 0;
                    for (resource, relative) in stable_file_targets(&mut self.tree, anchor, &diff) {
                        out.push_effect(effect(
                            self.effect_correlations.next(),
                            EffectTarget::PerFile {
                                resource,
                                relative: relative.clone(),
                                diff: Arc::clone(&*diff),
                            },
                        ));
                        files = files.saturating_add(1);
                    }
                    files
                }
            };
            debug_assert_eq!(
                self.effect_correlations.upcoming().as_u64() - first.as_u64(),
                u64::from(pushed),
                "every correlation a fire mints is one of its Sub's Effects",
            );
            let Some(len) = NonZeroU32::new(pushed) else {
                continue;
            };
            let fired = SubRef { id: sub, name: name.clone(), minted_by };
            out.diagnostics.push(Diagnostic::SubFired {
                sub: fired.clone(),
                profile: id,
                count: len,
                forced: forced.clone(),
            });
            self.subs.record_fired(sub, len, now);
            sub_runs.push(SubRun::new(fired, first, len));
        }
        Run::new(sub_runs)
    }

    /// `sub`'s share of `profile`'s run ended as `end`, at `now`: the Sub keeps it
    /// ([`crate::model::SubRegistry::record_ended`]), and a share in which a command failed is a
    /// line, [`Diagnostic::RunFailed`], naming the watch as the fire captured it — the registry may
    /// no longer hold a watch removed while its commands ran.
    pub(crate) fn end_sub_run(
        &mut self, profile: ProfileId, sub: SubRef, end: RunEnd, now: Instant, out: &mut StepOutput,
    ) {
        self.subs.record_ended(sub.id, end, now);
        if let Some(failures) = end.failures {
            out.diagnostics.push(Diagnostic::RunFailed {
                sub,
                profile,
                commands: end.commands,
                failures,
            });
        }
    }

    /// Move `id`'s baseline to its view, but for what its live burst keeps
    /// ([`crate::model::Profile::rebase_baseline`]), read under the anchor's path. A live Profile's
    /// anchor resolves one; where it would not, nothing could key what is kept, and the baseline is
    /// left as it is rather than moved over it.
    pub(crate) fn rebase_baseline(&mut self, id: ProfileId) {
        let Some(profile) = self.profiles.get_mut(id) else {
            return;
        };
        let Some(base) = self.tree.path_of(profile.resource()) else {
            debug_assert!(false, "a live Profile's anchor resolves a path (profile = {id:?})");
            return;
        };
        profile.rebase_baseline(&base);
    }
}

/// The files a per-stable-file fire runs on: each file or symlink `diff` created, modified or renamed
/// into, as its slot under `anchor` and its segment. A deleted entry runs nothing, nor does a
/// directory or a special file; a symlink does, as it targets a file in practice.
///
/// Each entry resolves to the slot `graft` materialized for it, or, where the Tree no longer holds
/// one, to one [`ensure_descendant`] materializes under reconcile's own rules, so no file goes unrun
/// for want of a slot. A listed entry lacks its slot where another watch's commit reaped it — a slot
/// this watch holds no claim on, as a per-file watch on `structure` holds none on its files — and
/// the entry came back under its own number before this watch read it as created.
fn stable_file_targets<'a>(
    tree: &'a mut Tree, anchor: ResourceId, diff: &'a Diff,
) -> impl Iterator<Item = (ResourceId, &'a CompactString)> {
    diff.created
        .iter()
        .chain(&diff.modified)
        .chain(diff.renamed.iter().map(|r| &r.to))
        .filter(|entry| matches!(entry.kind, EntryKind::File | EntryKind::Symlink))
        .filter_map(move |entry| {
            let relative = entry.relative.as_str();
            find_descendant(tree, anchor, relative)
                .or_else(|| ensure_descendant(tree, anchor, relative, entry.kind))
                .map(|resource| (resource, &entry.relative))
        })
}
