//! What a concluded burst does: it runs where its view differs from its baseline, each Sub's share
//! of the run said as it starts and kept as it ends, and pins where it starts no run.

use crate::Engine;
use crate::graft::{ensure_descendant, lookup_descendant};
use crate::path::empty_path;
use compact_str::CompactString;
use smallvec::SmallVec;
use specter_core::{
    BurstFinish, Diagnostic, Diff, Effect, EffectCommon, EffectScope, EntryKind, Forced, ProfileId,
    Reaction, ResourceId, ResourceKind, Run, RunEnd, StableReason, StepOutput, SubId, SubParams,
    SubRef, SubRun, Tree,
};
use std::cell::LazyCell;
use std::num::NonZeroU32;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

impl Engine {
    /// `profile_id`'s burst concluded `Stable(reason)` over the view its closing read was committed
    /// to, and its baseline decides what it does:
    ///
    /// - a chain Profile reconciles its match set ([`Self::reconcile_matches`]), and pins;
    /// - a view the baseline holds pins, counted where something asked the burst for quiet
    ///   ([`specter_core::Profile::note_suppressed`]);
    /// - a burst born under an `absorb` window ([`specter_core::ProfileState::burst_fold_latched`])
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
        &mut self, profile_id: ProfileId, reason: StableReason, now: Instant, out: &mut StepOutput,
    ) {
        let Some(p) = self.profiles.get_mut(profile_id) else {
            return;
        };
        let run = if p.config().match_chain().is_some() {
            // The pass reads the baseline as its prior, so it runs before the pin moves it.
            self.reconcile_matches(profile_id, now, out);
            None
        } else if !p.differs() {
            p.note_suppressed();
            None
        } else if p.state().burst_fold_latched() {
            out.diagnostics.push(Diagnostic::QuiescenceAbsorbed { profile: profile_id });
            p.note_absorb_fold();
            None
        } else if !self.deadline_reached(profile_id)
            && crate::coverage::has_holding_descendant(
                &self.tree,
                &self.profiles,
                profile_id,
                &mut self.coverage_scratch,
            )
        {
            self.transition_to_draining(profile_id, out);
            return;
        } else {
            self.emit(profile_id, reason, now, out)
        };
        self.discharge(profile_id, reason);
        match run {
            Some(run) => self.transition_to_awaiting(profile_id, run, out),
            None => {
                self.rebase_baseline(profile_id);
                self.restart_or_finish(profile_id, now, out);
            }
        }
    }

    /// Hand each Sub of `profile_id` the view's difference from its baseline
    /// ([`specter_core::Profile::net_diff`]), by its scope: a subtree Sub one Effect at the anchor,
    /// carrying the diff where its program reads one; a per-file Sub one Effect for each file
    /// [`stable_file_targets`] yields. The diff is built at the first Sub that reads it and shared
    /// through one `Arc`. Where the deadline forced the conclusion (`reason`), every Effect is told
    /// so, and each Sub's line says what the deadline cut short ([`Forced`]). A burst on its way
    /// out ([`BurstFinish::Reap`]) runs nothing: its Subs are gone.
    ///
    /// Returns the [`Run`] of the Effects it appended to `out`, a share for each Sub that ran, or
    /// `None` where it appended none. Each Sub that ran is counted
    /// ([`specter_core::SubRegistry::record_fired`]) and narrated once ([`Diagnostic::SubFired`],
    /// counting a per-file Sub's files), so the wire stream stays linear in Subs; its share ends at
    /// [`Self::end_sub_run`].
    #[must_use = "a fire that emitted Effects owes the wait for their run"]
    fn emit(
        &mut self, profile_id: ProfileId, reason: StableReason, now: Instant, out: &mut StepOutput,
    ) -> Option<Run> {
        let p = self.profiles.get(profile_id)?;
        if matches!(p.state().burst_finish(), Some(BurstFinish::Reap { .. })) {
            return None;
        }
        // `by` is the verdict's reading of the burst's `opened` (`PreFireBurst::window`), which the
        // fire transition drops only after this: its entry is read off the same window.
        let forced = match reason {
            StableReason::Natural => None,
            StableReason::Forced(by) => {
                let path = p.pre_fire_burst().and_then(|pre| pre.opened.as_ref()?.path.clone());
                Some(Forced { by, path })
            }
        };
        let resource = p.resource();
        // A commit classifies the anchor before any burst concludes; the fallback anchors the
        // actuator's `chdir` at the path itself, and an anchor that is no directory fails its Effect.
        let anchor_kind = p.kind().unwrap_or(ResourceKind::Dir);
        // The exclude list's build-time canonical form, which `Profile::new` copies out verbatim.
        let exclude_strings = Arc::clone(p.exclude_strings());
        let anchor_path: Arc<Path> = self.tree.path_of(resource).unwrap_or_else(empty_path);
        let diff = LazyCell::new(|| Arc::new(p.net_diff()));
        // A copy of the registry's own list, inline-2 as its storage: the loop borrows `self.subs`
        // again, `&mut` to count each run.
        let sub_ids: SmallVec<[SubId; 2]> = self.subs.at(profile_id).into();
        let mut sub_runs: SmallVec<[SubRun; 2]> = SmallVec::new();
        for sub_id in sub_ids {
            let Some((name, spec, minted_by)) =
                self.subs.get(sub_id).and_then(|sub| match sub.reaction() {
                    Reaction::Spawn { params: SubParams { spawn, .. }, minted_by, .. } => {
                        Some((&sub.name, spawn, *minted_by))
                    }
                    Reaction::Mint { .. } => None,
                })
            else {
                // Neither a stale id nor a template reaches here: `sub_ids` is the registry's own
                // list, which nothing in this loop shrinks, and a template's Profile reconciles
                // before any emit. A breach degrades to a skip — a template must never fire — loud
                // in dev, never daemon-fatal in release.
                debug_assert!(
                    false,
                    "emit reached no firing Sub (sub = {sub_id:?}, profile = {profile_id:?})",
                );
                continue;
            };
            // Each Effect of this Sub takes the next correlation: its share is the `pushed` that
            // follow from here.
            let first = self.effect_correlations.upcoming();
            let effect_common = |correlation| EffectCommon {
                sub: sub_id,
                profile: profile_id,
                anchor: resource,
                correlation,
                forced: forced.is_some(),
                sub_name: name.clone(),
                program: Arc::clone(spec.program()),
                anchor_path: Arc::clone(&anchor_path),
                anchor_kind,
                exclude: Arc::clone(&exclude_strings),
            };
            let pushed: u32 = match spec.scope() {
                EffectScope::SubtreeRoot => {
                    let diff = spec.needs_diff().then(|| Arc::clone(&*diff));
                    out.push_effect(Effect::subtree(
                        effect_common(self.effect_correlations.next()),
                        diff,
                    ));
                    1
                }
                EffectScope::PerStableFile => {
                    let mut files: u32 = 0;
                    for (target, segment) in stable_file_targets(&mut self.tree, resource, &diff) {
                        out.push_effect(Effect::per_file(
                            effect_common(self.effect_correlations.next()),
                            target,
                            segment.clone(),
                            Arc::clone(&*diff),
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
            let sub = SubRef { id: sub_id, name: name.clone(), minted_by };
            out.diagnostics.push(Diagnostic::SubFired {
                sub: sub.clone(),
                profile: profile_id,
                count: len,
                forced: forced.clone(),
            });
            self.subs.record_fired(sub_id, len, now);
            sub_runs.push(SubRun::new(sub, first, len));
        }
        Run::new(sub_runs)
    }

    /// `sub`'s share of `profile_id`'s run ended as `end`, at `now`: the Sub keeps it
    /// ([`specter_core::SubRegistry::record_ended`]), and a share in which a command failed is a
    /// line, [`Diagnostic::RunFailed`], naming the watch as the fire captured it — the registry may
    /// no longer hold a watch removed while its commands ran.
    pub(crate) fn end_sub_run(
        &mut self, profile_id: ProfileId, sub: SubRef, end: RunEnd, now: Instant,
        out: &mut StepOutput,
    ) {
        self.subs.record_ended(sub.id, end, now);
        if let Some(failures) = end.failures {
            out.diagnostics.push(Diagnostic::RunFailed {
                sub,
                profile: profile_id,
                commands: end.commands,
                failures,
            });
        }
    }

    /// Move `profile_id`'s baseline to its view, but for what its live burst keeps
    /// ([`specter_core::Profile::rebase_baseline`]), read under the anchor's path. A live Profile's
    /// anchor resolves one; where it would not, nothing could key what is kept, and the baseline is
    /// left as it is rather than moved over it.
    pub(crate) fn rebase_baseline(&mut self, profile_id: ProfileId) {
        let Some(p) = self.profiles.get_mut(profile_id) else {
            return;
        };
        let Some(base) = self.tree.path_of(p.resource()) else {
            debug_assert!(
                false,
                "a live Profile's anchor resolves a path (profile = {profile_id:?})"
            );
            return;
        };
        p.rebase_baseline(&base);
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
            let segment = entry.segment.as_str();
            lookup_descendant(tree, anchor, segment)
                .or_else(|| ensure_descendant(tree, anchor, segment, entry.kind))
                .map(|resource| (resource, &entry.segment))
        })
}
