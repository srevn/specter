//! Profile-claim helpers: the edges that install and release a Profile's Resource-side claims.
//!
//! A Profile holds at most four Resource-side claims, each keyed by a distinct [`ContribKey`] variant
//! in the per-Resource contributions map (`specter-core/resource.rs`):
//!
//! 1. **Anchor.** `Profile.anchor_claim == AnchorClaim::Held` ⇒ the Profile contributes
//!    [`ContribKey::Anchor`] at `Profile.resource` with mask `Profile.events`.
//! 2. **Watch-root parent.** `Profile.watch_root_parent = Some(parent)` ⇒ the Profile contributes
//!    [`ContribKey::WatchRootParent`] at `parent` with mask `STRUCTURE`.
//! 3. **Descent prefix.** `Profile.state = Pending(d)` ⇒ the Profile contributes
//!    [`ContribKey::DescentPrefix`] at `d.current_prefix` with mask `STRUCTURE`.
//! 4. **Covered descendants.** Claimed per slot as a graft's entries join the view, and released by
//!    [`crate::graft::release_deleted`] as they leave it or at teardown (`release_descendant_claim`);
//!    each contribution is keyed by [`ContribKey::Descendant`].
//!
//! A claim's flag and its contribution are written together, by one edge per direction. The anchor
//! and watch-root parent claims install here, beside their releases, when the anchor goes live. The
//! descent prefix installs with the descent's own entry and advance, the descendants with each
//! graft's diff; both release here too, because teardown (`reap_profile`, `discard_anchor_state`)
//! crosses every claim at once.
//!
//! A release gives back the claim, never the slot. While the Profile lives its anchor's slot holds
//! every ancestor, the parent and any descent prefix among them, and `reap_profile`'s reap of the
//! anchor at detach cascades up through them; a covered descendant's slot goes with its entry
//! ([`crate::graft::release_deleted`]).
//!
//! The contribution map is the source of truth for refcounting; attribution is by key, not by
//! registry walk, so a flag and its `claim_watch` / `release_watch` can be written in either order.
//! This module writes the flag first throughout, one order for every helper.
//!
//! Each helper is **idempotent**: a flag already in the edge's target state ⇒ no-op, so it is safe
//! to call from any site without first checking the claim.

use crate::Engine;
use crate::graft::release_deleted;
use crate::output::StepOutput;
use crate::transitions::ParkNarration;
use crate::watch::{claim_watch, release_watch};
use specter_core::{
    AnchorClaim, ClassSet, ContribKey, DescentState, Diff, ProfileId, ResourceRole, TreeSnapshot,
};

impl Engine {
    /// Install the Profile's anchor claim: [`AnchorClaim::Held`] and its [`ContribKey::Anchor`]
    /// contribution at `Profile.resource`, at the Profile's `events` mask — one edge, the mirror of
    /// [`Self::release_anchor_claim`]. Idempotent (flag already `Held` ⇒ no-op): this edge is the
    /// only writer of `Held`, so a held flag means its contribution stands.
    pub(crate) fn install_anchor_claim(&mut self, id: ProfileId, out: &mut StepOutput) {
        let Some(profile) = self.profiles.get_mut(id) else {
            return;
        };
        let AnchorClaim::None = profile.anchor_claim() else {
            return;
        };
        profile.install_anchor_claim_held();
        let (anchor, events) = (profile.resource(), profile.events());
        claim_watch(&mut self.tree, anchor, ContribKey::Anchor(id), events, out);
    }

    /// Release the Profile's anchor claim if held. Idempotent (flag already `None` ⇒ no-op).
    pub(crate) fn release_anchor_claim(&mut self, id: ProfileId, out: &mut StepOutput) {
        let Some(profile) = self.profiles.get_mut(id) else {
            return;
        };
        let AnchorClaim::Held = profile.anchor_claim() else {
            return;
        };
        profile.release_anchor_claim_now();
        let anchor = profile.resource();
        release_watch(&mut self.tree, anchor, ContribKey::Anchor(id), out);
    }

    /// Install the Profile's watch-root parent claim: a [`ContribKey::WatchRootParent`] contribution
    /// at the anchor's parent slot, cached on `Profile.watch_root_parent` so the release needs no
    /// re-derivation. The claim is engine infrastructure — the parent's watch is what sees the anchor
    /// itself deleted or renamed — so it subscribes `STRUCTURE` whatever the Sub's mask. Installed
    /// wherever the anchor goes live, beside the anchor claim. A root anchor has no parent in the
    /// Tree and gets no claim; root rename detection is then unavailable.
    ///
    /// **Idempotent across recovery.** Anchor loss keeps this claim (it is the recovery channel),
    /// so a recovery descent's terminus finds the cache already naming the parent and adds nothing:
    /// the anchor slot's `(parent, segment)` identity is write-once, so a cached parent is always
    /// this one.
    ///
    /// **Anchor sourced from owner state.** The anchor is read back via
    /// [`specter_core::Profile::resource`] rather than taken as a parameter: the slot is the
    /// Profile's own identity axis, write-once for its lifetime, so a caller passing the wrong anchor
    /// is unrepresentable.
    ///
    /// The parent's role tag flips from `DescentScaffold` to `WatchRootParent`; a `User` parent stays
    /// `User` (a real role is never demoted). The tag is metadata — retention runs through the
    /// contribution.
    ///
    /// This parent-edge channel is what makes `rm -rf anchor` survivable: the anchor re-materialises
    /// via descent, and its return is measured against the baseline the loss left.
    pub(crate) fn install_watch_root_parent_claim(&mut self, id: ProfileId, out: &mut StepOutput) {
        let Some(profile) = self.profiles.get_mut(id) else {
            return;
        };
        let Some(parent) = self.tree.parent(profile.resource()) else {
            return;
        };
        if profile.watch_root_parent() == Some(parent) {
            return;
        }
        profile.set_watch_root_parent(parent);
        self.tree.promote_scaffold(parent, ResourceRole::WatchRootParent);
        claim_watch(
            &mut self.tree,
            parent,
            ContribKey::WatchRootParent(id),
            ClassSet::STRUCTURE,
            out,
        );
    }

    /// Release the Profile's watch-root parent contribution if held. Idempotent.
    pub(crate) fn release_watch_root_parent_claim(
        &mut self, profile: ProfileId, out: &mut StepOutput,
    ) {
        // `take_watch_root_parent` reads and clears the cached id in one move, under one `get_mut`.
        let Some(parent) =
            self.profiles.get_mut(profile).and_then(specter_core::Profile::take_watch_root_parent)
        else {
            return;
        };

        release_watch(&mut self.tree, parent, ContribKey::WatchRootParent(profile), out);
    }

    /// Release the Profile's descent prefix `watch_demand` contribution if `Pending`. Parks the
    /// Profile through [`Engine::park_profile`] — a torn-down descent is an anchorless terminal,
    /// and the park's typed state keeps every `Idle` consumer (overflow re-Seed, attach join, burst
    /// routing) from mistaking it for a healthy rest; `narration` distinguishes the operational
    /// teardowns (watch rejection, root-vanish abandon, walker-contract abandon — each narrating
    /// one [`specter_core::Diagnostic::ProfileParked`] inside the helper, so the three callers cannot
    /// drift apart) from `reap_profile`'s same-step teardown (silent — the reap narrates instead).
    /// Idempotent (non-Pending ⇒ no-op); safe in any counter state.
    ///
    /// **Cancel-first contract.** Callers that may have an in-flight probe (e.g., `reap_profile`,
    /// `refuse` descent purge) MUST invoke [`Engine::cancel_owner_probe`] before this helper.
    /// `ProbeSlot`'s Drop tripwire enforces this structurally: the park transition below drops the
    /// prior `Pending(DescentState)`, and an armed descent slot reaching that drop panics in every
    /// build — its orphaned correlation would otherwise stale-detect its own response. The discard
    /// *is* the enforcement site; no local witness is needed.
    pub(crate) fn release_descent_prefix_claim(
        &mut self, profile: ProfileId, narration: ParkNarration, out: &mut StepOutput,
    ) {
        let Some(prefix) = self.descent_state(profile).map(DescentState::current_prefix) else {
            return;
        };

        // The cancel-first contract is enforced here: the park's transition drops the prior
        // `Pending(DescentState)`; an armed descent slot trips `ProbeSlot`'s Drop tripwire.
        self.park_profile(profile, narration, out);

        release_watch(&mut self.tree, prefix, ContribKey::DescentPrefix(profile), out);
    }

    /// Release every per-descendant contribution this Profile holds — the fourth member of the claim
    /// quartet, completing the symmetry with the three single-resource helpers above.
    ///
    /// **Take-and-apply.** Atomically takes `Profile::view` (sets to `None`), synthesises a
    /// wholesale-deletion [`Diff`] over the taken snapshot via [`Diff::all_deleted`], and feeds it
    /// to [`crate::graft::release_deleted`] (which releases each slot's [`ContribKey::Descendant`]
    /// contribution by explicit key, then reaps any slot left with no remaining anchors).
    ///
    /// **Idempotent.** `view().is_none()` ⇒ no-op. A second invocation in the same step finds `None`
    /// after the first call's `take`. Pending Profiles (no view by invariant) and File-anchored
    /// Profiles (`TreeSnapshot::File`, no descendants) short-circuit on the dispatch.
    ///
    /// **Sole call sites.** [`Engine::reap_profile`] and [`Engine::discard_anchor_state`] (reached
    /// through the `lose_anchor` coordinator in `transitions.rs`). Completes the four-claim release
    /// symmetry: the three 1-to-1 claims (anchor / watch-root parent / descent prefix) plus the
    /// 1-to-N descendant claims encoded in `Profile::view`.
    pub(crate) fn release_descendant_claim(&mut self, id: ProfileId, out: &mut StepOutput) {
        let Some(profile) = self.profiles.get_mut(id) else {
            return;
        };
        let anchor = profile.resource();
        // The view is taken whatever it holds, so a later call finds `None`. File-anchored Profiles
        // hold no descendant claims (a Leaf has no descendants); the Dir arm is the only contributor.
        let Some(TreeSnapshot::Dir(listing)) = profile.take_view() else {
            return;
        };
        release_deleted(&Diff::all_deleted(&listing), id, anchor, &mut self.tree, out);
    }

    /// Discard every anchor-derived state when the anchor is lost or kernel-rejected: no claim, no
    /// snapshot, no cached kind. Recovery is a descent at
    /// [`specter_core::Profile::watch_root_parent`] ending in `Engine::dispatch_descent_ok`'s anchor
    /// branch (which re-classifies `kind` from the parent's directory listing) — entered immediately
    /// by the observed-loss coordinator's descend wrapper (`Engine::lose_anchor_to_descent`), or,
    /// for the probe-`Failed` / watch-rejection terminals that park (`Engine::lose_anchor_to_park`),
    /// by a later recovery trigger → `Engine::retry_anchor`.
    ///
    /// **Cleared.**
    /// - The anchor classification (the kind ⊕ the view) collapses to `Unclassified` via
    ///   [`specter_core::Profile::clear_anchor_classification`]. [`Engine::release_descendant_claim`]
    ///   has already `take()`d the live view before this helper runs, so the collapse only has the
    ///   kind discriminant left to reset. The kind must reset because the anchor's on-disk shape
    ///   may have changed across the lost→recovered cycle and a stale discriminant would misroute
    ///   the next Seed burst's probe-shape dispatch: `Unclassified` makes `start_seed_burst` fall
    ///   through to its `Subtree` arm, and a kind-mismatched `Vanished` then routes through the
    ///   normal descent-recovery path in either direction (`Some(File)` against a now-Dir slot is
    ///   the case that would otherwise misroute as `AnchorFile` and waste a round-trip).
    /// - `Profile.anchor_claim = AnchorClaim::None` — via [`Engine::release_anchor_claim`].
    ///
    /// **Preserved — by design.**
    /// - `Profile.watch_root_parent` — the recovery channel. Releasing it here would close
    ///   auto-recovery on anchor reappearance; only `reap_profile` and `refuse`'s parent purge clear
    ///   it.
    /// - The baseline ([`specter_core::Profile::baseline`]): the anchor's return is measured against
    ///   it.
    /// - All other fields (`events`, `has_per_file_fds`, `config*`, `resource`, `settle*`). The
    ///   deferred-reap directive rides on `ProfileState::Active`'s payload via
    ///   [`specter_core::BurstFinish`], so its preservation across recovery is part of `state`'s
    ///   preservation (the helper does not write `state`).
    ///
    /// **Pre-condition.** The owner's probe slot must already be disarmed. The sole caller,
    /// `lose_anchor`, invokes [`Engine::cancel_owner_probe`] first (a no-op on the response-dispatch
    /// routes, whose slot `on_probe_response` already disarmed). The helper does not call
    /// `cancel_owner_probe` itself — matches the `release_*_claim` cancel-first contract.
    ///
    /// **Idempotence.** Each step short-circuits on already-cleared state: `release_descendant_claim`
    /// finds `view().is_none()` and returns; `clear_anchor_classification` on an
    /// already-`Unclassified` anchor rewrites it; `release_anchor_claim` sees `AnchorClaim::None`
    /// and short-circuits.
    ///
    /// **Snapshot-shape coherence is structural.** The anchor sum's discriminant *is* the kind, so
    /// `view = Some(K) ⇒ kind == Some(K)` cannot be violated by any representable value — there is
    /// no separate kind/view pair to keep in agreement.
    /// [`specter_core::Profile::clear_anchor_classification`] (step 2) collapses the classification
    /// to `Unclassified` in one move; it runs synchronously inside one `Engine::step` under `&mut
    /// self`, so no reader observes an intermediate.
    ///
    /// **Sole call site.** `lose_anchor` in `transitions.rs` — the anchor-loss coordinator every
    /// observed-loss route (anchor-terminal event, the six probe vanished/failed dispatches, the
    /// kind-mismatch certifier arm, the watch-rejection purge) funnels through. **Not** called by
    /// [`Engine::reap_profile`] — the reap path performs the same two release calls inline rather
    /// than via this helper. "Profile dies" has no next Seed burst, so resetting the classification
    /// would be wasted on a struct about to drop; see `reap_profile`'s rustdoc for the asymmetry
    /// rationale.
    ///
    /// **No carrier-count bookkeeping.** `Profile::is_nonsteady` is a pure state predicate (`Pending
    /// ∨ Parked`); this coordinator writes no `state`, so the anchor clears below cannot move the
    /// count — the caller's eventual park / descent entry records its own edge through the
    /// `ProfileMap` chokepoints.
    pub(crate) fn discard_anchor_state(&mut self, id: ProfileId, out: &mut StepOutput) {
        // Order:
        //   1. release_descendant_claim runs first: it `take()`s the view, whose snapshot names every
        //      descendant contribution to release — step 2's collapse drops the view, so the reverse
        //      order would leak them.
        //   2. clear_anchor_classification collapses File/Dir → Unclassified; the baseline stands.
        //   3. release_anchor_claim's place is free — its contribution is released by key — and it
        //      runs last.
        self.release_descendant_claim(id, out);

        if let Some(profile) = self.profiles.get_mut(id) {
            profile.clear_anchor_classification();
        }

        self.release_anchor_claim(id, out);

        // Coordinator-exit coherence tripwire, symmetric with `Profile::materialize_anchor`'s. The
        // classification collapse above is structural, but a future regression that reordered these
        // steps or left the Profile classified / still holding the anchor claim while `Pending` would
        // trip here at the write site rather than latently at the next dispatch or reap.
        if let Some(profile) = self.profiles.get(id) {
            profile.debug_assert_anchor_coherent();
        }
    }
}

#[cfg(test)]
mod tests {
    //! The claims' edges, and an anchor's loss (`Engine::discard_anchor_state`): which of a Profile's
    //! fields it clears on each Profile it reaches, which it keeps, the lifetime-fixed ones
    //! (`events_union`, `has_per_file_fds`) among them, and that a second loss changes nothing.

    use crate::Engine;
    use crate::input::Input;
    use crate::output::StepOutput;
    use crate::testkit::{
        Harness, MAX_SETTLE, PRESSURE, anchor_request, attach, refused, seed_to_idle,
    };
    use crate::watch::WatchOp;
    use specter_core::testkit::{covered_at, dir_snapshot_nested};
    use specter_core::{
        AnchorClaim, Baseline, ClassSet, FsEvent, Profile, ProfileId, ResourceId, ResourceKind,
        ResourceRole, SubAttachAnchor, SubAttachRequest, SubId, SubtreeScan, TreeSnapshot,
    };
    use std::path::PathBuf;
    use std::time::{Duration, Instant};

    /// Build an Engine + a Profile materialised at `root`. Returns the `(SubId, ProfileId, anchor_id,
    /// parent_id)` tuple. The anchor sits under a parent slot so `watch_root_parent` is set; both
    /// are Dir; `events = ClassSet::EMPTY` keeps `has_per_file_fds = false`.
    fn engine_with_materialised_profile(
        events: ClassSet,
    ) -> (Engine, SubId, ProfileId, ResourceId, ResourceId) {
        let mut engine = Engine::new();
        let parent = engine.tree_mut().ensure_root("var", ResourceRole::User);
        engine.tree_mut().set_kind(parent, ResourceKind::Dir);
        let anchor = engine
            .tree_mut()
            .ensure_child(parent, "log", ResourceRole::User)
            .expect("test live parent");
        engine.tree_mut().set_kind(anchor, ResourceKind::Dir);

        let t0 = Instant::now();
        let (sub, profile) = attach(
            &mut engine,
            "watch",
            SubAttachAnchor::Resource(anchor),
            SubtreeScan::builder().build(),
            events,
            MAX_SETTLE,
            t0,
        );

        // Drive the cold Seed through its quiescence proof so the view and the baseline pin to the
        // empty-dir observation.
        let _ = seed_to_idle(&mut engine, profile, &dir_snapshot_nested(&[]), t0);

        (engine, sub, profile, anchor, parent)
    }

    #[test]
    fn discard_anchor_state_clears_kind_view_anchor_claim() {
        let (mut engine, _sub, profile, _anchor, _parent) =
            engine_with_materialised_profile(ClassSet::EMPTY);

        // Pre-condition.
        let baseline = {
            let live = engine.profiles().get(profile).expect("Profile lives");
            assert_eq!(live.kind(), Some(ResourceKind::Dir));
            assert!(matches!(live.baseline(), Baseline::Snapshot(_)));
            assert!(live.view().is_some());
            assert_eq!(live.anchor_claim(), AnchorClaim::Held);
            live.baseline().clone()
        };

        let mut out = StepOutput::default();
        engine.discard_anchor_state(profile, &mut out);

        let live = engine.profiles().get(profile).expect("Profile lives");
        assert!(live.kind().is_none(), "kind cleared");
        assert_eq!(live.baseline(), &baseline, "baseline kept across the loss");
        assert!(live.view().is_none(), "view taken by descendant release");
        assert_eq!(live.anchor_claim(), AnchorClaim::None, "anchor claim released");
    }

    #[test]
    fn discard_anchor_state_preserves_watch_root_parent() {
        let (mut engine, _sub, profile, _anchor, parent) =
            engine_with_materialised_profile(ClassSet::EMPTY);
        assert_eq!(engine.profiles().get(profile).unwrap().watch_root_parent(), Some(parent));

        let mut out = StepOutput::default();
        engine.discard_anchor_state(profile, &mut out);

        assert_eq!(
            engine.profiles().get(profile).unwrap().watch_root_parent(),
            Some(parent),
            "recovery channel preserved across anchor loss",
        );
        // Parent's watch_demand still carries this Profile's STRUCTURE contribution —
        // discard_anchor_state never releases the `WatchRootParent` key.
        assert!(
            engine.tree().get(parent).is_some_and(|r| r.watch_demand() >= 1),
            "parent watch_demand preserved",
        );
    }

    #[test]
    fn discard_anchor_state_idempotent() {
        let (mut engine, _sub, profile, _anchor, _parent) =
            engine_with_materialised_profile(ClassSet::EMPTY);
        let mut out = StepOutput::default();
        engine.discard_anchor_state(profile, &mut out);

        let after_first = {
            let live = engine.profiles().get(profile).expect("Profile lives");
            (
                live.kind(),
                matches!(live.baseline(), Baseline::Snapshot(_)),
                live.view().is_some(),
                live.anchor_claim(),
            )
        };

        let mut out2 = StepOutput::default();
        engine.discard_anchor_state(profile, &mut out2);

        let after_second = {
            let live = engine.profiles().get(profile).expect("Profile lives");
            (
                live.kind(),
                matches!(live.baseline(), Baseline::Snapshot(_)),
                live.view().is_some(),
                live.anchor_claim(),
            )
        };

        assert_eq!(after_first, after_second, "second invocation observes the same Profile state");
        assert!(
            out2.watch_ops.is_empty() && out2.probe_ops().is_empty(),
            "second invocation emits no ops; got watch_ops={:?} probe_ops={:?}",
            out2.watch_ops,
            out2.probe_ops(),
        );
    }

    #[test]
    fn discard_anchor_state_no_op_on_already_lost_profile() {
        let (mut engine, _sub, profile, _anchor, _parent) =
            engine_with_materialised_profile(ClassSet::EMPTY);
        let mut first_out = StepOutput::default();
        engine.discard_anchor_state(profile, &mut first_out);

        // Second call against a fully-cleared Profile — no ops, no diagnostics.
        let mut out = StepOutput::default();
        engine.discard_anchor_state(profile, &mut out);

        assert!(out.watch_ops.is_empty(), "no watch ops; got {:?}", out.watch_ops);
        assert!(out.probe_ops().is_empty(), "no probe ops; got {:?}", out.probe_ops());
        assert!(out.diagnostics.is_empty(), "no diagnostics; got {:?}", out.diagnostics);
        assert!(out.effects().is_empty());
    }

    #[test]
    fn discard_anchor_state_preserves_events_union_and_per_file_fds() {
        // events_union and has_per_file_fds are invariant for the Profile's lifetime under the
        // events-folds-into-config_hash discipline; the helper must not touch them.
        let (mut engine, _sub, profile, _anchor, _parent) =
            engine_with_materialised_profile(ClassSet::CONTENT);
        let (events_before, fds_before) = {
            let live = engine.profiles().get(profile).expect("Profile lives");
            (live.events(), live.has_per_file_fds())
        };
        assert_eq!(events_before, ClassSet::CONTENT);
        assert!(fds_before, "CONTENT events ⇒ per-file FDs enabled");

        let mut out = StepOutput::default();
        engine.discard_anchor_state(profile, &mut out);

        let live = engine.profiles().get(profile).expect("Profile lives");
        assert_eq!(live.events(), events_before, "events_union invariant");
        assert_eq!(live.has_per_file_fds(), fds_before, "has_per_file_fds invariant");
    }

    #[test]
    fn discard_anchor_state_walks_descendants_and_releases_their_demand() {
        // Materialise a Profile with a Dir child; verify the per-descendant contribution is released
        // by the helper.
        let mut engine = Engine::new();
        let anchor = engine.tree_mut().ensure_root("src", ResourceRole::User);
        engine.tree_mut().set_kind(anchor, ResourceKind::Dir);

        let t0 = Instant::now();
        let (sub, profile) = attach(
            &mut engine,
            "watch",
            SubAttachAnchor::Resource(anchor),
            SubtreeScan::builder().build(),
            ClassSet::EMPTY,
            MAX_SETTLE,
            t0,
        );
        let _ = seed_to_idle(
            &mut engine,
            profile,
            &dir_snapshot_nested(&[("nested", covered_at(1, &[]))]),
            t0,
        );

        // Confirm the child slot is materialised + watched.
        let nested = engine.tree().find(Some(anchor), "nested").expect("child slot");
        assert!(
            engine.tree().get(nested).is_some_and(|r| r.watch_demand() >= 1),
            "child watch_demand bumped by graft",
        );

        let mut out = StepOutput::default();
        engine.discard_anchor_state(profile, &mut out);

        // Child's contribution from this Profile released; the slot may even have been reaped if no
        // other claimers remain. Either way, its watch_demand drops to 0.
        let child_demand =
            engine.tree().get(nested).map_or(0, specter_core::Resource::watch_demand);
        assert_eq!(child_demand, 0, "descendant contribution released after discard_anchor_state");
        let _ = sub;
    }

    /// Anchor-loss mid-burst with a descendant named: a refusal at the anchor cleanly reaps the
    /// descendant slot with the kernel-watch protocol balanced — exactly one `Unwatch(b)` closes
    /// the descendant's watch, the slot reaps, and the Profile reverts to anchor-loss state.
    ///
    /// Lifecycle reproduced:
    /// 1. Profile P at `/a` (Dir), STRUCTURE-only, with materialised descendant `/a/b` (Dir) —
    ///    `b.watch_demand == 1`.
    /// 2. `FsEvent` at `/a` ⇒ `start_standard_burst` ⇒ `Active(PreFire(Batching))`.
    /// 3. `FsEvent` at `/a/b` mid-Batching ⇒ `note` names `b`'s path in the burst.
    /// 4. A refused watch op on the anchor ⇒ `refuse` ⇒ `lose_anchor(P)` ⇒ `discard_anchor_state(P)`
    ///    ⇒ `release_descendant_claim(P)` walks the snapshot ⇒ `release_watch(b)`: the last
    ///    contribution drains (emits `WatchOp::Unwatch { resource: b }`), then `try_reap` removes
    ///    the slot.
    #[test]
    fn release_descendant_claim_clean_reaps_dirty_descendant() {
        // Materialise P at /a with Dir descendant /a/b. STRUCTURE-only ⇒ `has_per_file_fds = false`,
        // so the descendant clause's Dir branch is the contribution this exercises.
        let mut engine = Engine::new();
        let anchor = engine.tree_mut().ensure_root("a", ResourceRole::User);
        engine.tree_mut().set_kind(anchor, ResourceKind::Dir);

        let t0 = Instant::now();
        let (_, profile) = attach(
            &mut engine,
            "watch",
            SubAttachAnchor::Resource(anchor),
            SubtreeScan::builder().build(),
            ClassSet::STRUCTURE,
            MAX_SETTLE,
            t0,
        );

        // Seed-Ok response materialises descendant /a/b as a Dir.
        let seeded = dir_snapshot_nested(&[("b", covered_at(7, &[]))]);
        let _ = seed_to_idle(&mut engine, profile, &seeded, t0);
        let b = engine.tree().find(Some(anchor), "b").expect("b materialised");
        assert_eq!(
            engine.tree().get(b).unwrap().watch_demand(),
            1,
            "descendant b carries P's STRUCTURE contribution",
        );

        // FsEvent at the anchor opens a Standard burst (Idle → Active).
        engine.step(
            Input::FsEvent { resource: anchor, event: FsEvent::Changed(ClassSet::STRUCTURE) },
            Instant::now(),
        );

        // FsEvent at the descendant mid-Batching: `note` names `b` in the burst, which its next read
        // reads; assert it concretely.
        engine.step(
            Input::FsEvent { resource: b, event: FsEvent::Changed(ClassSet::STRUCTURE) },
            Instant::now(),
        );
        {
            let live = engine.profiles().get(profile).expect("Profile lives");
            let burst = match live.state() {
                specter_core::ProfileState::Active(
                    specter_core::ActiveBurst::PreFire(burst),
                    _,
                ) => burst,
                other => panic!("expected Active(PreFire) mid-burst, got {other:?}"),
            };
            assert!(
                matches!(burst.phase, specter_core::PreFirePhase::Batching { .. }),
                "descendant event keeps the burst Batching",
            );
            let path_b = engine.tree().path_of(b).expect("b path resolves");
            assert!(
                burst.named.chains().contains(&path_b),
                "the burst is told b's path, a chain its closing read reads",
            );
        }

        // WatchOpRejected on the anchor: the abnormal-end path through lose_anchor →
        // discard_anchor_state → release_descendant_claim → release_watch(b); the test reaching its
        // asserts is itself the no-panic witness.
        let purge_out = engine.step(refused(anchor, PRESSURE), Instant::now());

        // Clean reap: the single-contributor descendant slot is gone.
        assert!(
            engine.tree().get(b).is_none(),
            "descendant b reaped after delete_child + try_reap"
        );

        // The kernel-watch protocol stays balanced: exactly one Unwatch(b), no other op references
        // the reaped descendant.
        let unwatch_b = purge_out
            .watch_ops
            .iter()
            .filter(|op| matches!(op, WatchOp::Unwatch { resource } if *resource == b))
            .count();
        assert_eq!(
            unwatch_b, 1,
            "exactly one Unwatch(b) closes b's watch; got {:?}",
            purge_out.watch_ops,
        );

        // Profile reverts to anchor-loss state: anchor_claim and kind cleared, the baseline kept,
        // watch_root_parent preserved (the recovery channel — but the anchor is a root in this
        // fixture, so `watch_root_parent` is None throughout).
        let live = engine.profiles().get(profile).expect("Profile lives");
        assert_eq!(live.anchor_claim(), AnchorClaim::None);
        assert!(live.kind().is_none());
        assert_eq!(
            live.baseline(),
            &Baseline::Snapshot(TreeSnapshot::Dir(seeded)),
            "baseline kept across the loss",
        );
        assert!(live.view().is_none());

        // The purge's loss wrapper finished the burst and parked the anchorless Profile.
        assert!(matches!(live.state(), specter_core::ProfileState::Parked));
    }

    /// The anchor claim's two edges are mirrors and both idempotent. Release flips a materialised
    /// `Held` to `None` and drops the anchor's contribution; a second release changes nothing and
    /// emits no watch op (its guard reads the flag). Install restores `Held` with the contribution
    /// at the Profile's mask — the anchor's union is the Profile's own again — and a second install
    /// changes nothing either: the flag says the contribution stands.
    #[test]
    fn anchor_claim_edges_are_mirrors_and_idempotent() {
        let (mut engine, _sub, profile, anchor, _parent) =
            engine_with_materialised_profile(ClassSet::CONTENT);
        let claim = |e: &Engine| e.profiles().get(profile).unwrap().anchor_claim();
        assert_eq!(claim(&engine), AnchorClaim::Held, "fixture materialised the anchor");

        let mut out = StepOutput::default();
        engine.release_anchor_claim(profile, &mut out);
        assert_eq!(claim(&engine), AnchorClaim::None, "release flips Held → None");
        assert_eq!(engine.tree().get(anchor).unwrap().watch_demand(), 0);

        let mut out = StepOutput::default();
        engine.release_anchor_claim(profile, &mut out);
        assert_eq!(claim(&engine), AnchorClaim::None, "a second release stays None");
        assert!(out.watch_ops.is_empty(), "a second release emits nothing: {:?}", out.watch_ops);

        let mut out = StepOutput::default();
        engine.install_anchor_claim(profile, &mut out);
        assert_eq!(claim(&engine), AnchorClaim::Held, "install flips None → Held");
        let slot = engine.tree().get(anchor).unwrap();
        assert_eq!(slot.watch_demand(), 1, "install adds the contribution with the flag");
        assert_eq!(slot.events_union(), ClassSet::CONTENT, "at the Profile's mask");

        let mut out = StepOutput::default();
        engine.install_anchor_claim(profile, &mut out);
        assert_eq!(engine.tree().get(anchor).unwrap().watch_demand(), 1);
        assert!(out.watch_ops.is_empty(), "a second install emits nothing: {:?}", out.watch_ops);
    }

    /// One refusal at an anchor two Profiles share runs the anchor's loss for each claimer, which
    /// clears the kind each cached: a recovery reads the anchor afresh, whatever comes back under
    /// its name.
    #[test]
    fn anchor_claim_purged_for_two_profiles_clears_kind_on_both() {
        let mut harness = Harness::new(["/src/"]);
        // Q's bound gives it a Profile of its own on the same anchor.
        for (name, max_settle) in [("P", MAX_SETTLE), ("Q", MAX_SETTLE + Duration::from_secs(1))] {
            let anchor = SubAttachAnchor::Path(PathBuf::from("/src"));
            harness.attach(SubAttachRequest {
                events: ClassSet::CONTENT,
                max_settle,
                ..anchor_request(name, anchor)
            });
            harness.read(name);
        }
        let profiles = [harness.watch("P").profile(), harness.watch("Q").profile()];
        let kinds = |harness: &Harness| {
            profiles.map(|id| harness.engine().profiles.get(id).and_then(Profile::kind))
        };
        assert_eq!(kinds(&harness), [Some(ResourceKind::Dir); 2]);

        // An overflow reseeds both, and their anchor's watch, asked for again, is refused.
        harness.refuse_next("/src", PRESSURE);
        harness.step(Input::SensorOverflow);

        assert_eq!(kinds(&harness), [None; 2]);
    }

    /// A recovery descent's terminus re-installs the watch-root parent claim on a Profile whose claim
    /// outlived the anchor's loss: the cache already names the parent, so the install adds no second
    /// contribution and emits nothing.
    #[test]
    fn watch_root_parent_claim_install_is_idempotent_across_recovery() {
        let (mut engine, _sub, profile, _anchor, parent) =
            engine_with_materialised_profile(ClassSet::EMPTY);
        assert_eq!(engine.profiles().get(profile).unwrap().watch_root_parent(), Some(parent));
        assert_eq!(engine.tree().get(parent).unwrap().watch_demand(), 1);

        let mut out = StepOutput::default();
        engine.install_watch_root_parent_claim(profile, &mut out);
        assert_eq!(
            engine.tree().get(parent).unwrap().watch_demand(),
            1,
            "no second bump on the cached parent",
        );
        assert!(out.watch_ops.is_empty(), "no Watch op re-emitted: {:?}", out.watch_ops);
    }
}
