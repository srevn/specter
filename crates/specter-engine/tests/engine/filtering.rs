//! Engine-level integration tests for the event-filtering primitive. Each test exercises the
//! user-facing invariants without spinning up a real kqueue: the entry filter, the mask-fork (mask
//! ∈ `config_hash`), the anchor's departure past the filter, the descent-prefix STRUCTURE-only
//! contribution, and the per-file watches a default mask asks for (`subtree-root` × default events
//! ⇒ `has_per_file_fds` ⇒ a watch on each covered Leaf).
//!
//! Where the equivalent shape lives in `transitions.rs`'s tests, this file is the **integration**
//! counterpart — exercising whole-Engine flows (attach → Seed-Ok → `FsEvent` → optional Effect)
//! rather than dispatch handlers in isolation.

use super::assert_seed_verifying;
use specter_core::testkit::{
    anchor_ok, covered_at, dir_snapshot, dir_snapshot_nested, file_leaf, leaf, proven,
};
use specter_core::{
    AnchorClaim, Baseline, BurstFinish, ClassSet, Departure, Diagnostic, DirMetadata, DirSnapshot,
    EntryKind, FsEvent, FsIdentity, Input, ProbeFailure, ProbeOutcome, ProfileId, ProfileState,
    ResourceId, ResourceKind, ResourceRole, SubAttachAnchor, SubtreeScan, TreeSnapshot, WatchOp,
};
use specter_engine::Engine;
use specter_engine::testkit::{
    MAX_SETTLE, SETTLE, anchor_dir, answer_probe, attach, attach_returning,
    complete_effect_to_rebasing, conclude_with, drain_due, pre_place_dir, seed_to_idle,
    seed_to_idle_with,
};
use std::collections::BTreeMap;
use std::num::NonZeroU32;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, UNIX_EPOCH};

// ───────────────────────────────────────────────────────────────────────
// DEFAULT_SUBTREE_ROOT enables per-file FDs
//
// `echo 'test' > file.txt` inside a subtree-root watched dir receives an event on the per-file FD
// (CONTENT class drives the translator to emit `NOTE_WRITE | NOTE_EXTEND` on every covered Leaf),
// the burst fires, the probe runs, the diff classifies the file as Modified, and the user's command
// runs.
//
// At engine level this manifests as: a `subtree-root` Sub with default events (`STRUCTURE | CONTENT`)
// drives `has_per_file_fds = true`, so `graft`'s claims emit a per-file `WatchOp::Watch` for every
// covered Leaf during reconciliation. The Watch op carries the Profile's mask (which translates
// downstream to `NOTE_WRITE | NOTE_EXTEND` on the file FD).
// ───────────────────────────────────────────────────────────────────────

#[test]
fn default_subtree_root_emits_per_file_watch_on_leaves() {
    let mut engine = Engine::new();
    let root = anchor_dir(&mut engine, "src");

    let t0 = Instant::now();
    let (_sub, profile, _attach_out) = attach_returning(
        &mut engine,
        "build",
        SubAttachAnchor::Resource(root),
        SubtreeScan::builder().build(),
        ClassSet::DEFAULT_SUBTREE_ROOT,
        MAX_SETTLE,
        t0,
    );

    // Default for SubtreeRoot ⇒ has_per_file_fds = true.
    assert!(
        engine.profiles().get(profile).unwrap().has_per_file_fds(),
        "default subtree-root mask (STRUCTURE|CONTENT) sets has_per_file_fds",
    );

    // Answer the cold Seed's walk with one File child. The commit grafts against prior=None ⇒
    // `Diff::all_created` pure-create path: with has_per_file_fds=true the File child gets a Watch
    // op on this very (first) response.
    assert_seed_verifying(&engine, profile);
    let snapshot = dir_snapshot(&[("file.txt", EntryKind::File, 1)]);
    let seed_out = answer_probe(&mut engine, profile, proven(snapshot), t0);

    // Resource was materialized.
    let file = engine.tree().find(Some(root), "file.txt").expect("file slot");

    // The seed response emits a Watch op for the per-file FD.
    let saw_per_file_watch = seed_out.watch_ops.iter().any(|op| match op {
        WatchOp::Watch { resource, events, .. } => {
            *resource == file && *events == ClassSet::DEFAULT_SUBTREE_ROOT
        }
        WatchOp::Unwatch { .. } => false,
    });
    assert!(
        saw_per_file_watch,
        "covered file leaf gets a Watch with the Profile's mask; got watch_ops = {:?}",
        seed_out.watch_ops,
    );
}

#[test]
fn structure_only_subtree_does_not_emit_per_file_watch() {
    // Negative case: a Sub explicitly requesting STRUCTURE only does NOT get per-file FDs. Confirms
    // `has_per_file_fds` is mask-driven, not scope-driven.
    let mut engine = Engine::new();
    let root = anchor_dir(&mut engine, "src");

    let t0 = Instant::now();
    let (_sub, profile, _attach_out) = attach_returning(
        &mut engine,
        "ls-only",
        SubAttachAnchor::Resource(root),
        SubtreeScan::builder().build(),
        ClassSet::STRUCTURE,
        MAX_SETTLE,
        t0,
    );

    assert!(
        !engine.profiles().get(profile).unwrap().has_per_file_fds(),
        "STRUCTURE-only mask leaves has_per_file_fds = false",
    );

    // The first Seed probe fires one settle window after attach.
    assert_seed_verifying(&engine, profile);
    let snapshot = dir_snapshot(&[("file.txt", EntryKind::File, 1)]);
    let seed_out = answer_probe(&mut engine, profile, proven(snapshot), t0);

    let file = engine.tree().find(Some(root), "file.txt").expect("file slot");
    let saw_per_file_watch = seed_out.watch_ops.iter().any(|op| match op {
        WatchOp::Watch { resource, .. } => *resource == file,
        WatchOp::Unwatch { .. } => false,
    });
    assert!(!saw_per_file_watch, "STRUCTURE-only Profile must not emit per-file Watch ops");
}

// ───────────────────────────────────────────────────────────────────────
// Two Subs with different masks fork separate Profiles
//
// `events` folds into `ProfileIdentity::config_hash`, so two Subs at the same resource that differ
// only on `events` partition into two distinct Profiles. This guards against the "Profile-union
// infection" problem: a chmod on a Sub asking only for CONTENT must not fire that Sub's command via
// the same Profile that handles a sibling Sub asking for METADATA.
// ───────────────────────────────────────────────────────────────────────

#[test]
fn two_subs_different_masks_fork_separate_profiles() {
    let mut engine = Engine::new();
    let root = anchor_dir(&mut engine, "build");

    let (_sub_a, profile_a) = attach(
        &mut engine,
        "make",
        SubAttachAnchor::Resource(root),
        SubtreeScan::builder().build(),
        ClassSet::CONTENT,
        MAX_SETTLE,
        Instant::now(),
    );
    let (_sub_b, profile_b) = attach(
        &mut engine,
        "audit",
        SubAttachAnchor::Resource(root),
        SubtreeScan::builder().build(),
        ClassSet::METADATA,
        MAX_SETTLE,
        Instant::now(),
    );

    assert_ne!(profile_a, profile_b, "Subs with distinct events forks fork into distinct Profiles");

    // Both Profiles record their own mask; the per-resource union contains both bits because both
    // contribute to the anchor.
    assert_eq!(engine.profiles().get(profile_a).unwrap().events(), ClassSet::CONTENT);
    assert_eq!(engine.profiles().get(profile_b).unwrap().events(), ClassSet::METADATA);
    assert_eq!(
        engine.tree().get(root).unwrap().events_union(),
        ClassSet::CONTENT | ClassSet::METADATA,
        "anchor's per-Resource union ORs both Profiles' contributions",
    );
    let _ = engine.cancel_all_probes();
}

// ───────────────────────────────────────────────────────────────────────
// Profile.events() is invariant across multi-Sub churn
//
// Two Subs at the same resource with identical (config, max_settle, events) share ONE Profile. The
// Profile's mask is fixed at construction and survives both a sibling join (the join does not
// re-derive it) and a sibling detach (the Profile lives while ≥1 Sub remains). Pins that the
// per-Profile mask is invariant under Sub churn.
// ───────────────────────────────────────────────────────────────────────

#[test]
fn profile_events_invariant_across_sub_attach_detach() {
    let mut engine = Engine::new();
    let root = anchor_dir(&mut engine, "src");

    let mask = ClassSet::CONTENT | ClassSet::METADATA;
    let scan = || SubtreeScan::builder().build();

    let (sub_a, profile_a) = attach(
        &mut engine,
        "a",
        SubAttachAnchor::Resource(root),
        scan(),
        mask,
        MAX_SETTLE,
        Instant::now(),
    );
    assert_eq!(
        engine.profiles().get(profile_a).unwrap().events(),
        mask,
        "fresh Profile records the attaching Sub's mask",
    );

    // A sibling with identical identity joins the SAME Profile.
    let (sub_b, profile_b) = attach(
        &mut engine,
        "b",
        SubAttachAnchor::Resource(root),
        scan(),
        mask,
        MAX_SETTLE,
        Instant::now(),
    );
    assert_eq!(profile_a, profile_b, "identical identity ⇒ one shared Profile");
    assert_eq!(
        engine.profiles().get(profile_a).unwrap().events(),
        mask,
        "the join does not re-derive events()",
    );

    // Detaching one sibling leaves the Profile alive (b still attached) with its mask unchanged.
    let _ = engine.step(Input::DetachSub(sub_a), Instant::now());
    let live = engine.profiles().get(profile_a).expect("Profile lives while ≥1 Sub remains");
    assert_eq!(live.events(), mask, "events() is invariant across a sibling detach");

    // The surviving Sub still belongs to that same Profile.
    assert_eq!(engine.subs().get(sub_b).unwrap().profile(), profile_a);
    let _ = engine.cancel_all_probes();
}

/// Two watches on one file, of a `content` and a `metadata` mask, share its slot, whose watch
/// registers both: a chmod at the anchor drives only the Profile whose mask holds `metadata`, and
/// the other drops it — at the anchor as below it
/// (`two_profiles_on_a_shared_slot_each_hear_their_own_classes`).
#[test]
fn chmod_only_fires_metadata_profile_not_content_profile() {
    let mut engine = Engine::new();
    let root = anchor_dir(&mut engine, "build.log");
    engine.tree_mut().set_kind(root, ResourceKind::File);
    let t0 = Instant::now();
    let [make, audit] =
        [("make", ClassSet::CONTENT), ("audit", ClassSet::METADATA)].map(|(name, mask)| {
            let at = SubAttachAnchor::Resource(root);
            let scan = SubtreeScan::builder().build();
            let (_, profile, _) =
                attach_returning(&mut engine, name, at, scan, mask, MAX_SETTLE, t0);
            let _ = seed_to_idle_with(
                &mut engine,
                profile,
                anchor_ok(file_leaf(EntryKind::File, 1)),
                t0,
            );
            profile
        });

    let out = engine.step(
        Input::FsEvent { resource: root, event: FsEvent::Changed(ClassSet::METADATA) },
        t0 + SETTLE,
    );
    assert!(
        out.diagnostics
            .iter()
            .any(|d| matches!(d, Diagnostic::EventClassDropped { profile: p, .. } if *p == make)),
        "the content watch drops the chmod at its own anchor: {:?}",
        out.diagnostics,
    );
    assert!(matches!(engine.profiles().get(make).unwrap().state(), ProfileState::Idle));
    assert!(
        matches!(engine.profiles().get(audit).unwrap().state(), ProfileState::Active(_, _)),
        "the metadata watch drives a burst",
    );
    let _ = engine.cancel_all_probes();
}

// ───────────────────────────────────────────────────────────────────────
// Descent prefix carries STRUCTURE-only mask
//
// Descent prefix watches register `events = {STRUCTURE}` regardless of the Sub's mask. The prefix
// is not the user's anchor; it's a transient artifact of the engine's descent state machine.
//
// We attach a Sub at a path whose anchor doesn't yet exist. The deepest existing prefix is bumped —
// its `events_union` should be STRUCTURE only, NOT the Sub's user mask.
// ───────────────────────────────────────────────────────────────────────

#[test]
fn descent_prefix_contributes_structure_only() {
    let mut engine = Engine::new();
    // Pre-existing /tmp; the Sub's anchor /tmp/build/leaf doesn't exist.
    let tmp = pre_place_dir(&mut engine, &["tmp"]);

    let (_sub, profile, _attach_out) = attach_returning(
        &mut engine,
        "watch",
        SubAttachAnchor::Path(PathBuf::from("/tmp/build/leaf")),
        SubtreeScan::builder().build(),
        ClassSet::CONTENT, // user wants CONTENT only
        MAX_SETTLE,
        Instant::now(),
    );

    // Profile is Pending; current_prefix is /tmp. Extract the `Copy` ResourceId directly — the
    // descent's probe slot is linear and must not be cloned (nor borrowed-cloned to a no-op).
    let current_prefix = match engine.profiles().get(profile).unwrap().state() {
        ProfileState::Pending(d) => d.current_prefix(),
        s => panic!("expected Pending, got {s:?}"),
    };
    assert_eq!(current_prefix, tmp);

    // /tmp's events_union is STRUCTURE — NOT the Sub's CONTENT mask. The Sub's mask only contributes
    // to its own anchor's union; the prefix is engine infrastructure.
    assert_eq!(
        engine.tree().get(tmp).unwrap().events_union(),
        ClassSet::STRUCTURE,
        "descent prefix mask is STRUCTURE regardless of Sub's events",
    );
    // Profile's events_union still records the user's mask (drives mask on the eventual anchor
    // materialization).
    assert_eq!(engine.profiles().get(profile).unwrap().events(), ClassSet::CONTENT);
    let _ = engine.cancel_all_probes();
}

// ───────────────────────────────────────────────────────────────────────
// Anchor terminal events bypass the class filter
//
// A `events = ["content"]` Sub on a Dir anchor: `Removed` at the anchor folds to STRUCTURE per
// `departure_class`. STRUCTURE is NOT in the Profile's mask. Without the anchor-bypass, the class
// filter would drop the event and the anchor's contribution would leak — the loss would never be
// observed and recovery would never start.
//
// With the anchor-bypass, the event routes to `depart_anchor` regardless of mask: `anchor_claim`
// clears to None, the view drops while the baseline stays, and the Profile re-enters descent at
// watch_root_parent in the same step.
// ───────────────────────────────────────────────────────────────────────

#[test]
fn anchor_terminal_bypasses_filter_for_narrow_mask() {
    let mut engine = Engine::new();
    let parent = anchor_dir(&mut engine, "p");
    let anchor = engine
        .tree_mut()
        .ensure_child(parent, "watched-dir", ResourceRole::User)
        .expect("test live parent");
    engine.tree_mut().set_kind(anchor, ResourceKind::Dir);

    // CONTENT-only mask on a Dir anchor — note: CONTENT registers no bits on a Dir, but the class
    // routing still uses Profile.events for filtering.
    let t0 = Instant::now();
    let (_sub, profile, _) = attach_returning(
        &mut engine,
        "watch",
        SubAttachAnchor::Resource(anchor),
        SubtreeScan::builder().build(),
        ClassSet::CONTENT,
        MAX_SETTLE,
        t0,
    );
    let _ = seed_to_idle(&mut engine, profile, &dir_snapshot(&[]), t0);

    assert_eq!(
        engine.profiles().get(profile).unwrap().anchor_claim(),
        AnchorClaim::Held,
        "post-Seed: anchor_claim = Held",
    );
    assert_eq!(engine.tree().get(anchor).unwrap().watch_demand(), 1);

    // `Removed` on the anchor (a Dir) folds to STRUCTURE — not in mask. Without the anchor-bypass,
    // this event would drop with EventClassDropped. With the anchor-bypass, it routes through
    // depart_anchor.
    let out = engine.step(
        Input::FsEvent { resource: anchor, event: FsEvent::Gone(Departure::Removed) },
        Instant::now(),
    );
    assert!(
        !out.diagnostics.iter().any(|d| matches!(d, Diagnostic::EventClassDropped { .. })),
        "anchor terminal events bypass the class filter",
    );

    let live = engine.profiles().get(profile).unwrap();
    assert_eq!(live.anchor_claim(), AnchorClaim::None, "anchor_claim cleared by the loss");
    assert_eq!(
        live.baseline(),
        &Baseline::Snapshot(TreeSnapshot::Dir(dir_snapshot(&[]))),
        "baseline kept across the loss",
    );
    assert!(live.view().is_none());
    assert_eq!(
        engine.tree().get(anchor).unwrap().watch_demand(),
        0,
        "anchor's watch_demand released"
    );
    // watch_root_parent is intact, and the loss step re-entered descent against it.
    assert_eq!(live.watch_root_parent(), Some(parent));
    assert!(
        matches!(live.state(), ProfileState::Pending(_)),
        "observed loss re-enters descent in the loss step itself",
    );
    assert!(
        engine.tree().get(parent).unwrap().watch_demand() >= 1,
        "watch_root_parent contribution survives anchor terminal",
    );
    let _ = engine.cancel_all_probes();
}

// ───────────────────────────────────────────────────────────────────────
// A `metadata` change on a CONTENT-only Sub does not fire
//
// Descendant `metadata` changes on a Sub whose mask excludes METADATA drop with `EventClassDropped`
// and tell neither the pre-fire nor the post-fire burst anything (the class filter sits before the
// note). The Profile remains in its prior state; no Effect emerges.
// ───────────────────────────────────────────────────────────────────────

#[test]
fn descendant_metadata_drops_on_content_only_sub() {
    let mut engine = Engine::new();
    let root = anchor_dir(&mut engine, "src");

    let t0 = Instant::now();
    let (_sub, profile, _) = attach_returning(
        &mut engine,
        "build",
        SubAttachAnchor::Resource(root),
        SubtreeScan::builder().build(),
        ClassSet::CONTENT,
        MAX_SETTLE,
        t0,
    );
    let _ = seed_to_idle(&mut engine, profile, &dir_snapshot(&[]), t0);

    // Materialize a covered descendant File. Claim its watch so the event passes the
    // EventOnUnwatchedResource head guard.
    let child = engine
        .tree_mut()
        .ensure_child(root, "file.txt", ResourceRole::User)
        .expect("test live parent");
    engine.tree_mut().set_kind(child, ResourceKind::File);
    let _ = engine.tree_mut().claim(
        child,
        specter_core::ContribKey::Descendant(profile),
        ClassSet::CONTENT,
    );

    // chmod on the descendant file → a metadata change.
    let out = engine.step(
        Input::FsEvent { resource: child, event: FsEvent::Changed(ClassSet::METADATA) },
        Instant::now(),
    );

    // The class filter drops with EventClassDropped.
    assert!(
        out.diagnostics.iter().any(|d| matches!(
            d,
            Diagnostic::EventClassDropped {
                resource,
                event: FsEvent::Changed(ClassSet::METADATA),
                profile: p,
            } if *resource == child && *p == profile,
        )),
        "a metadata change on a CONTENT-only Sub's descendant must drop with EventClassDropped",
    );

    // No state mutation: Profile remains Idle; no probe queued, no Effect.
    assert!(
        matches!(engine.profiles().get(profile).unwrap().state(), ProfileState::Idle),
        "drop happens before drive_burst — Profile stays Idle",
    );
    assert!(out.probe_ops().is_empty(), "no probe queued");
    assert!(out.effects().is_empty(), "no effects emitted");
}

#[test]
fn descendant_content_changed_drives_burst_on_content_sub() {
    // Positive control: a content change on a descendant of a CONTENT-only Sub DOES drive the burst
    // (CONTENT class matches mask).
    let mut engine = Engine::new();
    let root = anchor_dir(&mut engine, "src");

    let t0 = Instant::now();
    let (_sub, profile, _) = attach_returning(
        &mut engine,
        "build",
        SubAttachAnchor::Resource(root),
        SubtreeScan::builder().build(),
        ClassSet::CONTENT,
        MAX_SETTLE,
        t0,
    );
    let _ = seed_to_idle(&mut engine, profile, &dir_snapshot(&[]), t0);

    let child = engine
        .tree_mut()
        .ensure_child(root, "file.txt", ResourceRole::User)
        .expect("test live parent");
    engine.tree_mut().set_kind(child, ResourceKind::File);
    let _ = engine.tree_mut().claim(
        child,
        specter_core::ContribKey::Descendant(profile),
        ClassSet::CONTENT,
    );

    let _ = engine.step(
        Input::FsEvent { resource: child, event: FsEvent::Changed(ClassSet::CONTENT) },
        Instant::now(),
    );
    assert!(
        matches!(engine.profiles().get(profile).unwrap().state(), ProfileState::Active(_, _)),
        "a content change on a CONTENT-class child drives a burst",
    );
}

/// Two watches on one directory, of a `content` and a `metadata` mask, share each file's slot, whose
/// watch registers both. A change in both classes drives both Profiles; a change in one drives only
/// the Profile whose mask holds it, and the other drops it.
#[test]
fn two_profiles_on_a_shared_slot_each_hear_their_own_classes() {
    let heard = |event: FsEvent| {
        let mut engine = Engine::new();
        let root = anchor_dir(&mut engine, "src");
        let t0 = Instant::now();
        let scan = SubtreeScan::builder().build();
        let snapshot = dir_snapshot(&[("f", EntryKind::File, 1)]);
        let profiles = [("content", ClassSet::CONTENT), ("metadata", ClassSet::METADATA)].map(
            |(name, mask)| {
                let at = SubAttachAnchor::Resource(root);
                let (_, profile, _) =
                    attach_returning(&mut engine, name, at, scan.clone(), mask, MAX_SETTLE, t0);
                let _ = seed_to_idle(&mut engine, profile, &snapshot, t0);
                profile
            },
        );
        let f =
            engine.tree().find(Some(root), "f").expect("the file's slot, the two Profiles' own");
        let out = engine.step(Input::FsEvent { resource: f, event }, t0 + SETTLE);
        profiles.map(|profile| {
            let dropped = out.diagnostics.iter().any(
                |d| matches!(d, Diagnostic::EventClassDropped { profile: p, .. } if *p == profile),
            );
            let driven = matches!(
                engine.profiles().get(profile).unwrap().state(),
                ProfileState::Active(_, _)
            );
            assert_ne!(dropped, driven, "{profile:?} neither drops nor drives {event:?}");
            driven
        })
    };
    assert_eq!(heard(FsEvent::Changed(ClassSet::CONTENT | ClassSet::METADATA)), [true, true]);
    assert_eq!(heard(FsEvent::Changed(ClassSet::METADATA)), [false, true]);
    assert_eq!(heard(FsEvent::Changed(ClassSet::CONTENT)), [true, false]);
}

// ───────────────────────────────────────────────────────────────────────
// Proof-object routing guard (`EventOutsideProofObject`)
//
// The mask filter admits a change at a boundary Dir; the proof object cannot see it, since the shape
// doesn't descend into the Dir and only its identity in the parent's enumeration is observed.
// ───────────────────────────────────────────────────────────────────────

#[test]
fn boundary_dir_structure_drops_for_outer_profile_via_co_located_demand() {
    // The static co-location twin of a minted Profile on a discovery terminus: the boundary Dir holds
    // no FD from the outer Profile (watch installation is interior-gated), so the only way an event
    // surfaces there is a second Profile's own anchor demand. The event must then route by class
    // per Profile: the anchor Profile drives its own burst; the outer Profile — for whom the slot
    // is a boundary — drops it.
    let mut engine = Engine::new();
    let x = pre_place_dir(&mut engine, &["x"]);
    let now = Instant::now();
    let (_outer_sub, outer) = attach(
        &mut engine,
        "outer",
        SubAttachAnchor::Resource(x),
        SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build(),
        ClassSet::STRUCTURE | ClassSet::CONTENT,
        MAX_SETTLE,
        now,
    );
    let seed = dir_snapshot(&[("sub", EntryKind::Dir, 10)]);
    let outer_seeded = seed_to_idle(&mut engine, outer, &seed, now);
    let sub = engine.tree().find(Some(x), "sub").expect("boundary slot staged by the seed graft");

    let (_inner_sub, inner) = attach(
        &mut engine,
        "inner",
        SubAttachAnchor::Resource(sub),
        SubtreeScan::builder().build(),
        ClassSet::STRUCTURE | ClassSet::CONTENT,
        MAX_SETTLE,
        outer_seeded,
    );
    let inner_seeded = seed_to_idle(&mut engine, inner, &dir_snapshot(&[]), outer_seeded);

    let out = engine.step(
        Input::FsEvent { resource: sub, event: FsEvent::Changed(ClassSet::STRUCTURE) },
        inner_seeded + SETTLE,
    );
    assert!(
        out.diagnostics.iter().any(|d| matches!(
            d,
            Diagnostic::EventOutsideProofObject { profile, .. } if *profile == outer,
        )),
        "the outer Profile's boundary view drops the event; got {:?}",
        out.diagnostics,
    );
    assert!(
        matches!(engine.profiles().get(outer).unwrap().state(), ProfileState::Idle),
        "boundary churn never drives the outer Profile",
    );
    assert!(
        matches!(engine.profiles().get(inner).unwrap().state(), ProfileState::Active(_, _)),
        "the co-located anchor Profile drives its own burst from the same event",
    );
}

#[test]
fn boundary_dir_holds_no_fd_and_events_drop_at_head_guard() {
    // The static arm: a lone `recursive=false` Profile's seed materializes the boundary Dir's slot
    // without any watch contribution, so the kernel FD never exists and boundary events are
    // structurally undeliverable. An injected event drops at the head guard
    // (`EventOnUnwatchedResource`) — the routing guard is only reachable via co-located demand.
    let mut engine = Engine::new();
    let x = pre_place_dir(&mut engine, &["x"]);
    let now = Instant::now();
    let (_sub, profile) = attach(
        &mut engine,
        "w",
        SubAttachAnchor::Resource(x),
        SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build(),
        ClassSet::STRUCTURE | ClassSet::CONTENT,
        MAX_SETTLE,
        now,
    );
    let seed = dir_snapshot(&[("sub", EntryKind::Dir, 10)]);
    let seeded_at = seed_to_idle(&mut engine, profile, &seed, now);
    let sub = engine.tree().find(Some(x), "sub").expect("slot materialized by the seed graft");
    assert_eq!(
        engine.tree().get(sub).unwrap().watch_demand(),
        0,
        "covered-but-undescended Dir gets no watch contribution",
    );

    let out = engine.step(
        Input::FsEvent { resource: sub, event: FsEvent::Changed(ClassSet::STRUCTURE) },
        seeded_at + SETTLE,
    );
    assert!(
        out.diagnostics.iter().any(
            |d| matches!(d, Diagnostic::EventOnUnwatchedResource { resource } if *resource == sub)
        ),
        "the head guard drops the event — there is no FD to deliver it in production",
    );
    assert!(
        matches!(engine.profiles().get(profile).unwrap().state(), ProfileState::Idle),
        "no burst"
    );
    assert!(out.effects().is_empty(), "no effects");
    assert!(
        !out.diagnostics.iter().any(|d| matches!(d, Diagnostic::SpliceCrossedUncovered { .. })),
        "no splice breach on a healthy system",
    );
}

// ───────────────────────────────────────────────────────────────────────
// A second Profile attaches at the same resource ⇒ engine emits fresh `WatchOp::Watch` with the
// widened union mask
//
// The union mask can change without the refcount changing — when a second Profile starts covering a
// Resource, its mask contribution may expand the union. The empty→non-empty edge alone is
// structurally insufficient. `claim_watch` emits Watch on that existence edge OR on any union
// widening while the contributions map remains non-empty.
//
// Watcher-side mechanics (cache diff, EV_ADD overwrite) are covered in
// `crates/specter-sensor/tests/watcher/kqueue/rewatch.rs`. This engine-level test pins the upstream
// contract: the engine emits the right Watch op.
// ───────────────────────────────────────────────────────────────────────

#[test]
fn second_profile_widens_mask_emits_fresh_watch() {
    let mut engine = Engine::new();
    let root = anchor_dir(&mut engine, "root");
    let scan = SubtreeScan::builder().build();

    // Profile A: events = CONTENT only.
    let (_sub_a, _profile_a, attach_a) = attach_returning(
        &mut engine,
        "A",
        SubAttachAnchor::Resource(root),
        scan.clone(),
        ClassSet::CONTENT,
        MAX_SETTLE,
        Instant::now(),
    );
    let watch_after_a = attach_a
        .watch_ops
        .iter()
        .rev()
        .find_map(|op| match op {
            WatchOp::Watch { resource, events, .. } if *resource == root => Some(*events),
            _ => None,
        })
        .expect("Profile A's attach emits a Watch on root");
    assert_eq!(watch_after_a, ClassSet::CONTENT, "Profile A's Watch carries CONTENT only");
    assert_eq!(
        engine.tree().get(root).unwrap().events_union(),
        ClassSet::CONTENT,
        "per-Resource union after A = CONTENT",
    );

    // Profile B: events = METADATA on the same anchor (different mask ⇒ different config_hash ⇒
    // separate Profile).
    let (_sub_b, _profile_b, attach_b) = attach_returning(
        &mut engine,
        "B",
        SubAttachAnchor::Resource(root),
        scan,
        ClassSet::METADATA,
        MAX_SETTLE,
        Instant::now(),
    );
    // The engine emits a fresh `WatchOp::Watch` for the root, carrying the union (CONTENT |
    // METADATA), even though the anchor's `watch_demand` went 1→2 (not a 0→1 edge).
    let watch_after_b = attach_b
        .watch_ops
        .iter()
        .find_map(|op| match op {
            WatchOp::Watch { resource, events, .. } if *resource == root => Some(*events),
            _ => None,
        })
        .expect("Profile B's attach emits a fresh Watch on root (mask widening)");
    assert_eq!(
        watch_after_b,
        ClassSet::CONTENT | ClassSet::METADATA,
        "Profile B's attach widens the union; Watch carries CONTENT|METADATA",
    );
    assert_eq!(
        engine.tree().get(root).unwrap().events_union(),
        ClassSet::CONTENT | ClassSet::METADATA,
        "per-Resource union after B = CONTENT | METADATA",
    );
    assert_eq!(
        engine.tree().get(root).unwrap().watch_demand(),
        2,
        "watch_demand bumped 1→2 on second attach (union changes drive Watch even off the 0↔1 edge)",
    );
    let _ = engine.cancel_all_probes();
}

// ───────────────────────────────────────────────────────────────────────
// Seed-Vanished releases the anchor claim before descent re-entry
//
// `dispatch_pre_fire_vanished` releases the anchor's contribution (a Seed's walk or a Standard one's)
// inside `lose_anchor_to_descent`, *before* the same step re-enters `Pending` — a still-Held claim
// would violate `reap_profile`'s `!(Pending && Held)` trichotomy invariant at the descent flip. The
// watch is re-acquired via descent's anchor materialization on recovery.
// ───────────────────────────────────────────────────────────────────────

#[test]
fn seed_vanished_releases_anchor_claim_for_recovery() {
    let mut engine = Engine::new();
    let parent = anchor_dir(&mut engine, "p");
    let anchor =
        engine.tree_mut().ensure_child(parent, "a", ResourceRole::User).expect("test live parent");
    engine.tree_mut().set_kind(anchor, ResourceKind::Dir);

    let t0 = Instant::now();
    let (_sub, profile, _) = attach_returning(
        &mut engine,
        "watch",
        SubAttachAnchor::Resource(anchor),
        SubtreeScan::builder().build(),
        ClassSet::CONTENT,
        MAX_SETTLE,
        t0,
    );
    assert_eq!(engine.profiles().get(profile).unwrap().anchor_claim(), AnchorClaim::Held);
    assert_eq!(engine.tree().get(anchor).unwrap().watch_demand(), 1);

    // Seed Vanished: anchor was found at attach but disappeared before the (settle-deferred) probe
    // could read. Drive the first Seed probe out, then answer Vanished — terminal on the first
    // response (the failure helper runs immediately).
    assert_seed_verifying(&engine, profile);
    let out = answer_probe(&mut engine, profile, ProbeOutcome::Vanished, t0);

    // Anchor's contribution is released, and the loss step re-entered descent at the parent — the
    // trichotomy invariant is exercised by the `Pending` flip in the same step.
    assert_eq!(
        engine.profiles().get(profile).unwrap().anchor_claim(),
        AnchorClaim::None,
        "Seed Vanished releases anchor_claim",
    );
    assert_eq!(
        engine.tree().get(anchor).unwrap().watch_demand(),
        0,
        "anchor's watch_demand released"
    );
    assert!(
        out.watch_ops
            .iter()
            .any(|op| matches!(op, WatchOp::Unwatch { resource } if *resource == anchor)),
        "Unwatch emitted for the anchor; got {:?}",
        out.watch_ops,
    );
    assert!(matches!(engine.profiles().get(profile).unwrap().state(), ProfileState::Pending(_)));
    // watch_root_parent kept; it is the descent prefix now.
    assert_eq!(engine.profiles().get(profile).unwrap().watch_root_parent(), Some(parent));
    let _ = engine.cancel_all_probes();
}

#[test]
fn seed_vanished_then_recovery_does_not_violate_trichotomy() {
    // Step 1: attach_sub: anchor_claim = Held
    let mut engine = Engine::new();
    let parent = anchor_dir(&mut engine, "p");
    let anchor =
        engine.tree_mut().ensure_child(parent, "a", ResourceRole::User).expect("test live parent");
    engine.tree_mut().set_kind(anchor, ResourceKind::Dir);

    let t0 = Instant::now();
    let (sub, profile, _) = attach_returning(
        &mut engine,
        "watch",
        SubAttachAnchor::Resource(anchor),
        SubtreeScan::builder().build(),
        ClassSet::CONTENT,
        MAX_SETTLE,
        t0,
    );

    // Step 2: Seed Vanished (the probe fires one settle window after attach; Vanished is terminal
    // on the first response).
    assert_seed_verifying(&engine, profile);
    answer_probe(&mut engine, profile, ProbeOutcome::Vanished, t0);

    // Step 3: a structure change at watch_root_parent triggers recovery.
    engine.step(
        Input::FsEvent { resource: parent, event: FsEvent::Changed(ClassSet::STRUCTURE) },
        Instant::now(),
    );

    // Profile is Pending now. anchor_claim must be None (the trichotomy invariant).
    let live = engine.profiles().get(profile).expect("Profile alive");
    assert!(
        matches!(live.state(), ProfileState::Pending(_)),
        "recovery transitions Profile → Pending",
    );
    assert_eq!(
        live.anchor_claim(),
        AnchorClaim::None,
        "post-fix: anchor_claim = None during Pending — trichotomy holds",
    );

    // Step 4: detach. reap_profile must NOT debug_assert and must NOT leak the anchor's watch_demand.
    let out = engine.step(Input::DetachSub(sub), Instant::now());
    assert!(engine.profiles().get(profile).is_none(), "Profile reaped without panic");
    // The descent prefix's contribution is released cleanly.
    let unwatch_count =
        out.watch_ops.iter().filter(|op| matches!(op, WatchOp::Unwatch { .. })).count();
    assert!(unwatch_count >= 1, "at least one Unwatch on reap");
}

#[test]
fn seed_failed_releases_anchor_claim() {
    // Symmetric regression for dispatch_pre_fire_failed (a Seed's walk).
    let mut engine = Engine::new();
    let parent = anchor_dir(&mut engine, "p");
    let anchor =
        engine.tree_mut().ensure_child(parent, "a", ResourceRole::User).expect("test live parent");
    engine.tree_mut().set_kind(anchor, ResourceKind::Dir);

    let t0 = Instant::now();
    let (_sub, profile, _) = attach_returning(
        &mut engine,
        "watch",
        SubAttachAnchor::Resource(anchor),
        SubtreeScan::builder().build(),
        ClassSet::CONTENT,
        MAX_SETTLE,
        t0,
    );

    // The Seed probe fires one settle window after attach. Failed is terminal on the first response.
    assert_seed_verifying(&engine, profile);
    let _out = answer_probe(
        &mut engine,
        profile,
        ProbeOutcome::Failed(ProbeFailure::Denied { errno: 13 }),
        t0,
    );

    assert_eq!(
        engine.profiles().get(profile).unwrap().anchor_claim(),
        AnchorClaim::None,
        "Seed Failed releases anchor_claim (post-fix, symmetric with Seed Vanished)",
    );
    assert_eq!(
        engine.tree().get(anchor).unwrap().watch_demand(),
        0,
        "anchor's watch_demand released"
    );
}

// ───────────────────────────────────────────────────────────────────────
// Regression: dispatch_pre_fire_vanished/failed (a Standard burst's walk) + reap_pending must not
// double-release the anchor contribution. The release-before-finish ordering keeps the debug_assert
// unreachable.
// ───────────────────────────────────────────────────────────────────────

/// Set up a Profile + a covered Dir child so the anchor cannot reap when the Profile detaches (the
/// child's existence keeps the slot alive). Returns (root, child, sub, profile). The Seed burst is
/// driven to a pinned `Idle` via the quiescence proof ([`seed_to_idle`]).
fn setup_with_surviving_child(
    engine: &mut Engine,
) -> (ResourceId, ResourceId, specter_core::SubId, ProfileId) {
    let root = anchor_dir(engine, "src");

    let t0 = Instant::now();
    let (sub, profile, _) = attach_returning(
        engine,
        "build",
        SubAttachAnchor::Resource(root),
        SubtreeScan::builder().build(),
        ClassSet::CONTENT,
        MAX_SETTLE,
        t0,
    );

    // Seed with a Dir child — its slot will outlive the Profile reap (the dir's `watch_demand`
    // survives until the Profile's release walks `release_deleted`, which graft does not reach on
    // Vanished — the failure helper releases via `release_descendant_claim` instead).
    let snapshot = dir_snapshot_nested(&[("subdir", covered_at(99, &[]))]);
    let _ = seed_to_idle(engine, profile, &snapshot, t0);

    let child =
        engine.tree().find(Some(root), "subdir").expect("Dir child materialized by Seed graft");
    assert!(
        engine.tree().get(child).unwrap().watch_demand() >= 1,
        "covered Dir child carries watch_demand",
    );

    (root, child, sub, profile)
}

#[test]
fn standard_vanished_with_reap_pending_does_not_double_release_anchor() {
    let mut engine = Engine::new();
    let (root, _child, sub, profile) = setup_with_surviving_child(&mut engine);

    // Drive a Standard burst.
    let t1 = Instant::now();
    engine.step(Input::FsEvent { resource: root, event: FsEvent::Changed(ClassSet::CONTENT) }, t1);

    // Detach mid-burst to set reap_pending.
    let _ = engine.step(Input::DetachSub(sub), Instant::now());
    assert!(matches!(
        engine.profiles().get(profile).unwrap().state().burst_finish(),
        Some(BurstFinish::Reap { .. })
    ));

    // Drain the settle timer to advance to Probing.
    let t2 = t1 + SETTLE * 2;
    drain_due(&mut engine, t2);

    // Inject Vanished
    let out = answer_probe(&mut engine, profile, ProbeOutcome::Vanished, t2);
    assert!(engine.profiles().get(profile).is_none(), "Profile reaped without panic");
    let unwatch_count = out
        .watch_ops
        .iter()
        .filter(|op| matches!(op, WatchOp::Unwatch { resource } if *resource == root))
        .count();
    assert_eq!(
        unwatch_count, 1,
        "exactly one Unwatch on the anchor — no double release; got {:?}",
        out.watch_ops,
    );
}

#[test]
fn standard_failed_with_reap_pending_does_not_double_release_anchor() {
    // Symmetric regression for dispatch_pre_fire_failed (a Standard burst's walk).
    let mut engine = Engine::new();
    let (root, _child, sub, profile) = setup_with_surviving_child(&mut engine);

    let t1 = Instant::now();
    engine.step(Input::FsEvent { resource: root, event: FsEvent::Changed(ClassSet::CONTENT) }, t1);
    let _ = engine.step(Input::DetachSub(sub), Instant::now());
    assert!(matches!(
        engine.profiles().get(profile).unwrap().state().burst_finish(),
        Some(BurstFinish::Reap { .. })
    ));

    let t2 = t1 + SETTLE * 2;
    drain_due(&mut engine, t2);

    let out = answer_probe(
        &mut engine,
        profile,
        ProbeOutcome::Failed(ProbeFailure::Denied { errno: 13 }),
        t2,
    );
    assert!(engine.profiles().get(profile).is_none(), "Profile reaped without panic on Failed");
    let unwatch_count = out
        .watch_ops
        .iter()
        .filter(|op| matches!(op, WatchOp::Unwatch { resource } if *resource == root))
        .count();
    assert_eq!(unwatch_count, 1);
}

/// Drive the anchor-terminal-with-reap-pending setup: attach P + surviving child, kick off a Standard
/// burst, advance to Probing, detach to set `reap_pending`, then dispatch the supplied `FsEvent` at
/// the anchor. Returns the resulting `StepOutput`. Surviving child fixture keeps the anchor slot
/// alive past `reap_profile`'s `try_reap`, exposing any post-finish refcount mistake on a still-live
/// counter.
fn drive_anchor_terminal_with_reap_pending(event: FsEvent) -> (Engine, ResourceId, ProfileId) {
    let mut engine = Engine::new();
    let (root, _child, sub, profile) = setup_with_surviving_child(&mut engine);

    let t1 = Instant::now();
    engine.step(Input::FsEvent { resource: root, event: FsEvent::Changed(ClassSet::CONTENT) }, t1);
    let _ = engine.step(Input::DetachSub(sub), Instant::now());
    assert!(matches!(
        engine.profiles().get(profile).unwrap().state().burst_finish(),
        Some(BurstFinish::Reap { .. })
    ));

    let t2 = t1 + SETTLE * 2;
    drain_due(&mut engine, t2);
    assert!(matches!(
        engine.profiles().get(profile).unwrap().state(),
        ProfileState::Active(specter_core::ActiveBurst::PreFire(burst), _)
            if matches!(burst.phase, specter_core::PreFirePhase::Verifying { .. })
    ));

    let out = engine.step(Input::FsEvent { resource: root, event }, t2);
    assert!(
        engine.profiles().get(profile).is_none(),
        "Profile reaped after anchor terminal event ({event:?}) without panic",
    );
    let unwatch_count = out
        .watch_ops
        .iter()
        .filter(|op| matches!(op, WatchOp::Unwatch { resource } if *resource == root))
        .count();
    assert_eq!(
        unwatch_count, 1,
        "exactly one Unwatch on anchor for {event:?} — no double release; got {:?}",
        out.watch_ops,
    );
    (engine, root, profile)
}

#[test]
fn anchor_terminal_removed_with_reap_pending_active_burst_no_double_release() {
    drive_anchor_terminal_with_reap_pending(FsEvent::Gone(Departure::Removed));
}

#[test]
fn anchor_terminal_renamed_with_reap_pending_active_burst_no_double_release() {
    drive_anchor_terminal_with_reap_pending(FsEvent::Gone(Departure::Renamed));
}

#[test]
fn anchor_terminal_revoked_with_reap_pending_active_burst_no_double_release() {
    drive_anchor_terminal_with_reap_pending(FsEvent::Gone(Departure::Revoked));
}

#[test]
fn anchor_terminal_with_reap_pending_multi_profile_each_released_once() {
    // Two Profiles co-anchored at the same Resource (different config_hash). P has reap_pending +
    // Active(Probing); Q is Idle.
    let mut engine = Engine::new();
    let root = anchor_dir(&mut engine, "src");

    // Two Subs at the same anchor with different config_hash — different max_settle yields a fresh
    // Profile.
    let t0_p = Instant::now();
    let (sub_p, profile_p, _) = attach_returning(
        &mut engine,
        "P",
        SubAttachAnchor::Resource(root),
        SubtreeScan::builder().build(),
        ClassSet::CONTENT,
        MAX_SETTLE,
        t0_p,
    );
    let t0_q = Instant::now();
    let (_sub_q, _profile_q, _) = attach_returning(
        &mut engine,
        "Q",
        SubAttachAnchor::Resource(root),
        SubtreeScan::builder().build(),
        ClassSet::CONTENT,
        MAX_SETTLE + Duration::from_secs(1),
        t0_q,
    );
    let profile_q = engine
        .profiles()
        .iter()
        .find(|(profile, _)| *profile != profile_p)
        .map(|(profile, _)| profile)
        .expect("Q profile minted");

    // Each Profile contributed +1 to root.watch_demand().
    assert_eq!(engine.tree().get(root).unwrap().watch_demand(), 2);

    // Drive both to Idle via a Seed burst so the surviving-child invariant holds.
    let snapshot_p = dir_snapshot_nested(&[("subdir", covered_at(99, &[]))]);
    let _ = seed_to_idle(&mut engine, profile_p, &snapshot_p, t0_p);
    let snapshot_q = dir_snapshot_nested(&[("subdir", covered_at(99, &[]))]);
    let _ = seed_to_idle(&mut engine, profile_q, &snapshot_q, t0_q);

    // Kick off a Standard burst on P.
    let t1 = Instant::now();
    engine.step(Input::FsEvent { resource: root, event: FsEvent::Changed(ClassSet::CONTENT) }, t1);
    // Detach P to set reap_pending. Q stays alive.
    let _ = engine.step(Input::DetachSub(sub_p), Instant::now());
    assert!(matches!(
        engine.profiles().get(profile_p).unwrap().state().burst_finish(),
        Some(BurstFinish::Reap { .. })
    ));
    assert!(!matches!(
        engine.profiles().get(profile_q).unwrap().state().burst_finish(),
        Some(BurstFinish::Reap { .. })
    ));

    // Advance P to Probing.
    let t2 = t1 + SETTLE * 2;
    drain_due(&mut engine, t2);

    // A `Removed` departure at root: covering_profiles returns [P, Q], each routes through
    // lose_anchor.
    let out = engine
        .step(Input::FsEvent { resource: root, event: FsEvent::Gone(Departure::Removed) }, t2);

    // P reaped; Q survives with anchor_claim cleared. Q's anchor is a root (no parent), so the loss
    // wrapper's fallback parks it.
    assert!(engine.profiles().get(profile_p).is_none(), "P reaped");
    let live_q = engine.profiles().get(profile_q).expect("Q survives");
    assert_eq!(
        live_q.anchor_claim(),
        AnchorClaim::None,
        "Q's anchor_claim cleared by terminal event"
    );
    assert!(matches!(live_q.state(), ProfileState::Parked));

    // Counter walked 2 → 1 → 0 cleanly. Anchor slot is reaped because the surviving-child only kept
    // it alive while P+Q were attached; Q's anchor_claim = None leaves only the child anchor, which
    // does keep root alive — confirm via watch_demand counter.
    let final_counter = engine.tree().get(root).map_or(0, specter_core::Resource::watch_demand);
    assert_eq!(final_counter, 0, "root.watch_demand() zeroed by both Profiles' terminal events");
    let unwatch_count = out
        .watch_ops
        .iter()
        .filter(|op| matches!(op, WatchOp::Unwatch { resource } if *resource == root))
        .count();
    assert_eq!(unwatch_count, 1, "exactly one Unwatch on root (1→0 edge); got {:?}", out.watch_ops);
}

// ───────────────────────────────────────────────────────────────────────
// Descendant-claim release
//
// The four claim types differ in cardinality: anchor / watch-root parent / descent prefix are 1-to-1
// (one Profile contributes to one Resource); covered descendants are 1-to-N (one Profile contributes
// to N Tree slots). The 1-to-N descendant set needs its own release helper: clearing `Profile::view`
// on a teardown path without releasing the per-descendant `watch_demand` contributions encoded in
// it would leave the descendant slots alive in the Tree with non-zero `watch_demand`, the kernel
// keeping their FDs registered — a default `subtree-root × CONTENT` Sub on a 10k-file tree would
// leak ~10k FDs per hot-reload churn cycle.
//
// `Engine::release_descendant_claim` closes the symmetry. Wired into `reap_profile` and the seven
// `dispatch_*_vanished/failed` + `lose_anchor` sites in `transitions.rs`. The helper takes
// `Profile::view` atomically, then applies a wholesale-deletion `Diff::all_deleted` over it via
// `release_deleted`, releasing each covered slot's [`ContribKey::Descendant`] contribution by
// explicit key. Removal by explicit key is unambiguous regardless of `Profile::view`'s visibility
// to a concurrent graft.
// ───────────────────────────────────────────────────────────────────────

#[test]
fn release_descendant_claim_idle_detach_reaps_covered_dir() {
    // Idle Profile with one Sub + one covered Dir descendant. Detach the Sub: `detach_sub` runs
    // `reap_profile` immediately (Idle ⇒ ReapNow). `release_descendant_claim` walks `Profile::view`
    // and releases `subdir`'s `watch_demand` contribution; the slot reaps, so the descendant does
    // not leak.
    let mut engine = Engine::new();
    let (_root, child, sub, profile) = setup_with_surviving_child(&mut engine);

    // Pre-conditions: Profile is Idle, child has watch_demand >= 1.
    assert!(matches!(engine.profiles().get(profile).unwrap().state(), ProfileState::Idle));
    assert!(engine.tree().get(child).is_some());
    assert!(engine.tree().get(child).unwrap().watch_demand() >= 1);

    let out = engine.step(Input::DetachSub(sub), Instant::now());
    assert!(engine.profiles().get(profile).is_none(), "Idle Profile reaped on last-Sub detach");
    assert!(
        engine.tree().get(child).is_none(),
        "covered Dir descendant reaped — release_descendant_claim released its slot",
    );
    let unwatch_for_child = out
        .watch_ops
        .iter()
        .filter(|op| matches!(op, WatchOp::Unwatch { resource } if *resource == child))
        .count();
    assert_eq!(
        unwatch_for_child, 1,
        "exactly one Unwatch op for the descendant; got {:?}",
        out.watch_ops,
    );
}

#[test]
fn release_descendant_claim_idle_detach_reaps_covered_leaf() {
    // PerStableFile / has_per_file_fds=true Profile: covered Leaves also carry per-file FDs. Detach
    // must release the leaf's contribution as well as the Dir's.
    let mut engine = Engine::new();
    let root = anchor_dir(&mut engine, "src");

    let t0 = Instant::now();
    let (sub, profile, _) = attach_returning(
        &mut engine,
        "build",
        SubAttachAnchor::Resource(root),
        SubtreeScan::builder().build(),
        ClassSet::CONTENT,
        MAX_SETTLE,
        t0,
    );
    assert!(engine.profiles().get(profile).unwrap().has_per_file_fds());

    // Seed with one File leaf — has_per_file_fds=true ⇒ leaf gets FD.
    let snapshot = dir_snapshot(&[("a.rs", EntryKind::File, 1)]);
    let _ = seed_to_idle(&mut engine, profile, &snapshot, t0);
    let leaf = engine.tree().find(Some(root), "a.rs").expect("leaf seeded");
    assert!(engine.tree().get(leaf).unwrap().watch_demand() >= 1);

    let out = engine.step(Input::DetachSub(sub), Instant::now());
    assert!(engine.profiles().get(profile).is_none());
    assert!(
        engine.tree().get(leaf).is_none(),
        "covered Leaf with per-file FD reaped on Idle detach"
    );
    let unwatch_for_leaf = out
        .watch_ops
        .iter()
        .filter(|op| matches!(op, WatchOp::Unwatch { resource } if *resource == leaf))
        .count();
    assert_eq!(unwatch_for_leaf, 1);
}

#[test]
fn release_descendant_claim_dispatch_pre_fire_vanished_releases_descendants() {
    // dispatch_pre_fire_vanished path (Standard route): an anchor that disappears mid-burst must
    // release the per-descendant contributions alongside the anchor's — the descendants must not
    // leak when the anchor is released.
    let mut engine = Engine::new();
    let (root, child, sub, profile) = setup_with_surviving_child(&mut engine);

    // Drive a Standard burst.
    let t1 = Instant::now();
    engine.step(Input::FsEvent { resource: root, event: FsEvent::Changed(ClassSet::CONTENT) }, t1);
    let _ = engine.step(Input::DetachSub(sub), Instant::now());
    assert!(matches!(
        engine.profiles().get(profile).unwrap().state().burst_finish(),
        Some(BurstFinish::Reap { .. })
    ));

    // Drain the settle timer to advance to Verifying.
    let t2 = t1 + SETTLE * 2;
    drain_due(&mut engine, t2);

    let out = answer_probe(&mut engine, profile, ProbeOutcome::Vanished, t2);

    assert!(engine.profiles().get(profile).is_none(), "Profile reaped");
    assert!(engine.tree().get(child).is_none(), "subdir reaped via release_descendant_claim");
    let unwatch_for_child = out
        .watch_ops
        .iter()
        .filter(|op| matches!(op, WatchOp::Unwatch { resource } if *resource == child))
        .count();
    assert_eq!(
        unwatch_for_child, 1,
        "exactly one Unwatch op for the descendant; got {:?}",
        out.watch_ops,
    );
}

#[test]
fn release_descendant_claim_anchor_terminal_event_releases_descendants() {
    // lose_anchor path: anchor-terminal events (Removed / Renamed / Revoked) at the anchor must
    // release the per-descendant contributions. Same shape as the dispatch_*_vanished path but driven
    // through `depart_anchor`.
    let mut engine = Engine::new();
    let (root, child, _sub, profile) = setup_with_surviving_child(&mut engine);

    let out = engine.step(
        Input::FsEvent { resource: root, event: FsEvent::Gone(Departure::Removed) },
        Instant::now(),
    );

    // After Removed at the root anchor: no recovery parent, so the loss wrapper's fallback parks
    // the Profile; anchor_claim cleared to None, view taken by release_descendant_claim, child
    // reaped.
    let live = engine.profiles().get(profile).expect("Profile survives anchor loss");
    assert!(matches!(live.state(), ProfileState::Parked));
    assert_eq!(live.anchor_claim(), AnchorClaim::None);
    assert!(live.view().is_none(), "view taken by release_descendant_claim");
    assert!(
        engine.tree().get(child).is_none(),
        "subdir reaped via release_descendant_claim on anchor terminal",
    );
    let unwatch_for_child = out
        .watch_ops
        .iter()
        .filter(|op| matches!(op, WatchOp::Unwatch { resource } if *resource == child))
        .count();
    assert_eq!(unwatch_for_child, 1);
}

#[test]
fn release_descendant_claim_dispatch_rebase_vanished_releases_descendants() {
    // dispatch_rebase_vanished: post-fire rebase probe returns Vanished. `Profile::view` was
    // populated by the commit of the pre-fire answer that fired, and contains the covered
    // descendants. The rebase-failure path must release them too.
    //
    // Lifecycle: Idle → content change at root → Active(Verifying) → ProbeResponse::Ok showing
    // `a.rs`, which the baseline lacks (the window reopens; the read a settle on is stable) → one
    // Effect for the SubtreeRoot Sub → Active(Awaiting) → EffectComplete::Ok → Active(Rebasing)
    // directly (probe-first; the rebase probe, rooted at the anchor whose listing the run's change
    // named, is minted in that step) → ProbeResponse::Vanished → dispatch_rebase_vanished. The
    // release_descendant_claim wire-up walks Profile::view and reaps subdir.
    let mut engine = Engine::new();
    let (root, child, _sub, profile) = setup_with_surviving_child(&mut engine);

    let t1 = Instant::now();
    engine.step(Input::FsEvent { resource: root, event: FsEvent::Changed(ClassSet::CONTENT) }, t1);

    let t2 = t1 + SETTLE * 2;
    drain_due(&mut engine, t2);

    // The first read shows `a.rs` for the first time, which reopens the window; the read a settle
    // on folds to `Stable`. No covered descendant holds it, so the burst fires one Effect for the
    // SubtreeRoot Sub → transition_to_awaiting.
    let changed =
        dir_snapshot_nested(&[("subdir", covered_at(99, &[])), ("a.rs", leaf(EntryKind::File, 1))]);
    let fired = conclude_with(&mut engine, profile, || proven(Arc::clone(&changed)), t2);
    let effect =
        fired.out.effects().first().cloned().expect("Standard-Ok stable verdict fires one Effect");
    assert!(matches!(
        engine.profiles().get(profile).unwrap().state(),
        ProfileState::Active(specter_core::ActiveBurst::PostFire(burst), _)
            if matches!(burst.phase, specter_core::PostFirePhase::Awaiting(_)),
    ));

    // EffectComplete::Ok drives Awaiting → Rebasing directly (probe-first): the rebase probe, rooted
    // at the anchor, is minted in this very step. Read its correlation straight off the in-flight
    // probe for the Vanished response below.
    let _ = complete_effect_to_rebasing(&mut engine, &effect, fired.at);

    // Pre-condition: descendant claim still intact going into Rebasing.
    assert!(
        engine.tree().get(child).is_some_and(|r| r.watch_demand() >= 1),
        "subdir.watch_demand() still held going into Rebasing",
    );

    // Inject Rebase Vanished.
    let out = answer_probe(&mut engine, profile, ProbeOutcome::Vanished, fired.at + SETTLE);

    // Root anchor — the rebase-Vanished loss has no recovery parent, so the wrapper's fallback parks.
    assert!(matches!(engine.profiles().get(profile).unwrap().state(), ProfileState::Parked));
    assert!(
        engine.tree().get(child).is_none(),
        "subdir reaped via release_descendant_claim in dispatch_rebase_vanished",
    );
    let unwatch_for_child = out
        .watch_ops
        .iter()
        .filter(|op| matches!(op, WatchOp::Unwatch { resource } if *resource == child))
        .count();
    assert_eq!(
        unwatch_for_child, 1,
        "exactly one Unwatch for subdir on rebase-Vanished; got {:?}",
        out.watch_ops,
    );
}

#[test]
fn release_descendant_claim_multi_profile_preserves_others() {
    // Two Profiles co-anchor at root with the same recursive scan, both observing the same descendant
    // `subdir`. Profile P loses its anchor (Vanished); Profile Q stays Idle. P's release walks its
    // view and decrements subdir 2 → 1 — no leak — while Q's contribution survives at 1.
    let mut engine = Engine::new();
    let root = anchor_dir(&mut engine, "src");

    // Two Profiles at the same anchor with different config_hash (different max_settle ⇒ different
    // Profile).
    let t0_p = Instant::now();
    let (sub_p, profile_p, _) = attach_returning(
        &mut engine,
        "P",
        SubAttachAnchor::Resource(root),
        SubtreeScan::builder().build(),
        ClassSet::CONTENT,
        MAX_SETTLE,
        t0_p,
    );
    let t0_q = Instant::now();
    let (_sub_q, _profile_q, _) = attach_returning(
        &mut engine,
        "Q",
        SubAttachAnchor::Resource(root),
        SubtreeScan::builder().build(),
        ClassSet::CONTENT,
        MAX_SETTLE + Duration::from_secs(1),
        t0_q,
    );
    let profile_q = engine
        .profiles()
        .iter()
        .find(|(profile, _)| *profile != profile_p)
        .map(|(profile, _)| profile)
        .expect("Q profile minted");

    // Drive both to Idle with a shared seeded Dir descendant. Each Profile's create_child contributed
    // +1 to subdir.watch_demand().
    let snapshot_p = dir_snapshot_nested(&[("subdir", covered_at(99, &[]))]);
    let _ = seed_to_idle(&mut engine, profile_p, &snapshot_p, t0_p);
    let snapshot_q = dir_snapshot_nested(&[("subdir", covered_at(99, &[]))]);
    let _ = seed_to_idle(&mut engine, profile_q, &snapshot_q, t0_q);

    let subdir = engine.tree().find(Some(root), "subdir").expect("subdir seeded");
    assert_eq!(
        engine.tree().get(subdir).unwrap().watch_demand(),
        2,
        "two Profiles each contributed +1 to subdir.watch_demand()",
    );

    // Drive P's Standard burst to Verifying, detach P (reap_pending), inject Vanished — P's anchor
    // is gone, but Q's stays. P's release_descendant_claim walks P's view and decrements subdir's
    // contribution; Q's contribution is preserved.
    let t1 = Instant::now();
    engine.step(Input::FsEvent { resource: root, event: FsEvent::Changed(ClassSet::CONTENT) }, t1);
    let _ = engine.step(Input::DetachSub(sub_p), Instant::now());

    let t2 = t1 + SETTLE * 2;
    drain_due(&mut engine, t2);

    let _out = answer_probe(&mut engine, profile_p, ProbeOutcome::Vanished, t2);

    // P reaped; Q survives.
    assert!(engine.profiles().get(profile_p).is_none(), "P reaped");
    assert!(engine.profiles().get(profile_q).is_some(), "Q survives P's teardown");
    // Q's descendant claim is intact.
    assert!(engine.tree().get(subdir).is_some(), "subdir slot survives — Q still contributes");
    assert_eq!(
        engine.tree().get(subdir).unwrap().watch_demand(),
        1,
        "subdir.watch_demand() decremented from 2 to 1 by P's release",
    );
    assert_eq!(
        engine.profiles().get(profile_q).unwrap().events(),
        ClassSet::CONTENT,
        "Q's contribution intact",
    );
    let _ = engine.cancel_all_probes();
}

#[test]
fn delete_child_during_graft_recompute_skips_releasing_profile() {
    // During graft's releases the releasing Profile's `Profile::view` is still `Some` (graft hasn't
    // run the take yet), so the post-decrement union must not pick up the Profile's own descendant
    // contribution. Removal by explicit [`ContribKey::Descendant(profile_id)`] key keeps it
    // independent of `Profile::view`'s visibility during the apply. This test pins the post-decrement
    // union to the remaining contributors' mask.
    //
    // Setup: two Profiles share the anchor with DIFFERENT events masks. P=CONTENT, Q=METADATA. Both
    // seed with `subdir` as a covered Dir. subdir.watch_demand = 2; subdir.events_union = CONTENT |
    // METADATA. P's probe response says `subdir` is gone — `Engine::commit` → `graft` →
    // `release_deleted` for `subdir`. The recompute must yield Q's mask only, not the union.
    let mut engine = Engine::new();
    let root = anchor_dir(&mut engine, "src");

    let t0_p = Instant::now();
    let (_sub_p, profile_p, _) = attach_returning(
        &mut engine,
        "P",
        SubAttachAnchor::Resource(root),
        SubtreeScan::builder().build(),
        ClassSet::CONTENT,
        MAX_SETTLE,
        t0_p,
    );
    let t0_q = Instant::now();
    let (_sub_q, _profile_q, _) = attach_returning(
        &mut engine,
        "Q",
        SubAttachAnchor::Resource(root),
        SubtreeScan::builder().build(),
        ClassSet::METADATA,
        MAX_SETTLE + Duration::from_secs(1),
        t0_q,
    );
    let profile_q = engine
        .profiles()
        .iter()
        .find(|(profile, _)| *profile != profile_p)
        .map(|(profile, _)| profile)
        .expect("Q profile minted");

    let snapshot_p = dir_snapshot_nested(&[("subdir", covered_at(99, &[]))]);
    let _ = seed_to_idle(&mut engine, profile_p, &snapshot_p, t0_p);
    let snapshot_q = dir_snapshot_nested(&[("subdir", covered_at(99, &[]))]);
    let _ = seed_to_idle(&mut engine, profile_q, &snapshot_q, t0_q);

    let subdir = engine.tree().find(Some(root), "subdir").expect("subdir seeded");
    assert_eq!(engine.tree().get(subdir).unwrap().watch_demand(), 2);
    assert_eq!(
        engine.tree().get(subdir).unwrap().events_union(),
        ClassSet::CONTENT | ClassSet::METADATA,
        "two contributors, union of masks",
    );

    // Drive P's Standard burst to Verifying.
    let t1 = Instant::now();
    engine.step(Input::FsEvent { resource: root, event: FsEvent::Changed(ClassSet::CONTENT) }, t1);
    let t2 = t1 + SETTLE * 2;
    drain_due(&mut engine, t2);

    // Probe response: subdir is GONE (P sees a tree where it's been deleted). `Engine::commit` →
    // graft → `release_deleted` fires `release_watch` for subdir keyed by
    // `ContribKey::Descendant(profile_p)`.
    let response = Arc::new(DirSnapshot::new(
        DirMetadata::synthetic(UNIX_EPOCH, FsIdentity::synthetic(0, 0)),
        0,
        BTreeMap::new(),
    ));
    let _out = answer_probe(&mut engine, profile_p, proven(response), t2);

    // After the graft delete pass:
    // - subdir.watch_demand() goes 2 → 1 (P's Descendant entry removed).
    // - Remaining contributor Q's mask defines events_union = METADATA.
    // - Without the contribution-map move (lazy-derivation era): the recompute could have over-masked
    //   at CONTENT|METADATA.
    assert!(engine.tree().get(subdir).is_some(), "subdir survives, Q anchors it");
    assert_eq!(
        engine.tree().get(subdir).unwrap().watch_demand(),
        1,
        "subdir.watch_demand() decremented to 1 (P released, Q remains)",
    );
    assert_eq!(
        engine.tree().get(subdir).unwrap().events_union(),
        ClassSet::METADATA,
        "events_union narrows to Q's mask only — the per-Resource \
         contributions map removes P's contribution by explicit key",
    );
    assert_ne!(
        engine.tree().get(subdir).unwrap().events_union(),
        ClassSet::CONTENT | ClassSet::METADATA,
        "over-mask check: must NOT include P's contribution",
    );
    // Q is alive — its descendant claim on subdir is intact.
    assert!(engine.profiles().get(profile_q).is_some(), "Q survives P's graft");
    let _ = engine.cancel_all_probes();
}
