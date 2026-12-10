//! Hot-reload via `Input::ConfigDiff`. Atomic apply of `removed → modified → added`; reap-pending
//! mid-burst handling; in-flight Effect race after detach.

use compact_str::CompactString;
use specter_core::testkit::{dir_snapshot, empty_program, proven, single_exec_program};
use specter_core::{
    ArgPart, ArgTemplate, BurstFinish, ClassSet, CorrelationId, DetachReason, Diagnostic,
    EffectCompletion, EffectKey, EffectOutcome, EffectScope, EntryKind, FsEvent, Input, MintEntry,
    ProfileState, ResourceKind, ResourceRole, SpawnSpec, Sub, SubAttachAnchor, SubAttachRequest,
    SubParameters, SubRef, SubRegistryDiff, SubtreeScan, Termination, WatchOp,
};
use specter_engine::Engine;
use specter_engine::testkit::{
    DEFAULT_EVENTS, MAX_SETTLE, NO_EVENTS, SETTLE, Verify, anchor_request, answer_probe, attach,
    attach_request, conclude_with, discovery_request, drain_due, minted_subs_of, pre_place_dir,
    probe_requests, probes, profile_of, seed_to_idle, verify,
};
use std::num::NonZeroU32;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[test]
fn config_diff_add_sub_to_existing_profile() {
    // Engine has Sub A; ConfigDiff adds Sub B at the same anchor with the same config — both share
    // one Profile. The Profile's Sub count goes 1 → 2; no new Watch/Probe.
    let mut engine = Engine::new();
    let resource = engine.tree_mut().ensure_root("src", ResourceRole::User);
    engine.tree_mut().set_kind(resource, ResourceKind::Dir);
    let scan = SubtreeScan::builder().build();
    let now = Instant::now();
    let (_, profile) = attach(
        &mut engine,
        "A",
        SubAttachAnchor::Resource(resource),
        scan.clone(),
        NO_EVENTS,
        MAX_SETTLE,
        now,
    );
    assert_eq!(engine.subs().at(profile).len(), 1);

    // ConfigDiff with one added Sub at the same anchor + same scan.
    let mut diff = SubRegistryDiff::default();
    diff.added.push(SubAttachRequest {
        scan,
        ..anchor_request("B", SubAttachAnchor::Resource(resource))
    });
    let out = engine.step(Input::ConfigDiff(diff), now);

    assert_eq!(engine.subs().at(profile).len(), 2);
    let new_watches = out.watch_ops.iter().filter(|op| matches!(op, WatchOp::Watch { .. })).count();
    let new_probes = probe_requests(&out).count();
    assert_eq!(new_watches, 0, "no fresh Watch on existing Profile");
    assert_eq!(new_probes, 0, "no fresh Probe on existing Profile");
    let _ = engine.cancel_all_probes();
}

#[test]
fn config_diff_remove_sole_sub_reaps_profile() {
    // Engine has Sub A on its own Profile, post-Seed Idle. ConfigDiff removes A. Profile reaped
    // immediately (no Subs remain, Idle); anchor unwatched.
    let mut engine = Engine::new();
    let resource = engine.tree_mut().ensure_root("src", ResourceRole::User);
    engine.tree_mut().set_kind(resource, ResourceKind::Dir);

    let now = Instant::now();
    let (_, profile) = attach(
        &mut engine,
        "A",
        SubAttachAnchor::Resource(resource),
        SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build(),
        NO_EVENTS,
        MAX_SETTLE,
        now,
    );
    let seed_done = seed_to_idle(&mut engine, profile, &dir_snapshot(&[]), now);

    // Profile is Idle. Remove via ConfigDiff (by operator watch name).
    let post_seed = seed_done + SETTLE;
    let mut diff = SubRegistryDiff::default();
    diff.removed.push(CompactString::from("A"));
    let out = engine.step(Input::ConfigDiff(diff), post_seed);

    assert!(engine.profiles().get(profile).is_none(), "Profile reaped");
    assert!(out.diagnostics.iter().any(|d| matches!(
        d,
        Diagnostic::ProfileReaped { via: specter_core::ReapTrigger::Immediate, .. }
    )));
    let unwatches = out.watch_ops.iter().filter(|op| matches!(op, WatchOp::Unwatch { .. })).count();
    assert!(unwatches >= 1, "anchor unwatched");
}

#[test]
fn config_diff_mid_burst_remove_defers_reap() {
    // Engine has Sub A; Standard burst in flight; ConfigDiff removes A. reap_pending=true; on
    // burst-end, no Effect; Profile reaped.
    let mut engine = Engine::new();
    let resource = engine.tree_mut().ensure_root("src", ResourceRole::User);
    engine.tree_mut().set_kind(resource, ResourceKind::Dir);
    let now = Instant::now();
    let (_, profile) = attach(
        &mut engine,
        "A",
        SubAttachAnchor::Resource(resource),
        SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build(),
        DEFAULT_EVENTS,
        MAX_SETTLE,
        now,
    );
    let seed_done = seed_to_idle(&mut engine, profile, &dir_snapshot(&[]), now);

    // Drive a Standard burst (after the Seed's two settle windows).
    let t1 = seed_done + SETTLE;
    engine.step(Input::FsEvent { resource, event: FsEvent::Changed(ClassSet::CONTENT) }, t1);

    // Mid-burst ConfigDiff: remove A (by operator watch name).
    let mut diff = SubRegistryDiff::default();
    diff.removed.push(CompactString::from("A"));
    let _ = engine.step(Input::ConfigDiff(diff), t1);
    assert!(
        matches!(
            engine.profiles().get(profile).unwrap().state().burst_finish(),
            Some(BurstFinish::Reap { .. })
        ),
        "reap deferred to burst end",
    );

    // Drain settle to enter Probing.
    let t2 = t1 + SETTLE * 2;
    drain_due(&mut engine, t2);

    // The single Authoritative verify response folds to `Stable`; reap-pending suppresses the Effect
    // and finishes by reaping.
    let verified = verify(&mut engine, profile, &dir_snapshot(&[]), t2);
    let out = verified.out;
    assert!(out.effects().is_empty(), "reap_pending suppresses Effect");
    assert!(engine.profiles().get(profile).is_none(), "Profile reaped at burst end");
}

/// Same identity (anchor + scan + `max_settle` + events), different per-Sub fields ⇒
/// `modified_parameters`. Mid-Standard-burst, the engine rebinds the live Sub in place: the burst
/// stays on the same `ProfileId`, the anchor's `watch_demand` is unchanged (no Unwatch/re-Watch),
/// no fresh probe is emitted (the existing settle timer still owns the burst lifecycle), and
/// `SubRebound` narrates the edge. Under `modified_parameters` the path does not go through
/// detach+attach via the zombie-revival branch, so `ReapPendingCancelled` must **not** appear.
#[test]
fn config_diff_modified_parameters_mid_burst_rebinds_in_place() {
    let mut engine = Engine::new();
    let resource = engine.tree_mut().ensure_root("src", ResourceRole::User);
    engine.tree_mut().set_kind(resource, ResourceKind::Dir);
    let now = Instant::now();
    let scan = SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build();
    let (sub_a, profile) = attach(
        &mut engine,
        "A",
        SubAttachAnchor::Resource(resource),
        scan.clone(),
        NO_EVENTS,
        MAX_SETTLE,
        now,
    );
    let seed_done = seed_to_idle(&mut engine, profile, &dir_snapshot(&[]), now);

    // Drive a Standard burst (after the Seed's two settle windows).
    let t1 = seed_done + SETTLE;
    engine.step(Input::FsEvent { resource, event: FsEvent::Changed(ClassSet::CONTENT) }, t1);
    let watch_demand_before = engine.tree().get(resource).unwrap().watch_demand();

    // Mid-burst ConfigDiff: rebind the watch "A" via `modified_parameters` (same identity; different
    // per-Sub field — same `empty_program` here, but the path is exercised by the bucket choice).
    let mut diff = SubRegistryDiff::default();
    diff.modified_parameters.push(SubAttachRequest {
        scan,
        ..anchor_request("A", SubAttachAnchor::Resource(resource))
    });
    let out = engine.step(Input::ConfigDiff(diff), t1);

    // Rebind preserves the SubId — `A` still resolves to `sub_a`.
    let sub_b = engine.subs().find_by_name("A").expect("A still live");
    assert_eq!(sub_b, sub_a, "modified_parameters rebind preserves SubId");
    assert_eq!(
        engine.subs().get(sub_a).unwrap().profile(),
        profile,
        "Sub stays on the same Profile"
    );
    assert_eq!(engine.subs().at(profile).len(), 1, "exactly one live Sub (A)");
    assert_eq!(
        engine.tree().get(resource).unwrap().watch_demand(),
        watch_demand_before,
        "anchor watch_demand unchanged (no Unwatch/re-Watch)",
    );
    assert!(
        out.diagnostics
            .iter()
            .any(|d| matches!(d, Diagnostic::SubRebound { sub } if sub.id == sub_a)),
        "SubRebound emitted for the rebound SubId; got {:?}",
        out.diagnostics,
    );
    assert!(
        !out.diagnostics.iter().any(|d| matches!(d, Diagnostic::ReapPendingCancelled { .. })),
        "modified_parameters does not go through detach+reap_pending+revival; \
         ReapPendingCancelled must not appear",
    );
    let new_probes = probe_requests(&out).count();
    assert_eq!(
        new_probes, 0,
        "rebind doesn't emit probes — existing Standard burst's settle timer owns the lifecycle",
    );
}

/// Settle-change rebind on a post-Seed Idle Profile: the `SubId`, the `ProfileId`, and the kernel
/// watch all survive; the next window opens for the new settle; the `SubRebound` diagnostic narrates
/// the edge; no fresh probe or Unwatch is emitted. (The orthogonal run-history preservation claim
/// is pinned by [`specter_core::SubRegistry::rebind`]'s own unit test — driving a real fire here
/// would over-couple the integration test to actuator-side mechanics.)
#[test]
fn config_diff_modified_parameters_settle_change_moves_the_next_window() {
    let mut engine = Engine::new();
    let resource = engine.tree_mut().ensure_root("src", ResourceRole::User);
    engine.tree_mut().set_kind(resource, ResourceKind::Dir);
    let now = Instant::now();
    let scan = SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build();
    let (sub, profile) = attach(
        &mut engine,
        "A",
        SubAttachAnchor::Resource(resource),
        scan.clone(),
        ClassSet::DEFAULT_SUBTREE_ROOT,
        MAX_SETTLE,
        now,
    );
    let _ = seed_to_idle(&mut engine, profile, &dir_snapshot(&[]), now);

    // Rebind to a longer settle. Everything else identical, including the program Arc.
    let new_settle = SETTLE + SETTLE; // doubled
    let mut diff = SubRegistryDiff::default();
    diff.modified_parameters.push(SubAttachRequest {
        scan,
        events: ClassSet::DEFAULT_SUBTREE_ROOT,
        parameters: SubParameters {
            settle: new_settle,
            spawn: SpawnSpec::new(empty_program(), EffectScope::SubtreeRoot),
        },
        ..anchor_request("A", SubAttachAnchor::Resource(resource))
    });
    let watch_demand_before = engine.tree().get(resource).unwrap().watch_demand();

    let post_seed = now + SETTLE + SETTLE + SETTLE; // safely past the seed window
    let out = engine.step(Input::ConfigDiff(diff), post_seed);

    let sub_after = engine.subs().get(sub).expect("Sub preserved across rebind");
    assert_eq!(sub_after.profile(), profile, "rebind preserves the Sub's ProfileId");
    assert_eq!(sub_after.settle(), new_settle, "Sub.settle is the new value");
    assert_eq!(
        engine.tree().get(resource).unwrap().watch_demand(),
        watch_demand_before,
        "rebind doesn't touch kernel watches",
    );
    let new_probes = probe_requests(&out).count();
    assert_eq!(new_probes, 0, "rebind doesn't probe");
    assert!(
        !out.watch_ops.iter().any(|op| matches!(op, WatchOp::Unwatch { .. })),
        "rebind doesn't Unwatch the anchor (silent biggest win over identity arm)",
    );
    assert!(
        out.diagnostics
            .iter()
            .any(|d| matches!(d, Diagnostic::SubRebound { sub: s } if s.id == sub)),
        "SubRebound emitted; got {:?}",
        out.diagnostics,
    );
    let _ = engine
        .step(Input::FsEvent { resource, event: FsEvent::Changed(ClassSet::STRUCTURE) }, post_seed);
    // The listing's look goes at once, and its answer rests the burst for the window's close.
    drain_due(&mut engine, post_seed);
    let _ = answer_probe(&mut engine, profile, proven(dir_snapshot(&[])), post_seed);
    assert_eq!(
        engine.next_deadline(),
        Some(post_seed + new_settle),
        "the next window opens for the new settle",
    );
}

/// A malformed `modified_identity` request leaves the old Sub in place. The validate-then-act
/// composition pre-checks the new anchor's parse; on failure the engine emits `AttachPathInvalid`,
/// the detach never runs, and the live attachment survives unchanged. Structural rollback at the
/// composition layer.
#[test]
fn config_diff_modified_identity_validate_failure_leaves_old_sub_in_place() {
    let mut engine = Engine::new();
    pre_place_dir(&mut engine, &["src"]);
    let now = Instant::now();
    let (sub, profile) = attach(
        &mut engine,
        "A",
        SubAttachAnchor::Path(PathBuf::from("/src")),
        SubtreeScan::builder().build(),
        NO_EVENTS,
        MAX_SETTLE,
        now,
    );
    let _ = seed_to_idle(&mut engine, profile, &dir_snapshot(&[]), now);

    // modified_identity with a malformed path — `Tree::parse_attach_path` rejects relative paths,
    // so this fails validation.
    let mut diff = SubRegistryDiff::default();
    diff.modified_identity.push(SubAttachRequest {
        scan: SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build(),
        ..anchor_request("A", SubAttachAnchor::Path(PathBuf::from("relative/path")))
    });
    let post_seed = now + SETTLE + SETTLE + SETTLE;
    let out = engine.step(Input::ConfigDiff(diff), post_seed);

    assert!(
        out.diagnostics.iter().any(|d| matches!(d, Diagnostic::AttachPathInvalid { .. })),
        "validate emits AttachPathInvalid on failure; got {:?}",
        out.diagnostics,
    );
    assert_eq!(
        engine.subs().find_by_name("A"),
        Some(sub),
        "old SubId survives validate failure — structural rollback",
    );
    assert_eq!(engine.subs().get(sub).unwrap().profile(), profile, "old Profile unchanged");
    assert!(
        !out.watch_ops.iter().any(|op| matches!(op, WatchOp::Unwatch { .. })),
        "no Unwatch emitted — the detach didn't run",
    );
    let _ = engine.cancel_all_probes();
}

#[test]
fn effect_complete_after_detach_drops_silently() {
    // Engine has Sub on Idle Profile, which emitted no Effect. Detach the Sub; then inject a made-up
    // EffectComplete for the now-removed Sub. Engine drops with a Diagnostic — no panic, no reseed.
    let mut engine = Engine::new();
    let resource = engine.tree_mut().ensure_root("src", ResourceRole::User);
    engine.tree_mut().set_kind(resource, ResourceKind::Dir);
    let now = Instant::now();
    let (sub, profile) = attach(
        &mut engine,
        "A",
        SubAttachAnchor::Resource(resource),
        SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build(),
        NO_EVENTS,
        MAX_SETTLE,
        now,
    );
    let seed_done = seed_to_idle(&mut engine, profile, &dir_snapshot(&[]), now);

    // Detach via ConfigDiff (by operator watch name).
    let post_seed = seed_done + SETTLE;
    let mut diff = SubRegistryDiff::default();
    diff.removed.push(CompactString::from("A"));
    engine.step(Input::ConfigDiff(diff), post_seed);

    // Inject EffectComplete for the now-removed Sub: its line says its Effect and how it ended.
    let (correlation, outcome) =
        (CorrelationId::from(7), EffectOutcome::Failed(Termination::Exit { code: 2 }));
    let out = engine.step(
        Input::EffectComplete(EffectCompletion {
            key: EffectKey::Subtree { sub, profile },
            correlation,
            outcome,
        }),
        post_seed,
    );

    assert!(out.diagnostics.contains(&Diagnostic::EffectCompleteForUnknownSub {
        sub,
        correlation,
        outcome,
    }));
    // No Probe re-emitted (no reseed).
    let new_probes = probe_requests(&out).count();
    assert_eq!(new_probes, 0);
}

/// A same-path identity change through `modified_identity`: Sub "A" at `/src` with `recursive=true`;
/// reload edits to `recursive=false` — same path, different `config_hash` ⇒ the Sub must move to a
/// different Profile. The composition is validate → detach → attach: the old Profile is reaped (last
/// Sub left) and the new Sub mints on a fresh Profile.
///
/// A prepare/commit split would see the detach release the old Profile's anchor claim and reap the
/// slot mid-operation, its commit panicking `expect("resource has no live Tree slot")`.
/// Validate-then-act captures no engine state, so the attach re-materializes the slot via
/// `ensure_path` and no panic is possible.
#[test]
fn config_diff_modified_identity_same_path_rebinds_profile_safely() {
    let mut engine = Engine::new();
    let resource = pre_place_dir(&mut engine, &["src"]);
    let now = Instant::now();
    let (sub_a, profile_a) = attach(
        &mut engine,
        "A",
        SubAttachAnchor::Resource(resource),
        SubtreeScan::builder().build(),
        NO_EVENTS,
        MAX_SETTLE,
        now,
    );
    let seed_done = seed_to_idle(&mut engine, profile_a, &dir_snapshot(&[]), now);

    // Same path, different scan ⇒ `modified_identity`. Path-based anchor to exercise the
    // re-materialise-after-reap path that the prepare/commit shape would have broken.
    let post_seed = seed_done + SETTLE;
    let mut diff = SubRegistryDiff::default();
    diff.modified_identity.push(SubAttachRequest {
        scan: SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build(),
        ..anchor_request("A", SubAttachAnchor::Path(PathBuf::from("/src")))
    });
    let _out = engine.step(Input::ConfigDiff(diff), post_seed);

    // Old Sub gone; new Sub at the same name resolves to a fresh id on a fresh Profile (different
    // `config_hash`).
    assert!(engine.subs().get(sub_a).is_none(), "old Sub detached");
    let sub_b = engine.subs().find_by_name("A").expect("A re-attached");
    assert_ne!(sub_b, sub_a, "fresh SubId minted on identity change");
    assert_eq!(engine.subs().len(), 1, "exactly one Sub remains");
    let _ = engine.cancel_all_probes();
}

/// A `ConfigDiff` added bucket carrying a discovery template attaches it like any Sub: the cold Seed
/// probe rides the diff step and the first reconcile mints per terminus — the reload route and the
/// direct-attach route converge on one lifecycle.
#[test]
fn config_diff_add_dynamic_attaches_and_first_reconcile_mints() {
    let mut engine = Engine::new();
    pre_place_dir(&mut engine, &["data"]);
    let now = Instant::now();

    let mut diff = SubRegistryDiff::default();
    diff.added.push(discovery_request("disc", "/data/*"));
    let out = engine.step(Input::ConfigDiff(diff), now);
    let sub = specter_core::testkit::first_attached_sub(&out).expect("diff added the template");
    let profile = profile_of(&engine, sub);
    assert!(probes(&out, profile), "cold Seed probe rides the ConfigDiff step");

    let minted =
        answer_probe(&mut engine, profile, proven(dir_snapshot(&[("x", EntryKind::Dir, 1)])), now);
    assert!(
        minted.diagnostics.iter().any(|d| matches!(
            d,
            Diagnostic::DiscoveryMinted { template, .. } if *template == sub
        )),
        "first reconcile mints; got {:?}",
        minted.diagnostics,
    );
    assert_eq!(minted_subs_of(&engine, sub).len(), 1);
    let _ = engine.cancel_all_probes();
}

/// The added bucket with an absent literal prefix lands `Pending` with the descent probe in the same
/// diff step — a reload-added pattern waits for its prefix exactly like a direct attach.
#[test]
fn config_diff_add_dynamic_with_missing_prefix_goes_pending() {
    let mut engine = Engine::new();
    let now = Instant::now();

    let mut diff = SubRegistryDiff::default();
    diff.added.push(discovery_request("disc", "/data/x/*"));
    let out = engine.step(Input::ConfigDiff(diff), now);
    let sub = specter_core::testkit::first_attached_sub(&out).expect("diff added the template");
    let profile = profile_of(&engine, sub);
    assert!(
        matches!(engine.profiles().get(profile).unwrap().state(), ProfileState::Pending(_)),
        "absent literal prefix ⇒ Pending descent",
    );
    assert!(probes(&out, profile), "descent probe rides the ConfigDiff step");
    let _ = engine.cancel_all_probes();
}

/// `modified_identity` naming a template replaces it: the old template detaches under
/// `ConfigDiffIdentityChanged`, its minted set cascades under `TemplateDetached` (a mid-cold-Seed
/// minted probe is cancelled cleanly), and the replacement attaches in the same step. Its first
/// reconcile re-mints fresh `SubId`s — a replace, never a rebind.
#[test]
fn config_diff_modify_template_cascades_and_remints() {
    let mut engine = Engine::new();
    pre_place_dir(&mut engine, &["data"]);
    let now = Instant::now();
    let attach = engine.step(Input::AttachSub(discovery_request("disc", "/data/*")), now);
    let old_template =
        specter_core::testkit::first_attached_sub(&attach).expect("template attached");
    let old_profile = profile_of(&engine, old_template);
    let _ = answer_probe(
        &mut engine,
        old_profile,
        proven(dir_snapshot(&[("x", EntryKind::Dir, 1)])),
        now,
    );
    let old_minted = *minted_subs_of(&engine, old_template).values().next().expect("minted");

    // The minted Profile's cold Seed probe is deliberately left in flight: the cascade owns its
    // cancellation.
    let t1 = now + SETTLE;
    let mut diff = SubRegistryDiff::default();
    diff.modified_identity.push(discovery_request("disc", "/data/*"));
    let out = engine.step(Input::ConfigDiff(diff), t1);

    assert!(
        out.diagnostics.iter().any(|d| matches!(
            d,
            Diagnostic::SubDetached { sub, reason: DetachReason::ConfigDiffIdentityChanged, .. }
                if sub.id == old_template
        )),
        "old template detaches under the identity-change reason; got {:?}",
        out.diagnostics,
    );
    assert!(
        out.diagnostics.iter().any(|d| matches!(
            d,
            Diagnostic::SubDetached { sub, reason: DetachReason::TemplateDetached, .. }
                if sub.id == old_minted
        )),
        "minted set cascades with the old template",
    );
    assert!(engine.subs().get(old_minted).is_none(), "old minted Sub removed");
    let new_template =
        specter_core::testkit::first_attached_sub(&out).expect("replacement attached");
    assert_ne!(new_template, old_template, "wholesale replace mints a fresh template");

    let new_profile = profile_of(&engine, new_template);
    let _ = answer_probe(
        &mut engine,
        new_profile,
        proven(dir_snapshot(&[("x", EntryKind::Dir, 1)])),
        t1,
    );
    let new_minted = *minted_subs_of(&engine, new_template).values().next().expect("re-minted");
    assert_ne!(new_minted, old_minted, "the re-mint is a fresh Sub, not a revival");
    let _ = engine.cancel_all_probes();
}

/// A removed dynamic name reaps the template under `ConfigDiffRemoved` and cascades its minted set
/// — one reload line removes the whole discovery family, Profiles included.
#[test]
fn config_diff_remove_dynamic_cascades() {
    let mut engine = Engine::new();
    pre_place_dir(&mut engine, &["data"]);
    let now = Instant::now();
    let attach = engine.step(Input::AttachSub(discovery_request("disc", "/data/*")), now);
    let sub = specter_core::testkit::first_attached_sub(&attach).expect("template attached");
    let profile = profile_of(&engine, sub);
    let _ = answer_probe(
        &mut engine,
        profile,
        proven(dir_snapshot(&[("x", EntryKind::Dir, 1), ("y", EntryKind::Dir, 2)])),
        now,
    );
    let minted = minted_subs_of(&engine, sub);
    assert_eq!(minted.len(), 2, "fixture minted per terminus");
    // Drive the minted cold Seeds to Idle so the cascade reaps synchronously — the mid-burst cascade
    // (reap deferred to burst end) is pinned by the modify gate above.
    for &minted_sub in minted.values() {
        let minted_profile = profile_of(&engine, minted_sub);
        let _ = answer_probe(&mut engine, minted_profile, proven(dir_snapshot(&[])), now);
    }

    let t1 = now + SETTLE;
    let mut diff = SubRegistryDiff::default();
    diff.removed.push(CompactString::from("disc"));
    let out = engine.step(Input::ConfigDiff(diff), t1);

    assert!(
        out.diagnostics.iter().any(|d| matches!(
            d,
            Diagnostic::SubDetached { sub: s, reason: DetachReason::ConfigDiffRemoved, .. }
                if *s == SubRef { id: sub, name: "disc".into(), minted_by: None }
        )),
        "template detaches under the reload reason, naming itself; got {:?}",
        out.diagnostics,
    );
    for &mid in minted.values() {
        assert!(
            out.diagnostics.iter().any(|d| matches!(
                d,
                Diagnostic::SubDetached { sub: s, reason: DetachReason::TemplateDetached, .. }
                    if s.id == mid
            )),
            "minted Sub {mid:?} cascades under TemplateDetached",
        );
    }
    assert_eq!(engine.subs().iter().count(), 0, "registry fully unwound");
    assert!(engine.profiles().get(profile).is_none(), "discovery Profile reaped");
    for &mid in minted.values() {
        assert!(engine.subs().get(mid).is_none(), "minted Sub removed");
    }
    assert_eq!(engine.profiles().iter().count(), 0, "every minted Profile reaped with the family");
}

/// A diff whose one entry is `request`, in the parameters bucket.
fn params_edit(request: SubAttachRequest) -> Input {
    Input::ConfigDiff(SubRegistryDiff {
        modified_parameters: vec![request],
        ..SubRegistryDiff::default()
    })
}

/// `modified_parameters` naming a template rebinds it and the set it minted in place: one
/// `SubRebound` and no other line — nothing detached, reaped or attached — no watch op, and every
/// minted Sub keeps its id. A match's next fire runs the new program, and a match that appears after
/// the edit is an appearance: the template's enumeration stands closed.
#[test]
fn config_diff_modified_parameters_rebinds_a_template_and_the_set_it_minted() {
    let mut engine = Engine::new();
    let data = pre_place_dir(&mut engine, &["data"]);
    let now = Instant::now();
    // A content mask, so one sample proves each minted Seed and burst.
    let mut watch = discovery_request("disc", "/data/*");
    watch.events = DEFAULT_EVENTS;
    let (template, discovery, _) = attach_request(&mut engine, watch.clone(), now);
    let listing = [("a", EntryKind::Dir, 1), ("b", EntryKind::Dir, 2)];
    let _ = answer_probe(&mut engine, discovery, proven(dir_snapshot(&listing)), now);
    let minted = minted_subs_of(&engine, template);
    for &sub in minted.values() {
        let profile = profile_of(&engine, sub);
        let _ = answer_probe(&mut engine, profile, proven(dir_snapshot(&[])), now);
    }

    let program =
        single_exec_program([ArgTemplate::new([ArgPart::literal("/bin/new")])], Duration::MAX);
    let mut edit = watch;
    edit.parameters.spawn = SpawnSpec::new(Arc::clone(&program), EffectScope::SubtreeRoot);
    let t1 = now + SETTLE;
    let out = engine.step(params_edit(edit), t1);
    assert_eq!(
        out.diagnostics.as_slice(),
        [Diagnostic::SubRebound {
            sub: SubRef { id: template, name: "disc".into(), minted_by: None },
        }],
        "one line: nothing detached, reaped or attached",
    );
    assert!(out.watch_ops.is_empty(), "no watch op: {:?}", out.watch_ops);
    assert_eq!(minted_subs_of(&engine, template), minted, "every minted Sub keeps its id");

    let (&a, &minted_sub_a) = minted.iter().next().expect("two matches");
    let _ = engine
        .step(Input::FsEvent { resource: a, event: FsEvent::Changed(ClassSet::STRUCTURE) }, t1);
    let t2 = t1 + SETTLE * 2;
    drain_due(&mut engine, t2);
    let minted_profile_a = profile_of(&engine, minted_sub_a);
    // `f`, seen for the first time, reopens the match's window; the read a `settle` on fires.
    let Verify { out: fired, at: t2 } = conclude_with(
        &mut engine,
        minted_profile_a,
        || proven(dir_snapshot(&[("f", EntryKind::File, 3)])),
        t2,
    );
    assert!(
        matches!(&fired.effects()[..], [effect] if Arc::ptr_eq(&effect.program, &program)),
        "the match's next fire runs the new program; got {:?}",
        fired.effects(),
    );

    let _ = engine
        .step(Input::FsEvent { resource: data, event: FsEvent::Changed(ClassSet::STRUCTURE) }, t2);
    let t3 = t2 + SETTLE * 2;
    drain_due(&mut engine, t3);
    let grown = [listing[0], listing[1], ("c", EntryKind::Dir, 4)];
    let Verify { out, .. } =
        conclude_with(&mut engine, discovery, || proven(dir_snapshot(&grown)), t3);
    assert!(
        out.diagnostics.iter().any(|d| matches!(
            d,
            Diagnostic::DiscoveryMinted { template: owner, entry: MintEntry::Appeared, .. }
                if *owner == template
        )),
        "a match after the edit is an appearance; got {:?}",
        out.diagnostics,
    );
    let _ = engine.cancel_all_probes();
}

/// A template's rebind reaches each Profile it minted onto: a Sub it minted, rebound apart by its
/// own name, comes back to the template's params on the template's next rebind, and the next window
/// that Profile opens is the least over every Sub there — an operator's beside the minted one
/// included — whatever the template's own settle did.
#[test]
fn config_diff_modified_parameters_of_a_template_moves_each_minted_window() {
    let mut engine = Engine::new();
    let srv = pre_place_dir(&mut engine, &["srv"]);
    let now = Instant::now();
    let watch = SubAttachRequest {
        events: ClassSet::DEFAULT_SUBTREE_ROOT,
        ..discovery_request("disc", "/srv/*")
    };
    let (template, discovery, _) = attach_request(&mut engine, watch.clone(), now);
    let _ = answer_probe(
        &mut engine,
        discovery,
        proven(dir_snapshot(&[("x", EntryKind::Dir, 1)])),
        now,
    );
    let minted = engine.subs().minted(template).next().expect("one match");
    let profile = profile_of(&engine, minted);
    let x = engine.tree().find(Some(srv), "x").expect("the match's slot");
    let operator = SubAttachRequest {
        events: ClassSet::DEFAULT_SUBTREE_ROOT,
        parameters: SubParameters {
            settle: SETTLE * 3,
            spawn: SpawnSpec::new(empty_program(), EffectScope::SubtreeRoot),
        },
        ..anchor_request("op", SubAttachAnchor::Resource(x))
    };
    let (_, joined, _) = attach_request(&mut engine, operator, now);
    assert_eq!(joined, profile, "premise: the operator's Sub shares the minted Profile");
    let mut slow = watch.clone();
    slow.parameters.settle = SETTLE * 5;
    let _ = engine.step(params_edit(slow.clone()), now);

    let mut apart = watch;
    apart.name = engine.subs().get(minted).expect("live").name.clone();
    apart.parameters.settle = SETTLE / 2;
    let name = apart.name.clone();
    let out = engine.step(params_edit(apart), now);
    assert_eq!(
        engine.subs().settle_floor(profile),
        Some(SETTLE / 2),
        "premise: the minted Sub runs apart, below the operator's",
    );
    assert_eq!(
        out.diagnostics.as_slice(),
        [Diagnostic::SubRebound { sub: SubRef { id: minted, name, minted_by: Some(template) } }],
        "a match rebound by its own name names its template",
    );

    let mut command = slow;
    command.parameters.spawn = SpawnSpec::new(
        single_exec_program([ArgTemplate::new([ArgPart::literal("/bin/new")])], Duration::MAX),
        EffectScope::SubtreeRoot,
    );
    let _ = engine.step(params_edit(command), now);
    assert_eq!(
        engine.subs().get(minted).map(Sub::settle),
        Some(SETTLE * 5),
        "the template's rebind restores the Sub it minted",
    );
    let _ = engine
        .step(Input::FsEvent { resource: x, event: FsEvent::Changed(ClassSet::STRUCTURE) }, now);
    let _ = answer_probe(&mut engine, profile, proven(dir_snapshot(&[])), now);
    // The listing heard while the first read ran is owed a look, which goes at once; its answer rests
    // the burst for the window's close.
    drain_due(&mut engine, now);
    let _ = answer_probe(&mut engine, profile, proven(dir_snapshot(&[])), now);
    assert_eq!(
        engine.next_deadline(),
        Some(now + SETTLE * 3),
        "the next window opens for the operator's Sub, the least once the minted Sub is restored",
    );
    let _ = engine.cancel_all_probes();
}
