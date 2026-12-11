//! The engine end to end, through its public surface: each module drives an `Engine` over the flow
//! it is named for, with `Engine::step` or over a stated disk through the testkit's `Harness`, and
//! reads what each step hands back.

mod account;
mod anchor;
mod discovery;
mod filtering;
mod fire;
mod lifecycle;
mod obligation;
mod pacing;
mod parent;
mod park;
mod pending;
mod profiles;
mod refcounts;
mod refusal;
mod reload;
mod seed;

use specter_core::testkit::{anchor_ok, file_leaf, target_path};
use specter_core::{
    ActiveBurst, ChildEntry, ClassSet, DirChild, DirSnapshot, EntryKind, FsEvent, PreFirePhase,
    ProbeOutcome, ProbeRequest, ProfileId, ProfileState, ProofAuthority, ResourceId, SubId,
};
use specter_engine::testkit::{
    Harness, SETTLE, answer_probe, complete_effect_to_rebasing, drain_due, profile_of,
};
use specter_engine::{Engine, Input};
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

/// Assert `profile` is in `Active(PreFire(Verifying))`, its read in flight.
///
/// A Seed reads at its birth: its probe is in flight from the step that started it, with no Batching
/// settle to drain on the way in.
fn assert_seed_verifying(engine: &Engine, profile: ProfileId) {
    match engine.profiles().get(profile).unwrap().state() {
        ProfileState::Active(ActiveBurst::PreFire(burst), _) => assert!(
            matches!(burst.phase, PreFirePhase::Verifying { .. }),
            "expected {profile:?} in Active(PreFire(Verifying)), got phase {:?}",
            burst.phase,
        ),
        other => panic!("expected {profile:?} Active(PreFire(Verifying)), got {other:?}"),
    }
    assert!(engine.pending_probe_for(profile).is_some(), "a Seed's read in flight from its birth");
}

/// Drive one full Standard fire cycle on a File anchor.
///
/// A `content` change at `anchor` → the window's close → a read (`AnchorOk`, `inode`) → the read a
/// `settle` on fires exactly one Effect → `EffectComplete(Ok)` → the rebase (same `inode`) commits
/// → Idle. Returns the instant the cycle rests at.
///
/// `inode` should differ from the baseline's, so the view differs from it and the read fires. Another
/// object under the anchor's name is a change its own event did not announce, so the first read
/// reopens the window and the second, finding nothing new, fires.
#[must_use]
fn fire_standard_once(
    engine: &mut Engine, sub: SubId, anchor: ResourceId, inode: u64, now: Instant,
) -> Instant {
    let profile = profile_of(engine, sub);
    let _ = engine
        .step(Input::FsEvent { resource: anchor, event: FsEvent::Changed(ClassSet::CONTENT) }, now);
    let at = now + SETTLE * 2;
    drain_due(engine, at);
    let out = answer_probe(engine, profile, anchor_ok(file_leaf(EntryKind::File, inode)), at);
    assert!(out.effects().is_empty(), "another object at the anchor reopens the window");
    let at = at + SETTLE * 2;
    drain_due(engine, at);
    let out = answer_probe(engine, profile, anchor_ok(file_leaf(EntryKind::File, inode)), at);
    assert_eq!(out.effects().len(), 1, "standard burst fires one effect");
    let _ = complete_effect_to_rebasing(engine, &out.effects()[0], at);
    let out = answer_probe(engine, profile, anchor_ok(file_leaf(EntryKind::File, inode)), at);
    assert!(out.effects().is_empty(), "rebase commits without re-firing");
    assert!(
        matches!(engine.profiles().get(profile).unwrap().state(), ProfileState::Idle),
        "fire cycle rests at Idle for {profile:?}",
    );
    at
}

/// What a walk of `harness`'s disk answers `request` where it cannot read `dir`, a directory of the
/// listing the request reads that its prior does not hold: the disk's own answer (`Disk::probe`),
/// with `dir` held by its identity alone, denied, and the proof certified short of it. A directory
/// the prior holds is the walker's to stand its earlier listing in for.
fn undischarged(harness: &Harness, request: &ProbeRequest, dir: &str) -> ProbeOutcome {
    let dir = Path::new(dir);
    assert_eq!(
        dir.parent(),
        Some(target_path(request)),
        "{} is no entry of the read",
        dir.display()
    );
    let ProbeOutcome::SubtreeProven { snapshot, .. } = harness.disk().probe(request) else {
        panic!("{request:?} reads no listing")
    };
    let name = dir.file_name().and_then(|name| name.to_str()).expect("a UTF-8 name");
    let fs_id = match snapshot.entries().get(name) {
        Some(ChildEntry::Dir(read)) => read.fs_id(),
        other => panic!("{} is no directory of the listing: {other:?}", dir.display()),
    };
    let mut entries = snapshot.entries().clone();
    entries.insert(name.into(), ChildEntry::Dir(DirChild::Denied(fs_id)));
    ProbeOutcome::SubtreeProven {
        snapshot: Arc::new(DirSnapshot::new(snapshot.root_metadata(), entries)),
        authority: ProofAuthority::certify(BTreeSet::from([Arc::from(dir)])),
    }
}
