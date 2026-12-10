//! Standing-obligation lifecycle integration. Evidence a non-consuming verdict terminal parks
//! (`Abandon` — the bounded ceiling hit on a persistently unreadable chain) survives the burst that
//! witnessed it and rides the next burst's proof obligation, so the region it named cannot mtime-skip
//! against the stale baseline once the obstruction heals — the loud-once-then-silent-forever miss
//! is closed. Recovery rides the next in-mask signal, never a poll: the park preserves the terminal's
//! stop-burning-probes intent.

use specter_core::testkit::{denied, dir_snapshot, dir_snapshot_nested, leaf, proven};
use specter_core::{
    ClassSet, Diagnostic, EntryKind, FsEvent, Input, OverflowScope, ProbeOutcome, ProbeRequest,
    ProbeResponse, ProfileState, ProofAuthority, ProofObligation, ResourceKind, ResourceRole,
    SubAttachAnchor, SubtreeScan,
};
use specter_engine::Engine;
use specter_engine::testkit::{
    MAX_SETTLE, SETTLE, Verify, anchor_dir, answer_probe, attach, conclude_with, drain_due,
    probe_requests, seed_to_idle,
};
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[test]
fn abandoned_burst_evidence_rides_next_bursts_obligation_and_fires() {
    // A Standard burst opens at file `a`; every verify meets `locked`, a directory it may not read
    // (`Undischarged`); the burst deadline forces and the forced refusal folds `Abandon` — the
    // directory named, nothing committed, and the burst's captured paths park into the standing
    // obligation. A later, unrelated in-mask event at file `b` opens a fresh burst: the drained
    // obligation widens its probe's `Chains` over the parked `a` chain, and the fresh Authoritative
    // read fires the originally-witnessed change.
    let mut engine = Engine::new();
    let resource = anchor_dir(&mut engine, "src");
    let file_a = engine
        .tree_mut()
        .ensure_child(resource, "a", ResourceRole::User)
        .expect("test live parent");
    engine.tree_mut().set_kind(file_a, ResourceKind::File);
    let file_b = engine
        .tree_mut()
        .ensure_child(resource, "b", ResourceRole::User)
        .expect("test live parent");
    engine.tree_mut().set_kind(file_b, ResourceKind::File);

    // A mask that hears both classes of a subtree's proof, so the heal-side closing read ships a
    // `Chains` obligation (the parked chain is visible on the wire, not folded into a
    // `WholeSubtree`).
    let now = Instant::now();
    let snapshot = dir_snapshot(&[("a", EntryKind::File, 1), ("b", EntryKind::File, 2)]);
    let (_, profile) = attach(
        &mut engine,
        "test",
        SubAttachAnchor::Resource(resource),
        SubtreeScan::builder().build(),
        ClassSet::DEFAULT_SUBTREE_ROOT,
        MAX_SETTLE,
        now,
    );
    let seed_done = seed_to_idle(&mut engine, profile, &snapshot, now);

    // The witnessed change: an in-mask event at `a` opens the Standard burst.
    let t0 = seed_done + Duration::from_millis(10);
    let _ = engine
        .step(Input::FsEvent { resource: file_a, event: FsEvent::Changed(ClassSet::CONTENT) }, t0);

    let path_a: Arc<Path> = Arc::clone(engine.tree().get(file_a).unwrap().path());
    let locked: Arc<Path> = Arc::from(path_a.with_file_name("locked"));
    let with_locked = dir_snapshot_nested(&[
        ("a", leaf(EntryKind::File, 1)),
        ("b", leaf(EntryKind::File, 2)),
        ("locked", denied(3)),
    ]);
    let undischarged = || ProbeOutcome::SubtreeProven {
        snapshot: Arc::clone(&with_locked),
        authority: ProofAuthority::certify(BTreeSet::from([Arc::clone(&locked)])),
    };

    // First (unforced) refusal: Retry → re-Batch for another window.
    let t1 = t0 + SETTLE * 2;
    let _ = drain_due(&mut engine, t1);
    let _ = answer_probe(&mut engine, profile, undischarged(), t1);

    // Past the burst deadline: the settle expiry re-enters Verifying, the deadline expiry forces
    // the in-flight verify, and the forced refusal folds `Abandon` — loud terminal, evidence parked,
    // Profile rests Idle.
    let t2 = t0 + MAX_SETTLE + Duration::from_secs(1);
    let _ = drain_due(&mut engine, t2);
    let abandon_out = answer_probe(&mut engine, profile, undischarged(), t2);
    assert!(
        abandon_out.diagnostics.iter().any(|d| matches!(
            d,
            Diagnostic::QuiescenceCeilingUnreadable { profile: p, first_unread, .. }
                if *p == profile && **first_unread == *locked,
        )),
        "the forced refusal abandons loudly, naming the directory; got {:?}",
        abandon_out.diagnostics,
    );
    assert!(
        !engine
            .profiles()
            .get(profile)
            .unwrap()
            .view_dir()
            .expect("seeded")
            .entries()
            .contains_key("locked"),
        "a subtree watch commits no directory it could not read",
    );
    assert!(
        matches!(engine.profiles().get(profile).unwrap().state(), ProfileState::Idle),
        "Abandon finishes the burst to Idle",
    );

    // The obstruction heals silently. A later, unrelated in-mask event at `b` opens a fresh burst;
    // the constructor drains what was parked into what it owes.
    let t3 = t2 + Duration::from_secs(5);
    let _ = engine
        .step(Input::FsEvent { resource: file_b, event: FsEvent::Changed(ClassSet::CONTENT) }, t3);

    // The fresh burst's closing read must read the parked chain: it owes `a` (parked) and is told
    // `b` (trigger), so the emitted probe's `Chains` covers `/src/a` — the walker cannot mtime-skip
    // the formerly-unreadable region.
    let t4 = t3 + SETTLE * 2;
    let mut probe_request: Option<ProbeRequest> = None;
    while let Some(entry) = engine.pop_expired(t4) {
        let timer_out = engine.step(
            Input::TimerExpired { profile: entry.profile, kind: entry.kind, id: entry.id },
            t4,
        );
        probe_request = probe_requests(&timer_out).next_back().cloned().or(probe_request);
    }
    let closing_correlation =
        match probe_request.expect("settle expiry drives the fresh burst's Verifying") {
            ProbeRequest::Subtree { correlation, obligation, .. } => {
                match &obligation {
                    ProofObligation::Chains(chains) => {
                        assert!(
                            chains.iter().any(|p| p == &path_a),
                            "the parked chain rides the next burst's obligation; got {chains:?}",
                        );
                    }
                    ProofObligation::WholeSubtree => {
                        panic!("a closing read over a mask that hears both classes reads chains")
                    }
                }
                correlation
            }
            other => panic!("Dir-anchored Standard verify emits a Subtree probe; got {other:?}"),
        };

    // The fresh Authoritative read observes the change the abandoned burst witnessed (a's identity
    // differs from the stale baseline). What an earlier burst was told is this one's to read, not
    // its announcement: the change is a surprise, the window reopens, and the read a `settle` on
    // fires the originally-witnessed change.
    let healed = dir_snapshot(&[("a", EntryKind::File, 9), ("b", EntryKind::File, 2)]);
    let reopened = engine.step(
        Input::ProbeResponse(ProbeResponse {
            owner: profile,
            correlation: closing_correlation,
            outcome: proven(Arc::clone(&healed)),
        }),
        t4,
    );
    assert!(reopened.effects().is_empty(), "a change no event of this burst announced reopens");
    let Verify { out: fire_out, .. } =
        conclude_with(&mut engine, profile, || proven(Arc::clone(&healed)), t4);
    assert!(
        !fire_out.effects().is_empty(),
        "the originally-witnessed change fires once the obstruction heals",
    );
}

/// Evidence an abandoned burst parked testifies to a change no run answered: the Seed born over it
/// — here an overflow's reseed — is asked for quiet by it, so its window is open from its birth and
/// it rests on its first read for a closing read a `settle` on, where a Seed nothing asked for quiet
/// concludes on its first. That conclusion runs where its view differs from its baseline.
#[test]
fn parked_evidence_opens_the_window_of_the_seed_born_over_it() {
    let mut engine = Engine::new();
    let resource = anchor_dir(&mut engine, "src");
    let file_a = engine
        .tree_mut()
        .ensure_child(resource, "a", ResourceRole::User)
        .expect("test live parent");
    engine.tree_mut().set_kind(file_a, ResourceKind::File);

    let now = Instant::now();
    let snapshot = dir_snapshot(&[("a", EntryKind::File, 1)]);
    let (_, profile) = attach(
        &mut engine,
        "test",
        SubAttachAnchor::Resource(resource),
        SubtreeScan::builder().build(),
        ClassSet::DEFAULT_SUBTREE_ROOT,
        MAX_SETTLE,
        now,
    );
    let seed_done = seed_to_idle(&mut engine, profile, &snapshot, now);

    // A change at `a`, whose every read meets a directory it may not read, abandons at its deadline
    // and parks what it was told.
    let t0 = seed_done + Duration::from_millis(10);
    let _ = engine
        .step(Input::FsEvent { resource: file_a, event: FsEvent::Changed(ClassSet::CONTENT) }, t0);
    let locked: Arc<Path> = Arc::from(Path::new("/src/locked"));
    let undischarged = || ProbeOutcome::SubtreeProven {
        snapshot: dir_snapshot_nested(&[("a", leaf(EntryKind::File, 1)), ("locked", denied(3))]),
        authority: ProofAuthority::certify(BTreeSet::from([Arc::clone(&locked)])),
    };
    let t1 = t0 + MAX_SETTLE + Duration::from_secs(1);
    let _ = drain_due(&mut engine, t1);
    let _ = answer_probe(&mut engine, profile, undischarged(), t1);
    assert!(
        matches!(engine.profiles().get(profile).unwrap().state(), ProfileState::Idle),
        "abandoned"
    );

    // An overflow reseeds the Profile over what was parked: the evidence opens the window of the
    // Seed born over it.
    let t2 = t1 + Duration::from_secs(1);
    let _ = engine.step(Input::SensorOverflow { scope: OverflowScope::Global }, t2);
    assert!(
        engine
            .profiles()
            .get(profile)
            .and_then(specter_core::Profile::pre_fire_burst)
            .and_then(|burst| burst.opened.as_ref())
            .is_some_and(|opened| opened.path.is_none()),
        "the parked evidence opens the window of the Seed born over it, at no one entry",
    );

    // `a` was replaced while the change went unread. The Seed's first read meets its window open
    // and rests; its closing read a `settle` on concludes, and runs: its view differs from its
    // baseline.
    let replaced = dir_snapshot(&[("a", EntryKind::File, 9)]);
    let rested = answer_probe(&mut engine, profile, proven(Arc::clone(&replaced)), t2);
    assert!(rested.effects().is_empty(), "the Seed rests on its first read");
    let Verify { out, .. } =
        conclude_with(&mut engine, profile, || proven(Arc::clone(&replaced)), t2);
    assert_eq!(
        out.effects().len(),
        1,
        "the Seed's conclusion runs: its view differs from its baseline",
    );
}
