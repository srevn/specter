//! Standing-obligation lifecycle integration. Evidence a non-consuming verdict terminal parks
//! (`Abandon` — the bounded ceiling hit on a persistently unreadable chain) survives the burst that
//! witnessed it and rides the next burst's proof obligation, so the region it named cannot mtime-skip
//! against the stale baseline once the obstruction heals — the loud-once-then-silent-forever miss
//! is closed. Recovery rides the next in-mask signal, never a poll: the park preserves the terminal's
//! stop-burning-probes intent.

use compact_str::CompactString;
use specter_core::testkit::{
    denied, dir_snap, dir_snap_nested, empty_program, first_attached_sub, leaf, proven,
};
use specter_core::{
    ClassSet, Diagnostic, EffectScope, EntryKind, FsEvent, Input, OverflowScope, ProbeOp,
    ProbeOutcome, ProbeRequest, ProbeResponse, ProfileState, ProofAuthority, ProofObligation,
    ResourceKind, ResourceRole, SubAttachAnchor, SubAttachRequest, SubtreeScan,
};
use specter_engine::Engine;
use specter_engine::testkit::{
    Verify, anchor_dir, answer_walk, conclude_with, drain_due, pid_of, seed_to_idle,
};
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

const SETTLE: Duration = Duration::from_millis(100);
const MAX_SETTLE: Duration = Duration::from_secs(6);

#[test]
fn abandoned_burst_evidence_rides_next_bursts_obligation_and_fires() {
    // A Standard burst opens at file `a`; every verify meets `locked`, a directory it may not read
    // (`Undischarged`); the burst deadline forces and the forced refusal folds `Abandon` — the
    // directory named, nothing committed, and the burst's captured paths park into the standing
    // obligation. A later, unrelated in-mask event at file `b` opens a fresh burst: the drained
    // obligation widens its probe's `Chains` over the parked `a` chain, and the fresh Authoritative
    // read fires the originally-witnessed change.
    let mut e = Engine::new();
    let r = anchor_dir(&mut e, "src");
    let file_a = e.tree_mut().ensure_child(r, "a", ResourceRole::User).expect("test live parent");
    e.tree_mut().set_kind(file_a, ResourceKind::File);
    let file_b = e.tree_mut().ensure_child(r, "b", ResourceRole::User).expect("test live parent");
    e.tree_mut().set_kind(file_b, ResourceKind::File);

    // A mask that hears both classes of a subtree's proof, so the heal-side closing read ships a
    // `Chains` obligation (the parked chain is visible on the wire, not folded into a
    // `WholeSubtree`).
    let now = Instant::now();
    let snap = dir_snap(&[("a", EntryKind::File, 1), ("b", EntryKind::File, 2)]);
    let req = SubAttachRequest::for_anchor(
        CompactString::new("test"),
        SubAttachAnchor::Resource(r),
        SubtreeScan::builder().build(),
        MAX_SETTLE,
        SETTLE,
        empty_program(),
        EffectScope::SubtreeRoot,
        ClassSet::DEFAULT_SUBTREE_ROOT,
    );
    let out = e.step(Input::AttachSub(req), now);
    let sid = first_attached_sub(&out).expect("attach succeeded");
    let pid = pid_of(&e, sid);
    let seed_done = seed_to_idle(&mut e, pid, &snap, now);

    // The witnessed change: an in-mask event at `a` opens the Standard burst.
    let t0 = seed_done + Duration::from_millis(10);
    let _ =
        e.step(Input::FsEvent { resource: file_a, event: FsEvent::Changed(ClassSet::CONTENT) }, t0);

    let a_path: Arc<Path> = Arc::clone(e.tree().get(file_a).unwrap().path());
    let locked: Arc<Path> = Arc::from(a_path.with_file_name("locked"));
    let with_locked = dir_snap_nested(&[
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
    let _ = drain_due(&mut e, t1);
    let corr = e.pending_probe_for(pid).expect("Verifying probe in flight");
    let _ = e.step(
        Input::ProbeResponse(ProbeResponse {
            owner: pid,
            correlation: corr,
            outcome: undischarged(),
        }),
        t1,
    );

    // Past the burst deadline: the settle expiry re-enters Verifying, the deadline expiry forces
    // the in-flight verify, and the forced refusal folds `Abandon` — loud terminal, evidence parked,
    // Profile rests Idle.
    let t2 = t0 + MAX_SETTLE + Duration::from_secs(1);
    let _ = drain_due(&mut e, t2);
    let corr = e.pending_probe_for(pid).expect("deadline-forced verify in flight");
    let abandon_out = e.step(
        Input::ProbeResponse(ProbeResponse {
            owner: pid,
            correlation: corr,
            outcome: undischarged(),
        }),
        t2,
    );
    assert!(
        abandon_out.diagnostics.iter().any(|d| matches!(
            d,
            Diagnostic::QuiescenceCeilingUnreadable { profile, first_unread, .. }
                if *profile == pid && *first_unread == locked,
        )),
        "the forced refusal abandons loudly, naming the directory; got {:?}",
        abandon_out.diagnostics,
    );
    assert!(
        !e.profiles()
            .get(pid)
            .unwrap()
            .current_dir()
            .expect("seeded")
            .entries()
            .contains_key("locked"),
        "a subtree watch commits no directory it could not read",
    );
    assert!(
        matches!(e.profiles().get(pid).unwrap().state(), ProfileState::Idle),
        "Abandon finishes the burst to Idle",
    );

    // The obstruction heals silently. A later, unrelated in-mask event at `b` opens a fresh burst;
    // the constructor drains what was parked into what it owes.
    let t3 = t2 + Duration::from_secs(5);
    let _ =
        e.step(Input::FsEvent { resource: file_b, event: FsEvent::Changed(ClassSet::CONTENT) }, t3);

    // The fresh burst's closing read must read the parked chain: it owes `a` (parked) and is told
    // `b` (trigger), so the emitted probe's `Chains` covers `/src/a` — the walker cannot mtime-skip
    // the formerly-unreadable region.
    let t4 = t3 + SETTLE * 2;
    let mut probe_req: Option<ProbeRequest> = None;
    while let Some(entry) = e.pop_expired(t4) {
        let s = e.step(
            Input::TimerExpired { profile: entry.profile, kind: entry.kind, id: entry.id },
            t4,
        );
        for op in s.probe_ops().iter() {
            if let ProbeOp::Probe { request } = op {
                probe_req = Some(request.clone());
            }
        }
    }
    let corr = match probe_req.expect("settle expiry drives the fresh burst's Verifying") {
        ProbeRequest::Subtree { correlation, obligation, .. } => {
            match &obligation {
                ProofObligation::Chains(chains) => {
                    assert!(
                        chains.iter().any(|p| p == &a_path),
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
    let healed = dir_snap(&[("a", EntryKind::File, 9), ("b", EntryKind::File, 2)]);
    let reopened = e.step(
        Input::ProbeResponse(ProbeResponse {
            owner: pid,
            correlation: corr,
            outcome: proven(Arc::clone(&healed)),
        }),
        t4,
    );
    assert!(reopened.effects().is_empty(), "a change no event of this burst announced reopens");
    let Verify { out: fire_out, .. } =
        conclude_with(&mut e, pid, || proven(Arc::clone(&healed)), t4);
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
    let mut e = Engine::new();
    let r = anchor_dir(&mut e, "src");
    let file_a = e.tree_mut().ensure_child(r, "a", ResourceRole::User).expect("test live parent");
    e.tree_mut().set_kind(file_a, ResourceKind::File);

    let now = Instant::now();
    let snap = dir_snap(&[("a", EntryKind::File, 1)]);
    let req = SubAttachRequest::for_anchor(
        CompactString::new("test"),
        SubAttachAnchor::Resource(r),
        SubtreeScan::builder().build(),
        MAX_SETTLE,
        SETTLE,
        empty_program(),
        EffectScope::SubtreeRoot,
        ClassSet::DEFAULT_SUBTREE_ROOT,
    );
    let out = e.step(Input::AttachSub(req), now);
    let pid = pid_of(&e, first_attached_sub(&out).expect("attach succeeded"));
    let seed_done = seed_to_idle(&mut e, pid, &snap, now);

    // A change at `a`, whose every read meets a directory it may not read, abandons at its deadline
    // and parks what it was told.
    let t0 = seed_done + Duration::from_millis(10);
    let _ =
        e.step(Input::FsEvent { resource: file_a, event: FsEvent::Changed(ClassSet::CONTENT) }, t0);
    let locked: Arc<Path> = Arc::from(Path::new("/src/locked"));
    let undischarged = || ProbeOutcome::SubtreeProven {
        snapshot: dir_snap_nested(&[("a", leaf(EntryKind::File, 1)), ("locked", denied(3))]),
        authority: ProofAuthority::certify(BTreeSet::from([Arc::clone(&locked)])),
    };
    let t1 = t0 + MAX_SETTLE + Duration::from_secs(1);
    let _ = drain_due(&mut e, t1);
    let corr = e.pending_probe_for(pid).expect("the deadline's closing read in flight");
    let _ = e.step(
        Input::ProbeResponse(ProbeResponse {
            owner: pid,
            correlation: corr,
            outcome: undischarged(),
        }),
        t1,
    );
    assert!(matches!(e.profiles().get(pid).unwrap().state(), ProfileState::Idle), "abandoned");

    // An overflow reseeds the Profile over what was parked: the evidence opens the window of the
    // Seed born over it.
    let t2 = t1 + Duration::from_secs(1);
    let _ = e.step(Input::SensorOverflow { scope: OverflowScope::Global }, t2);
    assert!(
        e.profiles()
            .get(pid)
            .and_then(specter_core::Profile::pre_fire_burst)
            .and_then(|pre| pre.opened.as_ref())
            .is_some_and(|opened| opened.path.is_none()),
        "the parked evidence opens the window of the Seed born over it, at no one entry",
    );

    // `a` was replaced while the change went unread. The Seed's first read meets its window open
    // and rests; its closing read a `settle` on concludes, and runs: its view differs from its
    // baseline.
    let replaced = dir_snap(&[("a", EntryKind::File, 9)]);
    let rested = answer_walk(&mut e, pid, proven(Arc::clone(&replaced)), t2);
    assert!(rested.effects().is_empty(), "the Seed rests on its first read");
    let Verify { out, .. } = conclude_with(&mut e, pid, || proven(Arc::clone(&replaced)), t2);
    assert_eq!(
        out.effects().len(),
        1,
        "the Seed's conclusion runs: its view differs from its baseline",
    );
}
