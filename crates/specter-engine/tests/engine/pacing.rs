//! Regression suite for the settle-timer pacing contract: an event moves the window's close to a
//! `settle` after it, and an answer the walker could not read rests the next read a `settle` on —
//! neither backs off — so a storm's burst converges a `settle` after the storm stops, unforced.

use compact_str::CompactString;
use specter_core::testkit::{dir_snap, dir_snap_nested, empty_program};
use specter_core::{
    ChildEntry, ClassSet, DirMeta, DirSnapshot, EffectScope, EntryKind, FsEvent, FsIdentity, Input,
    LeafEntry, ProbeOutcome, ProbeResponse, ProofAuthority, ResourceKind, ResourceRole,
    SubAttachAnchor, SubAttachRequest, SubtreeScan,
};
use specter_engine::Engine;
use specter_engine::testkit::{
    MAX_SETTLE, SETTLE, first_probe_correlation, probe_requests, seed_to_idle,
};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, Instant, UNIX_EPOCH};

#[test]
fn dense_event_storm_converges_naturally_below_burst_deadline() {
    let mut e = Engine::new();
    let r = e.tree_mut().ensure_root("src", ResourceRole::User);
    e.tree_mut().set_kind(r, ResourceKind::Dir);

    let now = Instant::now();
    let req = SubAttachRequest::for_anchor(
        "build".into(),
        SubAttachAnchor::Resource(r),
        SubtreeScan::builder().build(),
        MAX_SETTLE,
        SETTLE,
        empty_program(),
        EffectScope::SubtreeRoot,
        ClassSet::CONTENT,
    );
    let attach_out = e.step(Input::AttachSub(req), now);
    let sid = specter_core::testkit::first_attached_sub(&attach_out).expect("attach_sub succeeded");
    let pid = e.subs().get(sid).expect("sub").profile();
    assert!(probe_requests(&attach_out).next().is_some(), "a Seed reads at its birth");
    let snap = dir_snap(&[("a.rs", EntryKind::File, 1)]);
    // Drive the cold Seed burst to Idle; the Standard burst under test starts strictly after the
    // Seed's settle window to keep instants monotonic.
    let seed_settled = seed_to_idle(&mut e, pid, &snap, now);
    let file = e.tree().lookup(Some(r), "a.rs").expect("the Seed's commit watches a.rs");

    // Storm: 8 modify events on `a.rs` at 100 ms intervals, rebased past the Seed-establishment
    // window so the Profile is Idle when it begins.
    let storm_start = seed_settled + Duration::from_millis(10);
    let storm_step = Duration::from_millis(100);
    let storm_count = 8;
    for k in 0..storm_count {
        let t = storm_start + storm_step * k;
        let _ = e
            .step(Input::FsEvent { resource: file, event: FsEvent::Changed(ClassSet::CONTENT) }, t);
    }
    let last_event = storm_start + storm_step * (storm_count - 1);

    // Each event moved the window's close to `last_event + settle`, where its timer re-arms at its
    // pop. Drain timers from there onward; the next probe must fire close to `last_event + SETTLE`
    // (well below `burst_deadline = now + MAX_SETTLE`).
    let probe_emit = last_event + SETTLE;
    let probe_correlation = loop {
        let Some(entry) = e.pop_expired(probe_emit) else {
            panic!(
                "settle timer did not fire within `last_event + settle`; \
                 the conflation regressed: events should re-arm the debounce."
            )
        };
        let out = e.step(
            Input::TimerExpired { profile: entry.profile, kind: entry.kind, id: entry.id },
            probe_emit,
        );
        if let Some(c) = first_probe_correlation(&out) {
            break c;
        }
    };

    // The verify shows `a.rs` grown, a move its events announced over the baseline the Seed pinned:
    // the response folds to `Stable(StableReason::Natural)` on the first sample — single dispatch
    // fires the Effect.
    let grown = dir_snap_nested(&[(
        "a.rs",
        ChildEntry::Leaf(LeafEntry::synthetic(
            EntryKind::File,
            1,
            UNIX_EPOCH,
            FsIdentity::synthetic(1, 0),
        )),
    )]);
    let resp_t = probe_emit + Duration::from_millis(1);
    let stable_out = e.step(
        Input::ProbeResponse(ProbeResponse {
            owner: pid,
            correlation: probe_correlation,
            outcome: ProbeOutcome::SubtreeProven {
                snapshot: grown,
                authority: ProofAuthority::Authoritative,
            },
        }),
        resp_t,
    );
    assert_eq!(stable_out.effects().len(), 1, "Authoritative stable verdict fires one Effect");
    assert!(
        !stable_out.effects()[0].forced,
        "the burst converges before its deadline; \
         a forced Effect would mean the storm held the window open to it",
    );

    // The Effect must arrive well below the Standard burst's `burst_deadline`. The Seed runs first
    // (its own burst, single settle window); the Standard burst under test starts at its first storm
    // event (`storm_start`), so its deadline is `storm_start + MAX_SETTLE`. Natural convergence costs
    // one settle cycle; the bound tracks `last_event + SETTLE` with a 0.5×SETTLE slop margin, well
    // below the forced `burst_deadline`.
    let burst_deadline = storm_start + MAX_SETTLE;
    let upper_bound = last_event + SETTLE + SETTLE / 2 + Duration::from_millis(2);
    assert!(
        resp_t < upper_bound,
        "Effect fired at {:?} relative to the Standard burst start; \
         expected near `last_event + settle` ({:?}), well below \
         `burst_deadline` ({:?})",
        resp_t.duration_since(storm_start),
        (last_event + SETTLE).duration_since(storm_start),
        burst_deadline.duration_since(storm_start),
    );
}

#[test]
fn sustained_undischarged_response_storm_paces_at_settle() {
    // An answer the walker could not fully read (`Undischarged`) folds to `QuiescenceVerdict::Retry`,
    // and `Engine::unwalked` rests the next read a `settle` on, not on a backoff curve. We reproduce
    // a sustained-undischarged burst: every probe response refuses the obligation; no events arrive
    // in between. Each cycle's next-probe deadline must equal `last_response + settle`, regardless
    // of how many cycles preceded.
    let mut e = Engine::new();
    let r = e.tree_mut().ensure_root("src", ResourceRole::User);
    e.tree_mut().set_kind(r, ResourceKind::Dir);

    let now = Instant::now();
    let req = SubAttachRequest::for_anchor(
        "build".into(),
        SubAttachAnchor::Resource(r),
        SubtreeScan::builder().build(),
        MAX_SETTLE,
        SETTLE,
        empty_program(),
        EffectScope::SubtreeRoot,
        ClassSet::CONTENT,
    );
    let attach_out = e.step(Input::AttachSub(req), now);
    let sid = specter_core::testkit::first_attached_sub(&attach_out).expect("attach_sub succeeded");
    let pid = e.subs().get(sid).expect("sub").profile();
    assert!(probe_requests(&attach_out).next().is_some(), "a Seed reads at its birth");
    // Drive the cold Seed burst to Idle; the Standard burst under test starts strictly after the
    // Seed's settle window to keep instants monotonic.
    let seed_settled = seed_to_idle(&mut e, pid, &dir_snap(&[]), now);

    // Kick off a Standard burst with one event, rebased past the Seed-establishment window.
    let t_event = seed_settled + Duration::from_millis(10);
    let _ =
        e.step(Input::FsEvent { resource: r, event: FsEvent::Changed(ClassSet::CONTENT) }, t_event);

    // Three consecutive `ProofAuthority::Undischarged` probe responses (each folding to
    // `QuiescenceVerdict::Retry`). After each, the next probe should fire at `last_response +
    // SETTLE`, not amplified.
    let mut response_at = t_event + SETTLE;
    let unread: std::sync::Arc<std::path::Path> =
        std::sync::Arc::from(std::path::Path::new("src/opaque"));
    for cycle in 0u32..3 {
        // Drain settle timer → Verifying.
        let probe_correlation = loop {
            let entry = e.pop_expired(response_at).expect("settle timer pending");
            let out = e.step(
                Input::TimerExpired { profile: entry.profile, kind: entry.kind, id: entry.id },
                response_at,
            );
            if let Some(c) = first_probe_correlation(&out) {
                break c;
            }
        };

        // Reply with an Undischarged authority: `QuiescenceVerdict::Retry`, the next read a `settle`
        // on.
        let mut entries = BTreeMap::<CompactString, ChildEntry>::new();
        entries.insert(
            CompactString::new("file"),
            ChildEntry::Leaf(specter_core::LeafEntry::synthetic(
                specter_core::EntryKind::File,
                u64::from(cycle),
                UNIX_EPOCH,
                FsIdentity::synthetic(u64::from(cycle) + 1, 0),
            )),
        );
        let degraded_snap = Arc::new(DirSnapshot::new(
            DirMeta::synthetic(UNIX_EPOCH, FsIdentity::synthetic(0, 0)),
            0,
            entries,
        ));
        let _ = e.step(
            Input::ProbeResponse(ProbeResponse {
                owner: pid,
                correlation: probe_correlation,
                outcome: ProbeOutcome::SubtreeProven {
                    snapshot: degraded_snap,
                    authority: ProofAuthority::certify(BTreeSet::from([Arc::clone(&unread)])),
                },
            }),
            response_at,
        );

        let probe_due = response_at + SETTLE;
        assert!(
            e.next_deadline().is_some_and(|d| d <= probe_due),
            "after undischarged response cycle {cycle}, next deadline must be at most \
             last_response + settle (no exponential amplification)",
        );

        response_at = probe_due;
    }
}
