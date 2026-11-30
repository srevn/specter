//! Engine-driving test harness.
//!
//! Gated behind the `testkit` feature (and `cfg(test)` for inline unit tests). Written against the
//! **public** `Engine` surface only, so one body serves both the integration suite (`tests/*.rs`)
//! and the inline unit tests (`src/*_tests.rs`) — touching no `pub(crate)` internals, it crosses no
//! access wall that would force two divergent copies of every driver.
//!
//! Discipline: a fn drives the engine and returns what its caller reads next; it asserts only what
//! the step it drives must do, so a failure there is a setup bug. Topology, the timeline and the
//! test's claim stay at the call site — the harness drives, the test proves.

use crate::Engine;
use specter_core::testkit::{anchor_ok, file_leaf, proven, segment_observed};
use specter_core::{
    ActiveBurst, ClassSet, Deadline, Diagnostic, DirSnapshot, Effect, EffectCompletion,
    EffectOutcome, EffectScope, EntryKind, FS_ROOT_SEGMENT, FsEvent, Input, PatternSpec,
    PostFirePhase, PreFirePhase, ProbeCorrelation, ProbeOp, ProbeOutcome, ProbeResponse, ProfileId,
    ProfileState, ResourceId, ResourceKind, ResourceRole, SpawnSpec, StepOutput, SubAttachAnchor,
    SubAttachRequest, SubAttachTarget, SubId, SubParams, SubtreeScan, TimerId, TimerKind,
};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Debounce window every fixture uses.
pub const SETTLE: Duration = Duration::from_millis(100);
/// Force-fire ceiling every fixture uses.
pub const MAX_SETTLE: Duration = Duration::from_secs(6);
/// The empty event mask (a Profile that bursts only from its own anchor).
///
/// No watch speaks for the subtree, so every closing read reads it whole, and a change no event
/// announced is a surprise its window reopens for.
pub const NO_EVENTS: ClassSet = ClassSet::EMPTY;
/// Production-realistic `EffectScope::SubtreeRoot` events mask: both classes of a subtree's proof,
/// so a closing read reads the chains of what its burst was told and owes.
pub const DEFAULT_EVENTS: ClassSet = ClassSet::DEFAULT_SUBTREE_ROOT;

/// Blanket-drain every timer due at `at`, stepping each.
///
/// Returns every [`Diagnostic`] the drained steps emit, in step order: most callers drive the engine
/// for its side effects and drop the return, but a pin that must observe a diagnostic raised while
/// a timer fires — a breach surfacing only on the timer-driven transition, say — binds it (and can
/// assert its absence too). Not `#[must_use]`: the drain is the point, the diagnostics are a
/// byproduct.
///
/// This is the *parked-siblings* drain discipline: correct when any co-Profile in flight holds no
/// timer expirable at `at` (a Verifying Profile has no settle timer; a Draining one holds only its
/// `MAX_SETTLE` deadline, far past a `start + SETTLE*2` confirm window). A Seed is driven by its
/// own id ([`seed_to_idle`]) instead, precisely so a blanket drain here cannot disturb it.
pub fn drain_due(e: &mut Engine, at: Instant) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    while let Some(en) = e.pop_expired(at) {
        let out = e.step(Input::TimerExpired { profile: en.profile, kind: en.kind, id: en.id }, at);
        diagnostics.extend(out.diagnostics);
    }
    diagnostics
}

/// Answer `pid`'s walk in flight with `outcome`, at `at`.
pub fn answer_walk(
    e: &mut Engine, pid: ProfileId, outcome: ProbeOutcome, at: Instant,
) -> StepOutput {
    let correlation = e.pending_probe_for(pid).expect("a walk in flight");
    e.step(Input::ProbeResponse(ProbeResponse { owner: pid, correlation, outcome }), at)
}

/// `SubId` → its `ProfileId` via the public registry.
#[must_use]
pub fn pid_of(e: &Engine, sid: SubId) -> ProfileId {
    e.subs().get(sid).expect("sub present").profile()
}

/// First in-flight `Probe` correlation in `out`, if any.
#[must_use]
pub fn first_probe_correlation(out: &StepOutput) -> Option<ProbeCorrelation> {
    out.probe_ops().iter().find_map(|op| match op {
        ProbeOp::Probe { request } => Some(request.correlation()),
        ProbeOp::Cancel { .. } => None,
    })
}

/// Read `pid`'s `Active(PreFire(Batching))` settle-timer id, or panic with the actual state.
///
/// Stepping a Batching burst by *its own* id (rather than a blanket drain) keeps a multi-Profile
/// setup's sibling Profiles untouched.
#[must_use]
pub fn batching_settle_id(e: &Engine, pid: ProfileId) -> TimerId {
    let p = e.profiles().get(pid).unwrap();
    match p.pre_fire_burst().map(|pre| &pre.phase) {
        Some(PreFirePhase::Batching { timer, .. }) => *timer,
        _ => panic!("expected {pid:?} in Active(PreFire(Batching)), got {:?}", p.state()),
    }
}

/// Read `pid`'s armed pre-fire deadline timer id, or panic with the actual state: stepping it fires
/// the burst's bound deterministically.
#[must_use]
pub fn burst_deadline_id(e: &Engine, pid: ProfileId) -> TimerId {
    let p = e.profiles().get(pid).unwrap();
    match p.pre_fire_burst().map(|pre| pre.deadline) {
        Some(Deadline::Armed(timer)) => timer,
        _ => panic!(
            "expected {pid:?} in Active(PreFire) with its deadline armed, got {:?}",
            p.state()
        ),
    }
}

/// Read `pid`'s `Active(PostFire(Settling))` settle-timer id, or panic with the actual state — the
/// post-fire sibling of [`batching_settle_id`].
#[must_use]
pub fn post_fire_settle_id(e: &Engine, pid: ProfileId) -> TimerId {
    let p = e.profiles().get(pid).unwrap();
    match p.post_fire_burst().map(|post| &post.phase) {
        Some(PostFirePhase::Settling { settle_timer }) => *settle_timer,
        _ => panic!("expected {pid:?} in Active(PostFire(Settling)), got {:?}", p.state()),
    }
}

/// `out` contains a `Probe` owned by `pid` — the public-surface signal that a released `Draining`
/// Profile took its read.
#[must_use]
pub fn reconfirm_probed(out: &StepOutput, pid: ProfileId) -> bool {
    out.probe_ops().iter().any(|op| {
        matches!(op, ProbeOp::Probe { request }
            if request.owner() == pid)
    })
}

/// Step `pid`'s resting timer at `at`, returning the step.
///
/// A Draining burst a descendant's finish released rests on a timer already due, and its pop takes
/// the reconfirm read. Stepped by its own id, so a sibling Profile's timers stay put.
pub fn step_reconfirm(e: &mut Engine, pid: ProfileId, at: Instant) -> StepOutput {
    let timer = batching_settle_id(e, pid);
    e.step(Input::TimerExpired { profile: pid, kind: TimerKind::Settle, id: timer }, at)
}

/// `pid`'s burst is in the `Draining` phase.
///
/// Phase-only: this does **not** assert the `BurstFinish` directive — a test that pins `ReturnToIdle`
/// vs `Reap` keeps that match inline (it is the test's claim, not drive mechanism).
#[must_use]
pub fn is_draining(e: &Engine, pid: ProfileId) -> bool {
    e.profiles().get(pid).unwrap().state().is_draining()
}

/// Step `req` in, returning the Sub it attached, that Sub's Profile, and the attach `StepOutput`.
#[must_use]
pub fn attach_request(
    e: &mut Engine, req: SubAttachRequest, now: Instant,
) -> (SubId, ProfileId, StepOutput) {
    let out = e.step(Input::AttachSub(req), now);
    let sid = specter_core::testkit::first_attached_sub(&out).expect("the request attached");
    let pid = pid_of(e, sid);
    (sid, pid, out)
}

/// Attach a subtree-root Sub at `anchor`, returning the attach `StepOutput` too — for tests asserting
/// on the attach step (probe present/absent, diagnostics).
///
/// Fixture defaults: `SETTLE`, `/bin/true`, `EffectScope::SubtreeRoot`. `max_settle` is explicit,
/// not defaulted: it folds into `config_hash`, so a distinct `max_settle` forks a distinct Profile
/// — the multi-Profile fork tests rely on that.
#[must_use]
pub fn attach_returning(
    e: &mut Engine, name: &str, anchor: SubAttachAnchor, scan: SubtreeScan, mask: ClassSet,
    max_settle: Duration, now: Instant,
) -> (SubId, ProfileId, StepOutput) {
    let req = SubAttachRequest::for_anchor(
        name.into(),
        anchor,
        scan,
        max_settle,
        SETTLE,
        specter_core::testkit::empty_program(),
        EffectScope::SubtreeRoot,
        mask,
    );
    attach_request(e, req, now)
}

/// [`attach_returning`] discarding the attach `StepOutput` — the common case. Returns `(SubId,
/// ProfileId)`.
#[must_use]
pub fn attach(
    e: &mut Engine, name: &str, anchor: SubAttachAnchor, scan: SubtreeScan, mask: ClassSet,
    max_settle: Duration, now: Instant,
) -> (SubId, ProfileId) {
    let (sid, pid, _) = attach_returning(e, name, anchor, scan, mask, max_settle, now);
    (sid, pid)
}

/// [`attach`] then drive the fresh Seed burst to pinned `Idle`. Returns `(SubId, ProfileId,
/// seed_done_instant)` — rebase later timelines strictly past `seed_done`.
#[must_use]
pub fn attach_seeded(
    e: &mut Engine, name: &str, anchor: SubAttachAnchor, scan: SubtreeScan, mask: ClassSet,
    max_settle: Duration, snap: &Arc<DirSnapshot>, start: Instant,
) -> (SubId, ProfileId, Instant) {
    let (sid, pid, _) = attach_returning(e, name, anchor, scan, mask, max_settle, start);
    let done = seed_to_idle(e, pid, snap, start);
    (sid, pid, done)
}

/// Attach a subtree-root Sub with `events: STRUCTURE`, returning `(SubId, ProfileId)`.
///
/// The resulting Profile fails [`specter_core::Profile::events_witness_quiescence`]: in-place writes
/// raise `CONTENT` events that this mask drops at the per-Profile class filter, so no watch speaks
/// for a leaf, and every closing read reads the whole subtree.
///
/// Fixture defaults: `MAX_SETTLE`, the default (unbounded) [`SubtreeScan`], name `"build"`. A test
/// needing a bounded scan or a different `max_settle` reaches for [`attach`] directly. The helper
/// exists because the `STRUCTURE`-only mask is the canonical regression scenario (the `scp`
/// user-reported bug): a file written in place is announced by nothing, and found by a read.
#[must_use]
pub fn attach_structure_only(
    e: &mut Engine, anchor: ResourceId, now: Instant,
) -> (SubId, ProfileId) {
    let (sid, pid) = attach(
        e,
        "build",
        SubAttachAnchor::Resource(anchor),
        SubtreeScan::builder().build(),
        ClassSet::STRUCTURE,
        MAX_SETTLE,
        now,
    );
    debug_assert!(
        !e.profiles()
            .get(pid)
            .expect("attach_structure_only just attached")
            .events_witness_quiescence(),
        "attach_structure_only must produce a Profile no watch speaks for whole",
    );
    (sid, pid)
}

/// Drive a Standard burst from `start_event` to a fire, answering each read with the next of
/// `responses`, and return the output of the read that fired.
///
/// Opens the burst with a `structure` change ([`FsEvent::Changed`]) on `start_event` at `now`; it
/// opens a burst on any mask that holds `structure`, and the anchor's class-filter bypass opens one
/// on a narrower mask. Each read is drained `SETTLE * 2` after the last and answered where it is
/// sent — the first the look the change owes, each later one the window's close: well past the
/// timer's instant, without reaching the deadline at `now + MAX_SETTLE`.
///
/// A read that shows what the window reopens for — an entry for the first time, a change no event
/// announced — is followed by another, and so is a look, so the canonical shapes are `[s, s]` for
/// an arrival and `[s1, s2, s2]` for a writer no event announces: `s1` reopens, `s2` reopens by a
/// surprise, and the agreeing `s2` fires.
///
/// Panics if `responses` is empty or the loop exhausts the slice without firing — the test author
/// chose the sequence, so a non-fire is a test setup bug.
#[must_use]
pub fn drive_standard_until_fired(
    e: &mut Engine, pid: ProfileId, start_event: ResourceId, responses: &[Arc<DirSnapshot>],
    now: Instant,
) -> StepOutput {
    assert!(!responses.is_empty(), "drive_standard_until_fired needs at least one read's answer");

    let event = FsEvent::Changed(ClassSet::STRUCTURE);
    let _ = e.step(Input::FsEvent { resource: start_event, event }, now);

    let mut at = now;
    for snap in responses {
        at += SETTLE * 2;
        drain_due(e, at);
        let corr = e.pending_probe_for(pid).expect("Verifying probe in flight after settle expiry");
        let out = e.step(
            Input::ProbeResponse(ProbeResponse {
                owner: pid,
                correlation: corr,
                outcome: proven(Arc::clone(snap)),
            }),
            at,
        );
        if !out.effects().is_empty() {
            return out;
        }
    }
    panic!("drive_standard_until_fired: {} answer(s) exhausted without firing", responses.len());
}

/// Assert `pid` is in cold-arm `Active(PreFire(Verifying))` and read its in-flight probe correlation.
///
/// Post-`start_seed_burst(None)` shape under the cold-arm Verifying-first contract: the probe is in
/// flight at burst construction (no Batching settle to drain on the way in), so the helper is a state
/// projection — it asserts the phase and returns the correlation plus `at` unchanged so call sites
/// stay symmetric with helpers that do advance time.
#[must_use]
pub fn assert_seed_verifying(
    e: &mut Engine, pid: ProfileId, at: Instant,
) -> (ProbeCorrelation, Instant) {
    match e.profiles().get(pid).unwrap().state() {
        ProfileState::Active(ActiveBurst::PreFire(pre), _) => assert!(
            matches!(pre.phase, PreFirePhase::Verifying { .. }),
            "expected {pid:?} in cold-arm Active(PreFire(Verifying)), got phase {:?}",
            pre.phase,
        ),
        other => panic!("expected {pid:?} Active(PreFire(Verifying)), got {other:?}"),
    }
    let correlation = e
        .pending_probe_for(pid)
        .expect("cold-arm Seed Verifying probe in flight at burst construction");
    (correlation, at)
}

/// Drive a fresh cold-arm Seed burst for `pid` through its quiescence verdict to pinned `Idle`,
/// answering the cold walk probe with `make_outcome()`.
///
/// The cold-arm Seed burst pins on the first `Authoritative` response: a `SilentPin` consequence
/// owes no quiescence proof, so its answer is not sorted, its window is closed, and the fold reaches
/// `Stable(StableReason::Natural)`; dispatch then commits the `SilentPin` (a fresh Seed with no
/// activity) and the burst finishes to Idle. The cold-arm Verifying-first contract puts the probe
/// in flight at burst construction — no Batching settle to drain on the way in.
///
/// `start` is the instant the Seed burst was constructed; the probe response steps at `start +
/// SETTLE` (one settle window past the cold-arm so later bursts get a clean rebase window). Returns
/// the step instant so the caller rebases later bursts past it. A fresh Seed emits no Effects.
#[must_use]
pub fn seed_to_idle_with(
    e: &mut Engine, pid: ProfileId, make_outcome: impl Fn() -> ProbeOutcome, start: Instant,
) -> Instant {
    let correlation = e
        .pending_probe_for(pid)
        .expect("cold-arm Seed Verifying probe in flight at burst construction");
    let at = start + SETTLE;
    let out = e.step(
        Input::ProbeResponse(ProbeResponse { owner: pid, correlation, outcome: make_outcome() }),
        at,
    );
    assert!(
        out.effects().is_empty(),
        "a fresh Seed never fires an Effect (single Authoritative pin)",
    );
    assert!(
        matches!(e.profiles().get(pid).unwrap().state(), ProfileState::Idle),
        "one Authoritative Seed sample pins the baseline → Idle for {pid:?}",
    );
    at
}

/// [`seed_to_idle_with`] answering every probe with `proven(snap)` — the Dir-anchor common case.
#[must_use]
pub fn seed_to_idle(
    e: &mut Engine, pid: ProfileId, snap: &Arc<DirSnapshot>, start: Instant,
) -> Instant {
    seed_to_idle_with(e, pid, || proven(Arc::clone(snap)), start)
}

/// The pre-fire verify dispatch outcome for `pid`: the response [`StepOutput`] and the [`Instant`]
/// the response stepped at.
///
/// One read's outcome: a read whose window stays closed fires or pins in it; one whose commit reopens
/// the window rests, and a test chains a second [`verify`] after draining the window's close, or
/// reaches for [`drive_standard_until_fired`] when the intermediate state is uninteresting.
#[derive(Debug)]
pub struct Verify {
    pub out: StepOutput,
    pub at: Instant,
}

/// The pre-fire verify dispatch for `pid`, answering the single in-flight probe with
/// `make_outcome()`.
///
/// `pid` is already in `Active(PreFire(Verifying))` (the caller has drained the settle timer driving
/// `Batching → Verifying`). The probe response steps at `start + SETTLE` — one settle window past
/// `start` to give later operations a clean instant — well within the burst's `MAX_SETTLE` ceiling.
/// A look answered so has cost a `settle`, and rests its burst twenty: answer a look where it was
/// sent ([`answer_walk`]).
///
/// The response is folded by [`specter_core::quiescence_verdict`]. An answer whose commit reopens
/// nothing — or a burst that owes no proof (cold Seed → `SilentPin`) — meets its window closed, and
/// the dispatch fires or pins inline. One that shows what the window reopens for (an entry for the
/// first time, a change no event announced) folds to [`specter_core::QuiescenceVerdict::Retry`],
/// and the helper returns that step; the caller drains the window's close and calls [`verify`] again.
#[must_use]
pub fn verify_with(
    e: &mut Engine, pid: ProfileId, make_outcome: impl Fn() -> ProbeOutcome, start: Instant,
) -> Verify {
    let corr = e.pending_probe_for(pid).expect("Verifying probe in flight at verify_with entry");
    let at = start + SETTLE;
    let out = e.step(
        Input::ProbeResponse(ProbeResponse {
            owner: pid,
            correlation: corr,
            outcome: make_outcome(),
        }),
        at,
    );
    Verify { out, at }
}

/// [`verify_with`] answering the sample with `proven(snap)` — the `Subtree` common case for the
/// pre-fire verify dispatch.
#[must_use]
pub fn verify(e: &mut Engine, pid: ProfileId, snap: &Arc<DirSnapshot>, start: Instant) -> Verify {
    verify_with(e, pid, || proven(Arc::clone(snap)), start)
}

/// Answer `pid`'s reads with `make_outcome()` until its burst concludes — fires, seals, defers or
/// parks — and return the concluding read's outcome.
///
/// Each read — a look a listing's event or a departure owes, or the window's close — is drained
/// `SETTLE * 2` after the last where no read is in flight and answered where it is sent; a look,
/// and a read that shows what the window reopens for (an entry for the first time, a read over no
/// view), is followed by another, as the burst takes it.
///
/// Panics where a few reads do not conclude it: the test chose the answers, so a burst that keeps
/// reopening is a setup bug.
#[must_use]
pub fn conclude_with(
    e: &mut Engine, pid: ProfileId, make_outcome: impl Fn() -> ProbeOutcome, start: Instant,
) -> Verify {
    let mut at = start;
    for _ in 0..4 {
        if e.pending_probe_for(pid).is_none() {
            at += SETTLE * 2;
            drain_due(e, at);
        }
        let correlation = e.pending_probe_for(pid).expect("a read in flight at the window's close");
        let out = e.step(
            Input::ProbeResponse(ProbeResponse {
                owner: pid,
                correlation,
                outcome: make_outcome(),
            }),
            at,
        );
        let rested = matches!(
            e.profiles().get(pid).map(specter_core::Profile::state),
            Some(ProfileState::Active(ActiveBurst::PreFire(pre), _))
                if matches!(pre.phase, PreFirePhase::Batching { .. })
        );
        if !rested {
            return Verify { out, at };
        }
    }
    panic!("conclude_with: {pid:?}'s burst kept reopening");
}

/// The clean post-fire rebase to Idle for `pid`.
///
/// `pid` is already in `Active(PostFire(Rebasing))` with the rebase probe in flight —
/// `EffectComplete` drove `Awaiting → Rebasing` directly (probe-first), so there is no settle window
/// before the first sample. Answers the in-flight rebase probe with `proven(snap)`; the response
/// settles → commit + finish (or restart on a non-empty residual).
///
/// Returns the finish step output and its instant. **Carve-out:** a test that injects a custom absorb
/// in the final window or exercises the loop-back (which re-enters `Settling`) composes the finer
/// primitives inline.
#[derive(Debug)]
pub struct RebasePostFire {
    pub finish: StepOutput,
    pub finish_at: Instant,
}

#[must_use]
pub fn rebase_post_fire_to_idle(
    e: &mut Engine, pid: ProfileId, snap: &Arc<DirSnapshot>, at: Instant,
) -> RebasePostFire {
    let corr = e
        .pending_probe_for(pid)
        .expect("EffectComplete drove Awaiting → Rebasing with the rebase probe in flight");
    let finish = e.step(
        Input::ProbeResponse(ProbeResponse {
            owner: pid,
            correlation: corr,
            outcome: proven(Arc::clone(snap)),
        }),
        at,
    );
    RebasePostFire { finish, finish_at: at }
}

/// Respond to `owner`'s single in-flight descent probe with `SegmentObserved { kind }`.
///
/// `Some(kind)` — the awaited head segment exists (the engine advances one path component or
/// materialises the anchor, opening a Seed); `None` — absent under a healthy prefix (the descent
/// parks on the standing absence observation).
///
/// Returns the full `StepOutput`: the caller reads the next descent correlation, asserts the terminal
/// Seed shape, or asserts no-progress. Descent runs outside the Burst lifecycle, so this is a
/// primitive beside [`assert_seed_verifying`], composing neither.
#[must_use]
pub fn descent_advance(
    e: &mut Engine, owner: ProfileId, kind: Option<EntryKind>, at: Instant,
) -> StepOutput {
    let correlation = e.pending_probe_for(owner).expect("descent probe in flight");
    e.step(
        Input::ProbeResponse(ProbeResponse { owner, correlation, outcome: segment_observed(kind) }),
        at,
    )
}

/// Answer `pid`'s single in-flight probe with `AnchorOk(file_leaf(File, inode))` at `at`.
///
/// The File-anchor sample primitive, sibling of [`verify_with`] minus the settle-window shift:
/// replace/recovery fixtures pace their own instants across the loss → descent → Seed hops.
#[must_use]
pub fn respond_anchor_file(e: &mut Engine, pid: ProfileId, inode: u64, at: Instant) -> StepOutput {
    let correlation = e.pending_probe_for(pid).expect("probe in flight");
    e.step(
        Input::ProbeResponse(ProbeResponse {
            owner: pid,
            correlation,
            outcome: anchor_ok(file_leaf(EntryKind::File, inode)),
        }),
        at,
    )
}

/// Drive one full Standard fire cycle on a File anchor.
///
/// A `content` change at `anchor` → the window's close → a read (`AnchorOk`, `inode`) → the read a
/// `settle` on fires exactly one Effect → `EffectComplete(Ok)` → the rebase (same `inode`) commits
/// → Idle. Returns the instant the cycle rests at.
///
/// `inode` should differ from the baseline's so B1 dedup never suppresses the fire. Another object
/// under the anchor's name is a change its own event did not announce, so the first read reopens
/// the window and the second, finding nothing new, fires.
#[must_use]
pub fn fire_standard_once(
    e: &mut Engine, sid: SubId, anchor: ResourceId, inode: u64, now: Instant,
) -> Instant {
    let pid = pid_of(e, sid);
    let _ = e
        .step(Input::FsEvent { resource: anchor, event: FsEvent::Changed(ClassSet::CONTENT) }, now);
    let at = now + SETTLE * 2;
    drain_due(e, at);
    let out = respond_anchor_file(e, pid, inode, at);
    assert!(out.effects().is_empty(), "another object at the anchor reopens the window");
    let at = at + SETTLE * 2;
    drain_due(e, at);
    let out = respond_anchor_file(e, pid, inode, at);
    assert_eq!(out.effects().len(), 1, "standard burst fires one effect");
    let _ = complete_effect_to_rebasing(e, &out.effects()[0], at);
    let out = respond_anchor_file(e, pid, inode, at);
    assert!(out.effects().is_empty(), "rebase commits without re-firing");
    assert!(
        matches!(e.profiles().get(pid).unwrap().state(), ProfileState::Idle),
        "fire cycle rests at Idle for {pid:?}",
    );
    at
}

/// Drive the burst's single fired Effect, `effect`, into Rebasing.
///
/// Steps its `EffectComplete::Ok`; the burst advances `Awaiting → Rebasing` (probe-first) via
/// `on_effect_complete::LastReached + ReturnToIdle`, minting the `WholeSubtree` rebase probe
/// immediately, and the step output is returned. This is the single-`Ok`, single-effect prologue
/// before [`rebase_post_fire_to_idle`], which answers the now-in-flight probe. Multi-effect /
/// `Failed`-mix awaiting tests keep their explicit loop inline (they assert the outstanding-count
/// decrement).
///
/// **Carve-out callers** that need the rebase probe correlation (e.g. answering with a custom
/// `Vanished` / `Failed` outcome) read it via `pending_probe_for(pid)` right after this step — the
/// probe is already in flight, no settle expiry between.
#[must_use]
pub fn complete_effect_to_rebasing(e: &mut Engine, effect: &Effect, at: Instant) -> StepOutput {
    e.step(Input::EffectComplete(EffectCompletion::of(effect, EffectOutcome::Ok)), at)
}

/// Ensure a `User`-roled `Dir` root named `name`, returning its id.
///
/// The single-root sibling of [`pre_place_dir`] (an FS-root chain): the anchor a subtree-root Sub
/// attaches at. A File-anchor test overrides the kind at the call site (`set_kind(.., File)`).
pub fn anchor_dir(e: &mut Engine, name: &str) -> ResourceId {
    let r = e.tree_mut().ensure_root(name, ResourceRole::User);
    e.tree_mut().set_kind(r, ResourceKind::Dir);
    r
}

/// Pre-place a `User`-roled `Dir` chain (FS-root through `segments`), returning the deepest resource.
///
/// Every real (non-root) segment is classified `Dir`, so the chain models directories the engine
/// has already discovered on disk — each slot reads [`specter_core::Resource::is_disk_observed`],
/// not as a never-observed scaffold. The FS-root stays the `Unknown` wildcard the bootstrap intends.
/// Kinding only the leaf would leave intermediates looking unobserved, so a `Path` attach over them
/// would descend from `/` rather than the pre-placed prefix.
pub fn pre_place_dir(e: &mut Engine, segments: &[&str]) -> ResourceId {
    let mut comps = Vec::with_capacity(segments.len() + 1);
    comps.push(FS_ROOT_SEGMENT);
    comps.extend_from_slice(segments);
    let leaf = e.tree_mut().ensure_path(&comps, ResourceRole::User).expect("non-empty fixture");
    let mut cur = None;
    for comp in &comps {
        let id = e.tree().lookup(cur, comp);
        if *comp != FS_ROOT_SEGMENT
            && let Some(id) = id
        {
            e.tree_mut().set_kind(id, ResourceKind::Dir);
        }
        cur = id;
    }
    leaf
}

/// The fixtures' dynamic watch over `pattern`.
///
/// Each Sub it mints fires on the default (unbounded) subtree scan under [`NO_EVENTS`] and
/// [`MAX_SETTLE`], debounced at [`SETTLE`], launching `/bin/true` (`empty_program`); the template's
/// own Profile takes the pattern's identity. A request is plain fields: a pin that needs another
/// scope, mask, scan or program writes it over this one.
#[must_use]
pub fn discovery_req(name: &str, pattern: &str) -> SubAttachRequest {
    SubAttachRequest {
        name: name.into(),
        target: SubAttachTarget::Pattern(Arc::new(
            PatternSpec::parse(pattern).expect("valid test pattern"),
        )),
        scan: SubtreeScan::builder().build(),
        max_settle: MAX_SETTLE,
        events: NO_EVENTS,
        params: SubParams {
            settle: SETTLE,
            spawn: SpawnSpec::new(specter_core::testkit::empty_program(), EffectScope::SubtreeRoot),
        },
    }
}

/// Attach the fixture template ([`discovery_req`]) for `pattern`, returning the attach `StepOutput`
/// too.
///
/// It anchors at the pattern's literal prefix: one the fixture pre-placed ([`pre_place_dir`])
/// resolves at once, any other descends.
#[must_use]
pub fn attach_discovery_returning(
    e: &mut Engine, name: &str, pattern: &str, now: Instant,
) -> (SubId, ProfileId, StepOutput) {
    attach_request(e, discovery_req(name, pattern), now)
}

/// [`attach_discovery_returning`] discarding the attach `StepOutput` — the common case.
#[must_use]
pub fn attach_discovery(
    e: &mut Engine, name: &str, pattern: &str, now: Instant,
) -> (SubId, ProfileId) {
    let (sid, pid, _) = attach_discovery_returning(e, name, pattern, now);
    (sid, pid)
}

/// The Subs `template` minted, keyed by each one's anchor slot.
#[must_use]
pub fn minted_subs_of(e: &Engine, template: SubId) -> BTreeMap<ResourceId, SubId> {
    e.subs()
        .minted(template)
        .map(|mid| {
            let anchor = e
                .profiles()
                .get(pid_of(e, mid))
                .expect("a live minted Sub's Profile is live")
                .resource();
            (anchor, mid)
        })
        .collect()
}

/// Step every timer due at `at`: where the last walk the steps emit is rooted, where one does — a
/// burst's verify, its settle timer expired.
#[must_use]
pub fn verify_walk(e: &mut Engine, at: Instant) -> Option<PathBuf> {
    let mut walked = None;
    while let Some(due) = e.pop_expired(at) {
        let out =
            e.step(Input::TimerExpired { profile: due.profile, kind: due.kind, id: due.id }, at);
        walked = last_probe_path(&out).or(walked);
    }
    walked
}

/// The latest outstanding probe target-path in emission order.
#[must_use]
pub fn last_probe_path(out: &StepOutput) -> Option<PathBuf> {
    out.probe_ops().iter().rev().find_map(|op| match op {
        ProbeOp::Probe { request } => Some(request.target_path().to_path_buf()),
        ProbeOp::Cancel { .. } => None,
    })
}
