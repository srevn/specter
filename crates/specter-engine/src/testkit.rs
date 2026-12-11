//! The engine's test fixtures: the functions that drive an `Engine` a step at a time, and
//! [`DiskWatcher`], the watcher over one stated disk a step's round is lent.
//!
//! Gated behind the `testkit` feature. Written against the **public** `Engine` surface only, so one
//! body serves both the integration suite (`tests/engine/`) and the inline unit tests — touching no
//! `pub(crate)` internals, it crosses no access wall that would force two divergent copies of every
//! driver.
//!
//! Discipline: a fn drives the engine and returns what its caller reads next; it asserts only what
//! the step it drives must do, so a failure there is a setup bug. Topology, the timeline and the
//! test's claim stay at the call site — the harness drives, the test proves.

pub mod harness;

pub use harness::DiskWatcher;

use crate::{Engine, Input, ProbeOp, StepOutput};
use specter_core::testkit::{proven, target_path};
use specter_core::{
    ActiveBurst, ClassSet, ContribKey, Deadline, Diagnostic, DirSnapshot, Effect, EffectCompletion,
    EffectOutcome, EffectScope, FS_ROOT_SEGMENT, FsEvent, PatternSpec, PreFirePhase,
    ProbeCorrelation, ProbeOutcome, ProbeRequest, ProbeResponse, ProfileId, ProfileState,
    ResourceId, ResourceKind, ResourceRole, SpawnSpec, SubAttachAnchor, SubAttachRequest,
    SubAttachTarget, SubId, SubParameters, SubtreeScan, TimerId, Tree, WatchFailure, WatchOutcome,
};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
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
/// A watch refused for want of a descriptor: `EMFILE`, 24 on every supported kernel, written as a
/// number since the engine keeps no `libc`.
pub const PRESSURE: WatchFailure = WatchFailure::Pressure { errno: 24 };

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
pub fn drain_due(engine: &mut Engine, at: Instant) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    while let Some(due) = engine.pop_expired(at) {
        let out = engine
            .step(Input::TimerExpired { profile: due.profile, kind: due.kind, id: due.id }, at);
        diagnostics.extend(out.diagnostics);
    }
    diagnostics
}

/// Answer the probe `profile` has in flight with `outcome`, at `at`: a walk's, a descent's or a file
/// anchor's, whatever the outcome says it read.
pub fn answer_probe(
    engine: &mut Engine, profile: ProfileId, outcome: ProbeOutcome, at: Instant,
) -> StepOutput {
    let correlation = engine.pending_probe_for(profile).expect("a probe in flight");
    engine.step(Input::ProbeResponse(ProbeResponse { owner: profile, correlation, outcome }), at)
}

/// The sensor's answer to `resource`'s watch, which `asker` asked for.
#[must_use]
pub const fn watch_response(
    resource: ResourceId, asker: Option<ContribKey>, outcome: WatchOutcome,
) -> Input {
    Input::WatchResponse { resource, asker, outcome }
}

/// The sensor's refusal of `resource`'s watch, an op no claim's arrival asked for.
#[must_use]
pub const fn refused(resource: ResourceId, failure: WatchFailure) -> Input {
    watch_response(resource, None, WatchOutcome::Failed(failure))
}

/// `SubId` → its `ProfileId` via the public registry.
#[must_use]
pub fn profile_of(engine: &Engine, sub: SubId) -> ProfileId {
    engine.subs().get(sub).expect("sub present").profile()
}

/// The requests `out` sends its reads with, in owner order: its `Probe` ops' requests.
pub fn probe_requests(out: &StepOutput) -> impl DoubleEndedIterator<Item = &ProbeRequest> {
    out.probe_ops().iter().filter_map(|op| match op {
        ProbeOp::Probe { request } => Some(request),
        ProbeOp::Cancel { .. } => None,
    })
}

/// Whether `out` sends a read for `profile`.
#[must_use]
pub fn probes(out: &StepOutput, profile: ProfileId) -> bool {
    probe_requests(out).any(|request| request.owner() == profile)
}

/// The correlation of the first read `out` sends ([`probe_requests`]).
#[must_use]
pub fn first_probe_correlation(out: &StepOutput) -> Option<ProbeCorrelation> {
    probe_requests(out).next().map(ProbeRequest::correlation)
}

/// The path the last read `out` sends targets ([`probe_requests`]).
#[must_use]
pub fn last_probe_path(out: &StepOutput) -> Option<PathBuf> {
    probe_requests(out).next_back().map(|request| target_path(request).to_path_buf())
}

/// Read `id`'s `Active(PreFire(Batching))` settle-timer id, or panic with the actual state.
///
/// Stepping a Batching burst by *its own* id (rather than a blanket drain) keeps a multi-Profile
/// setup's sibling Profiles untouched.
#[must_use]
pub fn settle_timer(engine: &Engine, id: ProfileId) -> TimerId {
    let profile = engine.profiles().get(id).unwrap();
    match profile.pre_fire_burst().map(|burst| &burst.phase) {
        Some(PreFirePhase::Batching { timer, .. }) => *timer,
        _ => panic!("expected {id:?} in Active(PreFire(Batching)), got {:?}", profile.state()),
    }
}

/// Read `id`'s armed pre-fire deadline timer id, or panic with the actual state: stepping it fires
/// the burst's bound deterministically.
#[must_use]
pub fn deadline_timer(engine: &Engine, id: ProfileId) -> TimerId {
    let profile = engine.profiles().get(id).unwrap();
    match profile.pre_fire_burst().map(|burst| burst.deadline) {
        Some(Deadline::Armed(timer)) => timer,
        _ => panic!(
            "expected {id:?} in Active(PreFire) with its deadline armed, got {:?}",
            profile.state()
        ),
    }
}

/// First [`SubId`] minted by a [`Diagnostic::SubAttached`].
///
/// Returns `None` if no such diagnostic is present — i.e., the attach was rejected at the path gate
/// ([`Diagnostic::AttachPathInvalid`]) or the output is from a non-attach step.
#[must_use]
pub fn first_attached_sub(out: &StepOutput) -> Option<SubId> {
    out.diagnostics.iter().find_map(|d| match d {
        Diagnostic::SubAttached { sub, .. } => Some(sub.id),
        _ => None,
    })
}

/// Step `request` in, returning the Sub it attached, that Sub's Profile, and the attach `StepOutput`.
#[must_use]
pub fn attach_request(
    engine: &mut Engine, request: SubAttachRequest, at: Instant,
) -> (SubId, ProfileId, StepOutput) {
    let out = engine.step(Input::AttachSub(request), at);
    let sub = first_attached_sub(&out).expect("the request attached");
    let profile = profile_of(engine, sub);
    (sub, profile, out)
}

/// The fixtures' watch at `anchor`.
///
/// Its Profile scans the default (unbounded) subtree under [`NO_EVENTS`] and [`MAX_SETTLE`],
/// debounced at [`SETTLE`], and launches `/bin/true` (`empty_program`) for the subtree. A request
/// is plain fields: a pin that needs another value writes it over this one.
#[must_use]
pub fn anchor_request(name: &str, anchor: SubAttachAnchor) -> SubAttachRequest {
    SubAttachRequest {
        name: name.into(),
        target: SubAttachTarget::At(anchor),
        scan: SubtreeScan::builder().build(),
        max_settle: MAX_SETTLE,
        events: NO_EVENTS,
        parameters: SubParameters {
            settle: SETTLE,
            spawn: SpawnSpec::new(specter_core::testkit::empty_program(), EffectScope::SubtreeRoot),
        },
    }
}

/// Attach a subtree-root Sub at `anchor`, returning the attach `StepOutput` too — for tests asserting
/// on the attach step (probe present/absent, diagnostics).
///
/// The request is [`anchor_request`]'s, scanning `scan` under `events` and `max_settle`. `max_settle`
/// is explicit, not defaulted: it folds into `config_hash`, so a distinct `max_settle` forks a
/// distinct Profile — the multi-Profile fork tests rely on that.
#[must_use]
pub fn attach_returning(
    engine: &mut Engine, name: &str, anchor: SubAttachAnchor, scan: SubtreeScan, events: ClassSet,
    max_settle: Duration, at: Instant,
) -> (SubId, ProfileId, StepOutput) {
    let request = SubAttachRequest { scan, max_settle, events, ..anchor_request(name, anchor) };
    attach_request(engine, request, at)
}

/// [`attach_returning`] discarding the attach `StepOutput` — the common case. Returns `(SubId,
/// ProfileId)`.
#[must_use]
pub fn attach(
    engine: &mut Engine, name: &str, anchor: SubAttachAnchor, scan: SubtreeScan, events: ClassSet,
    max_settle: Duration, at: Instant,
) -> (SubId, ProfileId) {
    let (sub, profile, _) = attach_returning(engine, name, anchor, scan, events, max_settle, at);
    (sub, profile)
}

/// [`attach`] then drive the fresh Seed burst to pinned `Idle`. Returns `(SubId, ProfileId,
/// seed_done_instant)` — rebase later timelines strictly past `seed_done`.
#[must_use]
pub fn attach_seeded(
    engine: &mut Engine, name: &str, anchor: SubAttachAnchor, scan: SubtreeScan, events: ClassSet,
    max_settle: Duration, snapshot: &Arc<DirSnapshot>, start: Instant,
) -> (SubId, ProfileId, Instant) {
    let (sub, profile, _) = attach_returning(engine, name, anchor, scan, events, max_settle, start);
    let done = seed_to_idle(engine, profile, snapshot, start);
    (sub, profile, done)
}

/// Attach a subtree-root Sub with `events: STRUCTURE`, returning `(SubId, ProfileId)`.
///
/// The resulting Profile leaves `content` unannounced ([`specter_core::Profile::unannounced`]): no
/// file holds a watch, so no watch speaks for a leaf, and every closing read reads the whole subtree.
///
/// Fixture defaults: `MAX_SETTLE`, the default (unbounded) [`SubtreeScan`], name `"build"`. A test
/// needing a bounded scan or a different `max_settle` reaches for [`attach`] directly. The helper
/// exists because the `STRUCTURE`-only mask is the canonical regression scenario (the `scp`
/// user-reported bug): a file written in place is announced by nothing, and found by a read.
#[must_use]
pub fn attach_structure_only(
    engine: &mut Engine, anchor: ResourceId, at: Instant,
) -> (SubId, ProfileId) {
    let (sub, profile) = attach(
        engine,
        "build",
        SubAttachAnchor::Resource(anchor),
        SubtreeScan::builder().build(),
        ClassSet::STRUCTURE,
        MAX_SETTLE,
        at,
    );
    debug_assert_eq!(
        engine.profiles().get(profile).expect("attach_structure_only just attached").unannounced(),
        ClassSet::CONTENT,
        "attach_structure_only must produce a Profile that leaves content unannounced",
    );
    (sub, profile)
}

/// Drive a fresh cold Seed burst for `profile` through its quiescence verdict to pinned `Idle`,
/// answering its read at its birth with `outcome`.
///
/// The cold Seed burst pins on the first `Authoritative` response: a first read is the baseline, so
/// its answer is not sorted, its window is closed, and the fold reaches
/// `Stable(StableReason::Natural)` over a view equal to its baseline, and the burst finishes to Idle.
/// A Seed reads at its birth — no Batching settle to drain on the way in.
///
/// `start` is the instant the Seed burst was constructed; the probe response steps at `start +
/// SETTLE` (one settle window past its birth so later bursts get a clean rebase window). Returns
/// the step instant so the caller rebases later bursts past it. A fresh Seed emits no Effects.
#[must_use]
pub fn seed_to_idle_with(
    engine: &mut Engine, profile: ProfileId, outcome: ProbeOutcome, start: Instant,
) -> Instant {
    let at = start + SETTLE;
    let out = answer_probe(engine, profile, outcome, at);
    assert!(
        out.effects().is_empty(),
        "a fresh Seed never fires an Effect (single Authoritative pin)",
    );
    assert!(
        matches!(engine.profiles().get(profile).unwrap().state(), ProfileState::Idle),
        "one Authoritative Seed sample pins the baseline → Idle for {profile:?}",
    );
    at
}

/// [`seed_to_idle_with`] answering with `proven(snapshot)` — the Dir-anchor common case.
#[must_use]
pub fn seed_to_idle(
    engine: &mut Engine, profile: ProfileId, snapshot: &Arc<DirSnapshot>, start: Instant,
) -> Instant {
    seed_to_idle_with(engine, profile, proven(Arc::clone(snapshot)), start)
}

/// The pre-fire verify dispatch outcome for `profile`: the response [`StepOutput`] and the
/// [`Instant`] the response stepped at.
///
/// One read's outcome: a read whose window stays closed fires or pins in it; one whose commit reopens
/// the window rests, and a test chains a second [`verify`] after draining the window's close, or
/// reaches for [`conclude_with`] when the intermediate state is uninteresting.
#[derive(Debug)]
pub struct Verify {
    pub out: StepOutput,
    pub at: Instant,
}

/// The pre-fire verify dispatch for `profile`, answering the single in-flight probe with
/// `proven(snapshot)`.
///
/// `profile` is already in `Active(PreFire(Verifying))` (the caller has drained the settle timer
/// driving `Batching → Verifying`). The probe response steps at `start + SETTLE` — one settle window
/// past `start` to give later operations a clean instant — well within the burst's `MAX_SETTLE`
/// ceiling. A look answered so has cost a `settle`, and rests its burst twenty: answer a look where
/// it was sent ([`answer_probe`]).
///
/// The response is folded by [`specter_core::quiescence_verdict`]. An answer whose commit reopens
/// nothing — or a Profile's first read, which is its baseline — meets its window closed, and the
/// dispatch fires or pins inline. One that shows what the window reopens for (an entry for the first
/// time, a change no event announced) folds to [`specter_core::QuiescenceVerdict::Retry`], and the
/// helper returns that step; the caller drains the window's close and calls [`verify`] again.
#[must_use]
pub fn verify(
    engine: &mut Engine, profile: ProfileId, snapshot: &Arc<DirSnapshot>, start: Instant,
) -> Verify {
    let at = start + SETTLE;
    Verify { out: answer_probe(engine, profile, proven(Arc::clone(snapshot)), at), at }
}

/// Answer `profile`'s reads with `make_outcome()` until its burst concludes — fires, seals, defers
/// or parks — and return the concluding read's outcome.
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
    engine: &mut Engine, profile: ProfileId, make_outcome: impl Fn() -> ProbeOutcome,
    start: Instant,
) -> Verify {
    let mut at = start;
    for _ in 0..4 {
        if engine.pending_probe_for(profile).is_none() {
            at += SETTLE * 2;
            drain_due(engine, at);
        }
        let out = answer_probe(engine, profile, make_outcome(), at);
        let rested = matches!(
            engine.profiles().get(profile).map(specter_core::Profile::state),
            Some(ProfileState::Active(ActiveBurst::PreFire(burst), _))
                if matches!(burst.phase, PreFirePhase::Batching { .. })
        );
        if !rested {
            return Verify { out, at };
        }
    }
    panic!("conclude_with: {profile:?}'s burst kept reopening");
}

/// Drive the burst's single fired Effect, `effect`, into Rebasing, as a command that wrote its tree.
///
/// Steps a change at the Effect's anchor while its command runs — a listing's at a directory, a
/// file's own at a file — so the run leaves something to read, then its `EffectComplete::Ok`: the
/// burst advances `Awaiting → Rebasing`, its rebase probe in flight, and that step's output is
/// returned. The change is said to every Profile and descent waiting at the anchor's slot: a test
/// where another listens there, or one of a run that left nothing to read, steps the completion
/// itself. This is the single-`Ok`, single-effect prologue to the rebase's answer, whatever it reads
/// ([`answer_probe`]). Multi-effect / `Failed`-mix awaiting tests keep their explicit loop inline
/// (they assert the outstanding-count decrement).
#[must_use]
pub fn complete_effect_to_rebasing(
    engine: &mut Engine, effect: &Effect, at: Instant,
) -> StepOutput {
    let written = match effect.anchor_kind {
        ResourceKind::File => ClassSet::CONTENT,
        ResourceKind::Dir | ResourceKind::Unknown => ClassSet::STRUCTURE,
    };
    let _ = engine
        .step(Input::FsEvent { resource: effect.anchor, event: FsEvent::Changed(written) }, at);
    engine.step(Input::EffectComplete(EffectCompletion::new(effect, EffectOutcome::Ok)), at)
}

/// Ensure a `User`-roled `Dir` root named `name`, returning its id.
///
/// The single-root sibling of [`pre_place_dir`] (an FS-root chain): the anchor a subtree-root Sub
/// attaches at. A File-anchor test overrides the kind at the call site (`set_kind(.., File)`).
pub fn anchor_dir(engine: &mut Engine, name: &str) -> ResourceId {
    let resource = engine.tree_mut().ensure_root(name, ResourceRole::User);
    engine.tree_mut().set_kind(resource, ResourceKind::Dir);
    resource
}

/// Pre-place a chain of `Dir` slots (FS-root through `segments`, its leaf `User`-roled), returning
/// the leaf.
///
/// Every real (non-root) segment is classified `Dir`, so the chain models directories the engine
/// has already discovered on disk — each slot reads [`specter_core::Resource::is_disk_observed`],
/// not as a never-observed scaffold. The FS-root stays the `Unknown` wildcard the bootstrap intends.
/// Kinding only the leaf would leave intermediates looking unobserved, so a `Path` attach over them
/// would descend from `/` rather than the pre-placed prefix.
pub fn pre_place_dir(engine: &mut Engine, segments: &[&str]) -> ResourceId {
    let path = Tree::parse_attach_path(&Path::new(FS_ROOT_SEGMENT).join(segments.join("/")))
        .expect("an absolute fixture");
    let leaf = engine.tree_mut().ensure_path(&path, ResourceRole::User);
    let mut current = leaf;
    while let Some(parent) = engine.tree().parent(current) {
        engine.tree_mut().set_kind(current, ResourceKind::Dir);
        current = parent;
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
pub fn discovery_request(name: &str, pattern: &str) -> SubAttachRequest {
    SubAttachRequest {
        name: name.into(),
        target: SubAttachTarget::Pattern(Arc::new(
            PatternSpec::parse(pattern).expect("valid test pattern"),
        )),
        scan: SubtreeScan::builder().build(),
        max_settle: MAX_SETTLE,
        events: NO_EVENTS,
        parameters: SubParameters {
            settle: SETTLE,
            spawn: SpawnSpec::new(specter_core::testkit::empty_program(), EffectScope::SubtreeRoot),
        },
    }
}

/// Attach the fixture template ([`discovery_request`]) for `pattern`, returning the attach
/// `StepOutput` too.
///
/// It anchors at the pattern's literal prefix: one the fixture pre-placed ([`pre_place_dir`])
/// resolves at once, any other descends.
#[must_use]
pub fn attach_discovery_returning(
    engine: &mut Engine, name: &str, pattern: &str, at: Instant,
) -> (SubId, ProfileId, StepOutput) {
    attach_request(engine, discovery_request(name, pattern), at)
}

/// [`attach_discovery_returning`] discarding the attach `StepOutput` — the common case.
#[must_use]
pub fn attach_discovery(
    engine: &mut Engine, name: &str, pattern: &str, at: Instant,
) -> (SubId, ProfileId) {
    let (sub, profile, _) = attach_discovery_returning(engine, name, pattern, at);
    (sub, profile)
}

/// The Subs `template` minted, keyed by each one's anchor slot.
#[must_use]
pub fn minted_subs_of(engine: &Engine, template: SubId) -> BTreeMap<ResourceId, SubId> {
    engine
        .subs()
        .minted(template)
        .map(|sub| {
            let anchor = engine
                .profiles()
                .get(profile_of(engine, sub))
                .expect("a live minted Sub's Profile is live")
                .resource();
            (anchor, sub)
        })
        .collect()
}

/// Step every timer due at `at`: where the last walk the steps emit is rooted, where one does — a
/// burst's verify, its settle timer expired.
#[must_use]
pub fn verify_walk(engine: &mut Engine, at: Instant) -> Option<PathBuf> {
    let mut walked = None;
    while let Some(due) = engine.pop_expired(at) {
        let out = engine
            .step(Input::TimerExpired { profile: due.profile, kind: due.kind, id: due.id }, at);
        walked = last_probe_path(&out).or(walked);
    }
    walked
}
