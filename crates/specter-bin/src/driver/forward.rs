//! Downstream dispatch — the terminal-consumer drain of a [`StepOutput`], the [`Diagnostic`] →
//! tracing map, and the diagnostic fan-out to operator-IPC subscribers.
//!
//! [`EngineDriver::forward`] ships every [`StepOutput`] onward: `watch_ops` → [`answer_watch_ops`]
//! (inline against the owned watcher, each refusal stepped at once and its output taken in);
//! `probe_ops` → `prober.submit` / `cancel`; `cancel_effects` + `effects` → `actuator_io.effects_tx`
//! (lifted to [`EffectOp::Cancel`] / [`EffectOp::Submit`], cancels first so a defensive same-step
//! cancel + submit for one profile would kill stale before spawn new); `diagnostics` →
//! [`log_diagnostic`] AND [`crate::driver::Hub::dispatch_to_subscribers`] (fan-out to live IPC
//! subscribers, with a single `SystemTime::now()` capture per `StepOutput` so every subscriber sees
//! byte-identical `at` for the same emission).
//!
//! **No `shutdown_engine_rx` arm.** Signals dispatch inline on the reactor thread via
//! [`super::EngineDriver::dispatch_signal`], and a wedged effects channel surfaces through `try_send`
//! rather than blocking the reactor mid-tick. Per-channel disconnect policy is explicit at the call
//! site; the rationale lives on the method.
//!
//! `log_diagnostic` is the per-variant hand-mapping of a [`Diagnostic`] to a tracing event; its
//! severities are the operator-facing catalogue.

use super::EngineDriver;
use super::ipc::conns::DiagSub;
use crate::ipc::wire::WireTime;
use crossbeam::channel::TrySendError;
use specter_core::{
    Diagnostic, EffectOp, Input, ProbeOp, StepOutput, WatchFailure, WatchOp, WatchOutcome,
    WatchResponse,
};
use specter_engine::Engine;
use specter_sensor::FsWatcher;
use std::mem;
use std::ops::ControlFlow;
use std::time::{Instant, SystemTime};

impl<W: FsWatcher> EngineDriver<W> {
    /// Step `input` at `now`, and forward what it emits at the same instant.
    pub(super) fn step(&mut self, input: Input, now: Instant) -> ControlFlow<()> {
        let out = self.engine.step(input, now);
        self.forward(out, now)
    }

    /// Push a [`StepOutput`], emitted at `now`, to its downstream consumers.
    ///
    /// **`watch_ops` are answered first, at `now`** ([`answer_watch_ops`]), against the watcher the
    /// driver thread owns — no channel between them. No later input is stepped by an engine that
    /// holds a watch the sensor refused, and what leaves below carries the refusals' outputs: a walk
    /// emitted beside a refused watch never leaves, its refusal's cancel in its place.
    ///
    /// **`effects_tx` is `try_send` with advisory drop on `Full`.** The engine's `gate_deadline`
    /// recovery contract covers a missed Submit identically to "actuator wedged" — both produce a
    /// `EffectComplete` that never arrives, so the burst force-transitions `Awaiting → Rebasing` on
    /// the same timer. Advisory drop on `Full` is therefore safe; the cost is a single missed effect,
    /// recovered through the same path operators already observe under actuator pressure.
    /// `Disconnected` remains terminal (actuator thread is gone — no recovery possible).
    ///
    /// **Probe ops dispatch directly.** [`StepOutput::into_parts`] yields an owner-keyed map (at
    /// most one op per owner by construction), the producer-side image of the prober's own `expected`
    /// map. So the prober's non-commuting `submit` / `cancel` never see a superseded same-owner pair:
    /// the shape collapses it before the wire. Probe *correctness* is the engine's — a stale or
    /// superseded response folds to `StaleProbeResponse` at its response gate, never this drain's.
    ///
    /// **Diagnostic fan-out lives on [`Self::forward_diagnostics`].** The wall-clock + per-subscriber
    /// byte-identical `at` contract is documented there; the call site below is one line so the
    /// terminal-drain ordering above is unobstructed by it.
    pub(super) fn forward(&mut self, mut out: StepOutput, now: Instant) -> ControlFlow<()> {
        answer_watch_ops(&mut self.engine, self.reactor.watcher_mut(), &mut out, now);
        // Terminal-consumer drain: `out` is already resealed (every `StepOutput`-returning entry
        // point sorts before returning), so a single by-value destructure preserves the sort and
        // the dispatch order below without one clone per Effect.
        let (_, probe_ops, effects, cancel_effects, diagnostics) = out.into_parts();

        for op in probe_ops.into_values() {
            match op {
                ProbeOp::Probe { request } => self.prober.submit(request),
                ProbeOp::Cancel { owner } => self.prober.cancel(owner),
            }
        }

        // Cancel-effects dispatch BEFORE submits over the same `effects_tx`. Defense in depth: by
        // construction a same-step cancel + submit for one profile cannot occur
        // (`handle_gate_deadline` emits no Effects; the post-fire stable verdict path emits no
        // cancel), but if a future emission site ever introduced the cross-stream race, "kill stale
        // before spawn new" is the right ordering and is structural here, not a documented
        // convention. The single `effects_tx` channel keeps the engine→actuator FIFO single, so
        // causal order between same-profile cancel and a later submit (in a later step) is preserved
        // automatically.
        for profile in cancel_effects {
            match self.actuator_io.effects_tx.try_send(EffectOp::Cancel { profile }) {
                Ok(()) => {}
                Err(TrySendError::Full(_)) => {
                    tracing::warn!(
                        ?profile,
                        "effects channel saturated; dropping cancel \
                         (engine gate_deadline recovers on the same path)",
                    );
                }
                Err(TrySendError::Disconnected(_)) => {
                    tracing::error!("actuator disconnected; shutting down");
                    return ControlFlow::Break(());
                }
            }
        }

        for eff in effects {
            match self.actuator_io.effects_tx.try_send(EffectOp::Submit(eff)) {
                Ok(()) => {}
                Err(TrySendError::Full(_)) => {
                    tracing::warn!(
                        "effects channel saturated; dropping submit \
                         (engine gate_deadline recovers on the same path)",
                    );
                }
                Err(TrySendError::Disconnected(_)) => {
                    tracing::error!("actuator disconnected; shutting down");
                    return ControlFlow::Break(());
                }
            }
        }

        self.forward_diagnostics(&diagnostics);

        ControlFlow::Continue(())
    }

    /// Log each [`Diagnostic`] via tracing AND fan it out to live IPC subscribers through
    /// [`crate::driver::Hub::dispatch_to_subscribers`].
    ///
    /// **Wall-clock capture is once per call.** A single [`SystemTime::now`] threads into every
    /// `dispatch_to_subscribers` call — every subscriber sees byte-identical `at` for one engine
    /// emission, regardless of per-client delivery cadence. A slow client cannot rewrite history; a
    /// fast client cannot observe a slower client's `at`.
    ///
    /// **`WireTime` projection is also once per call.** The RFC 3339 render allocation runs once
    /// here; every per-diag [`crate::ipc::wire::WireDiagnostic::from`] projection bumps the
    /// `Arc<str>` refcount instead of re-formatting. For a high-fanout `StepOutput` (e.g., a
    /// 256-fanout `DiscoveryMinted` burst) this collapses N format calls into 1 + N atomic refcount
    /// bumps.
    ///
    /// **Empty-slice short-circuit.** Most ticks emit zero diagnostics; the early return keeps the
    /// [`SystemTime::now`] syscall and the `WireTime` projection off the common path.
    ///
    /// **Subscriber-empty short-circuit.** When no operator is subscribed
    /// ([`crate::driver::Hub::has_any_subscriber`] → `false`), only [`log_diagnostic`] runs per diag
    /// — the per-emission [`SystemTime::now`] / [`WireTime::from`] / [`diag_sub`] /
    /// `dispatch_to_subscribers` work is skipped entirely. For a `StepOutput` carrying N diags on a
    /// quiet daemon this collapses to N tracing emits plus one conn-map walk, rather than N times
    /// the same walk inside the dispatch path's defensive inner gate.
    fn forward_diagnostics(&mut self, diagnostics: &[Diagnostic]) {
        if diagnostics.is_empty() {
            return;
        }
        if !self.ipc.has_any_subscriber() {
            for diag in diagnostics {
                log_diagnostic(diag);
            }
            return;
        }
        let wall_now = SystemTime::now();
        let wire_at = WireTime::from(wall_now);
        for diag in diagnostics {
            log_diagnostic(diag);
            self.ipc.dispatch_to_subscribers(diag, wall_now, &wire_at, diag_sub(diag));
        }
    }
}

/// Apply `out`'s watch ops to `watcher`, and step each answer at `now`, until no op is left: an
/// answer's output is taken into `out` (`StepOutput`'s [`Extend`]), and its watch ops are the next
/// round's.
///
/// A round applies its whole batch before it steps an answer: an answer's step may let go of what a
/// later op of its batch asked for, and its op for that slot must land after the batch's.
///
/// It ends. An answer's step asks for a watch in two ways only. It lets a claim go — an anchor's
/// loss, a refusal's purge, a descent's rewind from a slot — and removes one of the contributions
/// that exist; or a descent arrives at a slot — at an anchor's loss, which comes to a Profile once,
/// since nothing in the loop anchors one; at a rewind, a segment toward `/`, which nothing in the
/// loop undoes; or at a park's end, which an answer at the park's parent or anchor slot brings —
/// once to a park from before the loop, and to one the loop made only after the loss or rewind that
/// made it. No step commits a view or fires. So the rounds are bounded by what each Profile can
/// climb, and the loop asserts, in debug builds, a bound only a spin reaches: a climb from every
/// slot, for every Profile, and back.
pub(crate) fn answer_watch_ops<W: FsWatcher>(
    engine: &mut Engine, watcher: &mut W, out: &mut StepOutput, now: Instant,
) {
    let bound = 2 * (engine.tree().len() + 1) * (engine.profiles().len() + 1);
    let mut rounds = 0;
    while !out.watch_ops.is_empty() {
        rounds += 1;
        debug_assert!(rounds <= bound, "the answers' steps keep asking: {rounds} rounds");
        let answers: Vec<WatchResponse> =
            mem::take(&mut out.watch_ops).into_iter().filter_map(|op| apply(watcher, op)).collect();
        out.extend(
            answers.into_iter().map(|answer| engine.step(Input::WatchResponse(answer), now)),
        );
    }
}

/// Apply `op` to `watcher`: the answer to step, where it asks for a watch.
fn apply<W: FsWatcher>(watcher: &mut W, op: WatchOp) -> Option<WatchResponse> {
    match op {
        WatchOp::Watch { resource, path, events, asker } => {
            let outcome = watcher.watch(resource, &path, events);
            if outcome == WatchOutcome::Vanished {
                tracing::debug!(
                    ?resource,
                    ?path,
                    "watch found nothing at its name, or another object since"
                );
            }
            Some(WatchResponse { resource, asker, outcome })
        }
        WatchOp::Unwatch { resource } => {
            watcher.unwatch(resource);
            None
        }
    }
}

/// Map a [`Diagnostic`] to a tracing event.
///
/// Most variants are `warn` (drops + race conditions). With auto-reload landed,
/// `EffectCompleteForUnknownSub` is `warn` too — the auto-reload path makes the detach-during-effect
/// race routine; engine bugs surface via test assertions on the `Diagnostic::` variant rather than
/// via log severity. `ProfileReaped` and `ReapPendingCancelled` are `info` (informational; the
/// Profile was reaped — see `via` for the trigger — or the deferred reap was pre-empted by a
/// revival). `StaleProbeResponse` is `debug`: the response gate fires it for designed supersedes
/// (an overflow reseed, a post-cancel arrival, a fresh mint), so `warn` would misread a routine,
/// self-fencing race as an operator-actionable fault.
///
/// These per-variant levels are also the client-side severity catalogue: `specter tail` colours each
/// line by the same judgment in `crate::ipc::render::diag::severity` (`error!`→red, `warn!`→yellow,
/// `info!`/`debug!`/`trace!`→unstyled, with `SubFired` elevated to green). Re-judging a variant means
/// moving it in both places.
pub(super) fn log_diagnostic(d: &Diagnostic) {
    match d {
        Diagnostic::StaleProbeResponse { owner, correlation } => {
            tracing::debug!(?owner, ?correlation, "stale probe response (state mismatch)");
        }
        Diagnostic::StaleTimer { id } => tracing::warn!(?id, "stale timer expiration"),
        Diagnostic::EffectCompleteOutsideAwaiting { sub, profile, correlation, minted_by } => {
            tracing::warn!(
                ?sub,
                ?profile,
                ?correlation,
                ?minted_by,
                "effect_complete arrived outside Awaiting (gate-deadline force-transition or anchor-loss); dropped",
            );
        }
        Diagnostic::EffectCompleteForUnknownSub { sub } => tracing::warn!(
            ?sub,
            "effect_complete for unknown Sub (hot-reload race or engine bug; dropped)",
        ),
        Diagnostic::DetachUnknownSub { sub } => {
            tracing::warn!(?sub, "detach for unknown Sub (hot-reload race or stale id; dropped)");
        }
        Diagnostic::ConfigDiffUnknownSub { name } => tracing::info!(
            %name,
            "config reload removed a watch the engine never attached \
             (likely a prior path error); nothing to detach",
        ),
        Diagnostic::ConfigDiffRebindFallbackAttach { name } => tracing::info!(
            %name,
            "config reload rebind found no live Sub (prior attach likely \
             failed); degrading to fresh attach",
        ),
        Diagnostic::ProbeVanished { profile, intent } => {
            tracing::warn!(?profile, ?intent, "probe returned Vanished");
        }
        Diagnostic::ProbeFailed { profile, intent, failure } => {
            tracing::warn!(?profile, ?intent, ?failure, errno = failure.errno(), "probe failed");
        }
        Diagnostic::EventClassDropped { resource, event, profile } => tracing::trace!(
            ?resource,
            ?event,
            ?profile,
            "fs event dropped (class not in profile.events)",
        ),
        Diagnostic::EventOutsideProofObject { resource, event, profile } => tracing::trace!(
            ?resource,
            ?event,
            ?profile,
            "fs event dropped (cannot move the profile's proof object)",
        ),
        Diagnostic::EventOnUnwatchedResource { resource } => {
            tracing::warn!(?resource, "FsEvent on unwatched resource (race; dropped)");
        }
        Diagnostic::EventNoConsumer { resource } => {
            // Benign: a watched resource (typically a `WatchRootParent`) fired an event no Profile
            // cared about this step. Logging at TRACE so it doesn't pollute operator logs.
            tracing::trace!(
                ?resource,
                "FsEvent had no consumer (watched, but no covering Profile / descent / recovery)"
            );
        }
        // Want of a resource is its watcher's to warn of, once: each refusal for it is a debug line.
        Diagnostic::WatchOpRejected { resource, failure } => match failure {
            WatchFailure::Pressure { errno } => {
                tracing::debug!(?resource, ?failure, errno, "watch op rejected by sensor");
            }
            WatchFailure::Unwatchable { errno } => {
                tracing::warn!(?resource, ?failure, errno, "watch op rejected by sensor");
            }
            WatchFailure::Invariant { errno } => {
                tracing::error!(?resource, ?failure, errno, "watch op rejected by sensor");
            }
        },
        Diagnostic::BoundNotAsRead { profile, resource } => tracing::debug!(
            ?profile,
            ?resource,
            "a watch bound its entry not as the profile read it; named for its next read",
        ),
        Diagnostic::PendingPathProbeVanished { profile, prefix } => {
            tracing::warn!(?profile, ?prefix, "pending-path descent probe Vanished");
        }
        Diagnostic::PendingPathProbeFailed { profile, prefix, failure } => tracing::warn!(
            ?profile,
            ?prefix,
            ?failure,
            errno = failure.errno(),
            "pending-path descent probe Failed",
        ),
        Diagnostic::PendingPathAwaitingSegment { profile, prefix, segment } => tracing::debug!(
            ?profile,
            ?prefix,
            %segment,
            "recovery descent parked: awaiting segment under prefix",
        ),
        Diagnostic::PendingPathUnwatchable { profile, prefix, segment, kind } => tracing::warn!(
            ?profile,
            ?prefix,
            %segment,
            ?kind,
            "pending-path descent found what no watch is put on at the anchor's name; awaiting a \
             file or a directory there",
        ),
        Diagnostic::PendingPathRetriesExhausted { profile, prefix, retries, errno } => {
            tracing::warn!(
                ?profile,
                ?prefix,
                retries,
                errno,
                "pending-path descent gave up retrying a signal-bearing probe; \
                 awaiting a future prefix event or overflow",
            );
        }
        Diagnostic::PendingPathMaterialized { profile, anchor } => tracing::info!(
            ?profile,
            ?anchor,
            "pending-path descent materialized its anchor (recovery complete; baseline pending)",
        ),
        Diagnostic::ReapPendingCancelled { profile } => tracing::debug!(
            ?profile,
            "reap-pending Profile revived (fresh attach pre-empted deferred reap)",
        ),
        Diagnostic::ProfileReaped { profile, via } => {
            tracing::info!(?profile, ?via, "Profile reaped");
        }
        Diagnostic::ProfileParked { profile, recovery } => tracing::warn!(
            ?profile,
            ?recovery,
            "Profile parked (anchorless; recovery via parent/anchor event, overflow, or re-attach)",
        ),
        Diagnostic::ProfileClaimPurged { profile, claim, resource, failure } => tracing::warn!(
            ?profile,
            ?claim,
            ?resource,
            ?failure,
            errno = failure.errno(),
            "profile claim purged (WatchOpRejected at claimed resource)",
        ),
        Diagnostic::AttachPathInvalid { path, hint } => {
            tracing::error!(
                path = %path.display(),
                hint,
                "attach path invalid; request dropped",
            );
        }
        Diagnostic::AttachResourceStale { resource } => {
            tracing::warn!(?resource, "attach resource stale (no live Tree slot); request dropped");
        }
        Diagnostic::SpliceCrossedUncovered { profile, target, cause } => tracing::warn!(
            ?profile,
            ?target,
            ?cause,
            "splice crossed uncovered subtree (graft contract violation; \
             prior view kept, response dropped)",
        ),
        Diagnostic::AnchorKindMismatch { profile, prior_kind, response_kind } => tracing::error!(
            ?profile,
            ?prior_kind,
            ?response_kind,
            "probe response shape disagrees with cached Profile.kind \
             (walker contract violation; routing through anchor-loss recovery)",
        ),
        Diagnostic::EventAbsorbedByFireTail { profile, resource, event } => tracing::trace!(
            ?profile,
            ?resource,
            ?event,
            "fs event absorbed by fire-tail (Awaiting/Rebasing); folded into post-fire rebase",
        ),
        Diagnostic::AwaitGateDeadlineForceRebasing { profile, outstanding } => tracing::warn!(
            ?profile,
            outstanding,
            "await-gate deadline elapsed; force-transitioning to Rebasing (actuator likely hung)",
        ),
        Diagnostic::AwaitGateDeadlineReap { profile, outstanding } => tracing::warn!(
            ?profile,
            outstanding,
            "await-gate deadline elapsed on zombie burst; \
             skipping rebase and reaping profile (actuator likely hung, sole sub detached)",
        ),
        Diagnostic::QuiescenceCeilingUnreadable { profile, first_unread, intent } => {
            tracing::warn!(
                ?profile,
                ?intent,
                ?first_unread,
                "quiescence ceiling unreadable (the walk could not read first_unread, a directory \
                 it had cause to read); refused to fire/pin, burst finished to Idle (self-recovers \
                 once readable, or excluded)",
            );
        }
        Diagnostic::QuiescenceUnreadable { profile, unread, intent } => tracing::warn!(
            ?profile,
            ?intent,
            ?unread,
            "quiescence unreadable (the walk could not read unread, a directory it had cause to \
             read); reading again each settle until it can, or until max_settle sets the burst's \
             evidence aside (named once a burst)",
        ),
        Diagnostic::QuiescenceCeilingForcedDespiteChange { profile, intent } => tracing::warn!(
            ?profile,
            ?intent,
            "pre-fire burst deadline reached while a read that found a change no event announced \
             held the window open; fired against the freshest read anyway",
        ),
        Diagnostic::RebaseCeilingForced { profile, intent, observed_change } => {
            if *observed_change {
                tracing::warn!(
                    ?profile,
                    ?intent,
                    "post-fire rebase ceiling reached AND the hash channel observed concrete \
                     change (prior ≠ response) at the last sample; pinned the freshest \
                     observation as baseline anyway (post-command tree visibly moving when \
                     the ceiling expired)",
                );
            } else {
                tracing::warn!(
                    ?profile,
                    ?intent,
                    "post-fire rebase ceiling reached without the hash channel confirming \
                     quiescence (samples agreed at the last read, the ceiling forced the \
                     first sample, or the channel was inactive); pinned the freshest \
                     observation as baseline and finished the burst",
                );
            }
        }
        Diagnostic::RebaseCeilingUnreadable { profile, first_unread, intent } => tracing::warn!(
            ?profile,
            ?intent,
            ?first_unread,
            "post-fire rebase ceiling reached on an unreadable response (the walk could not read \
             first_unread, a directory it had cause to read); refused to rebase blind, prior \
             baseline kept, burst finished to Idle (self-recovers once readable, or excluded)",
        ),
        Diagnostic::ChangeOutsideEventMask { profile, intent, retries } => tracing::warn!(
            ?profile,
            ?intent,
            retries,
            "forced ceiling reached after reads that each found the tree moved with no event \
             between them: the proof object is moving via change classes outside the \
             profile's subscribed `events` mask (e.g. in-place writes under events=STRUCTURE); \
             committed the freshest observation anyway — widen `events` to the classes that \
             actually move the tree",
        ),
        Diagnostic::SensorOverflow { scope } => tracing::warn!(
            ?scope,
            "sensor reported overflow (kernel queue dropped events); reseeding in-scope Profiles",
        ),
        Diagnostic::PerFileDriftDroppedOnRecovery { profile } => tracing::warn!(
            ?profile,
            "per-file Sub's loss-window reactions dropped on recovery (no per-leaf survival witness)",
        ),
        Diagnostic::PerFileFireSkippedOnFreshSeed { profile } => tracing::info!(
            ?profile,
            "per-file Sub skipped on first-ever fire (fresh Profile has no baseline diff); \
             per-file reactions begin from the post-command baseline",
        ),
        Diagnostic::SubAttached { sub, name, minted_by } => match minted_by {
            // Operator-declared attach: high signal, low rate (one per `[[watch]]` block per reload).
            // INFO is the operator-facing default per the catalog severity table.
            None => tracing::info!(?sub, %name, "sub attached"),
            // A minted attach: one per match, which can be many per pass. DEBUG keeps operator logs
            // uncluttered; `DiscoveryMinted` carries the path at the same severity.
            Some(template) => tracing::debug!(?sub, %name, ?template, "minted sub attached"),
        },
        Diagnostic::SubFired { sub, profile, count, minted_by } => tracing::info!(
            ?sub,
            ?profile,
            count,
            ?minted_by,
            "sub fired (aggregated per emit_effects pass; SubtreeRoot count=1, \
             PerStableFile count=per-leaf matches)",
        ),
        Diagnostic::QuiescenceAbsorbed { profile } => tracing::info!(
            ?profile,
            "burst folded by an armed absorb window — baseline advanced, no fire \
             (expected replication absorbed)",
        ),
        Diagnostic::AbsorbArmed { profile, mode } => tracing::info!(
            ?profile,
            ?mode,
            "absorb window armed (next fireable burst folds instead of firing)",
        ),
        Diagnostic::SubDetached { sub, profile, reason, minted_by } => {
            tracing::info!(?sub, ?profile, ?reason, ?minted_by, "sub detached");
        }
        Diagnostic::SubRebound { sub, minted_by } => tracing::info!(
            ?sub,
            ?minted_by,
            "sub rebound (per-Sub fields updated in place; baseline preserved)",
        ),
        Diagnostic::RebindUnknownSub { sub } => {
            tracing::warn!(?sub, "rebind targeted an unknown Sub (dispatcher routing breach)");
        }
        Diagnostic::DiscoveryMinted { template, path, kind, entry } => tracing::debug!(
            ?template,
            path = %path.display(),
            ?kind,
            ?entry,
            "discovery minted a sub for a match",
        ),
        Diagnostic::DiscoveryUnsupportedAnchorKind { template, path, kind } => tracing::warn!(
            ?template,
            path = %path.display(),
            ?kind,
            "discovery match skipped: terminus kind cannot anchor a watch \
             (regular files and directories only); later unsupported matches \
             under this template skip silently",
        ),
        Diagnostic::DiscoveryFanoutThreshold { template, count } => tracing::warn!(
            ?template,
            count,
            "discovery fanout exceeded warning threshold (consider tightening pattern)",
        ),
        Diagnostic::DiscoverySubReaped { template, sub, path } => tracing::debug!(
            ?template,
            ?sub,
            path = %path.display(),
            "minted sub reaped (its match left the certified match set)",
        ),
        Diagnostic::DiscoveryDenied { template, path } => tracing::warn!(
            ?template,
            path = %path.display(),
            "discovery went on without a directory it may not read; its matches there are unknown \
             until it can be read",
        ),
        Diagnostic::InvalidBurstTransition { profile, helper, observed } => tracing::warn!(
            ?profile,
            ?helper,
            ?observed,
            "burst lifecycle helper precondition failed (state-machine routing breach)",
        ),
        Diagnostic::WalkerContractViolated { owner } => tracing::error!(
            ?owner,
            "probe response payload shape contradicts the requested route \
             (walker contract violation; recovered route-appropriately)",
        ),
    }
}

/// What a [`Diagnostic`] is about, as a filtered stream reads it ([`DiagSub`]): the `about`
/// [`super::Hub::dispatch_to_subscribers`] takes, projected here so the hub never names
/// [`Diagnostic`] internals. A Profile-keyed line (`ProfileReaped`, `ReapPendingCancelled`, …) is
/// about no Sub and reaches unfiltered subscribers only.
///
/// Total over the [`Diagnostic`] enum — a new core variant is a compile error here (the exhaustive
/// `match` is the structural wall, same discipline as [`crate::ipc::wire::WireDiagnostic::from`]).
/// The verbose `None`-arm enumeration is deliberate: a future variant carrying a Sub that this
/// function silently projects to `None` would be a `wait` bug; the exhaustive `match` forces the
/// author to pick a side at the point of variant introduction.
pub(super) const fn diag_sub(d: &Diagnostic) -> Option<DiagSub> {
    use Diagnostic as D;
    match d {
        D::SubAttached { sub, minted_by, .. }
        | D::SubFired { sub, minted_by, .. }
        | D::SubDetached { sub, minted_by, .. }
        | D::SubRebound { sub, minted_by }
        | D::EffectCompleteOutsideAwaiting { sub, minted_by, .. } => {
            Some(DiagSub { sub: *sub, minted_by: *minted_by })
        }

        // A Sub the engine no longer holds names no template.
        D::DetachUnknownSub { sub }
        | D::RebindUnknownSub { sub }
        | D::EffectCompleteForUnknownSub { sub } => Some(DiagSub { sub: *sub, minted_by: None }),

        // A reap is about the match, and so the template that minted it.
        D::DiscoverySubReaped { template, sub, .. } => {
            Some(DiagSub { sub: *sub, minted_by: Some(*template) })
        }

        // A pass's lines are about the template that runs it.
        D::DiscoveryMinted { template, .. }
        | D::DiscoveryUnsupportedAnchorKind { template, .. }
        | D::DiscoveryFanoutThreshold { template, .. }
        | D::DiscoveryDenied { template, .. } => Some(DiagSub { sub: *template, minted_by: None }),

        D::StaleProbeResponse { .. }
        | D::StaleTimer { .. }
        | D::ConfigDiffUnknownSub { .. }
        | D::ConfigDiffRebindFallbackAttach { .. }
        | D::ProbeVanished { .. }
        | D::ProbeFailed { .. }
        | D::EventClassDropped { .. }
        | D::EventOutsideProofObject { .. }
        | D::EventOnUnwatchedResource { .. }
        | D::EventNoConsumer { .. }
        | D::WatchOpRejected { .. }
        | D::BoundNotAsRead { .. }
        | D::PendingPathProbeVanished { .. }
        | D::PendingPathProbeFailed { .. }
        | D::PendingPathAwaitingSegment { .. }
        | D::PendingPathUnwatchable { .. }
        | D::PendingPathRetriesExhausted { .. }
        | D::PendingPathMaterialized { .. }
        | D::ReapPendingCancelled { .. }
        | D::ProfileReaped { .. }
        | D::ProfileParked { .. }
        | D::ProfileClaimPurged { .. }
        | D::AttachPathInvalid { .. }
        | D::AttachResourceStale { .. }
        | D::AnchorKindMismatch { .. }
        | D::SpliceCrossedUncovered { .. }
        | D::EventAbsorbedByFireTail { .. }
        | D::AwaitGateDeadlineForceRebasing { .. }
        | D::AwaitGateDeadlineReap { .. }
        | D::QuiescenceCeilingUnreadable { .. }
        | D::QuiescenceUnreadable { .. }
        | D::QuiescenceCeilingForcedDespiteChange { .. }
        | D::RebaseCeilingForced { .. }
        | D::RebaseCeilingUnreadable { .. }
        | D::ChangeOutsideEventMask { .. }
        | D::SensorOverflow { .. }
        | D::PerFileDriftDroppedOnRecovery { .. }
        | D::PerFileFireSkippedOnFreshSeed { .. }
        | D::QuiescenceAbsorbed { .. }
        | D::AbsorbArmed { .. }
        | D::InvalidBurstTransition { .. }
        | D::WalkerContractViolated { .. } => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{answer_watch_ops, diag_sub};
    use crate::driver::ipc::conns::DiagSub;
    use compact_str::CompactString;
    use slotmap::KeyData;
    use specter_core::{
        BurstIntent, CorrelationId, DetachReason, Diagnostic, ProbeCorrelation, ProfileId,
        StateLabel, SubAttachAnchor, SubId, SubtreeScan, WatchOutcome,
    };
    use specter_engine::Engine;
    use specter_engine::testkit::{MAX_SETTLE, NO_EVENTS, attach_returning, pre_place_dir};
    use specter_sensor::testkit::MockFsWatcher;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::time::Instant;

    /// Every watch op finds nothing at its name. A descent rewinds a segment toward `/` at each
    /// answer, and at `/`, which has no parent, it parks — once: the park is no carrier of the
    /// departure that made it, so the loop ends with answers to spare.
    #[test]
    fn the_answer_loop_ends_where_no_watch_finds_anything() {
        let mut engine = Engine::new();
        let now = Instant::now();
        let _ = pre_place_dir(&mut engine, &["x", "y"]);
        let (_, pid, mut out) = attach_returning(
            &mut engine,
            "a",
            SubAttachAnchor::Path(PathBuf::from("/x/y/a")),
            SubtreeScan::builder().build(),
            NO_EVENTS,
            MAX_SETTLE,
            now,
        );
        let mut watcher = MockFsWatcher::new();
        for _ in 0..16 {
            watcher.answer_next_watch(WatchOutcome::Vanished);
        }

        answer_watch_ops(&mut engine, &mut watcher, &mut out, now);

        let state = engine.profiles().get(pid).expect("the watch's Profile").state().label();
        assert_eq!(state, StateLabel::Parked);
        assert_eq!(watcher.answers.len(), 13, "y, x and `/` each found empty, once");
        let _ = engine.cancel_all_in_flight_probes();
    }

    /// Mint a non-default [`SubId`] from a raw FFI value — the fan-out filter keys on `Some(sid)`
    /// vs `None`, so a slotmap default would be indistinguishable from an absent id.
    fn sid(raw: u64) -> SubId {
        SubId::from(KeyData::from_ffi(raw))
    }

    fn pid(raw: u64) -> ProfileId {
        ProfileId::from(KeyData::from_ffi(raw))
    }

    /// Every per-Sub [`Diagnostic`] variant projects to its Sub, a line about a Sub the engine holds
    /// with the template that minted it, a reap with both the match and its template, and a pass's
    /// line to its template. A regression here is a `wait <name>` bug.
    #[test]
    fn diag_sub_pairs_each_line_with_its_template() {
        let (s, t, p) = (sid(1), sid(2), pid(0xAA));
        let about = |sub, minted_by| Some(DiagSub { sub, minted_by });
        assert_eq!(
            diag_sub(&Diagnostic::SubAttached {
                sub: s,
                name: CompactString::const_new("t@/srv/a"),
                minted_by: Some(t),
            }),
            about(s, Some(t)),
        );
        assert_eq!(
            diag_sub(&Diagnostic::SubFired { sub: s, profile: p, count: 1, minted_by: Some(t) }),
            about(s, Some(t)),
        );
        assert_eq!(
            diag_sub(&Diagnostic::SubDetached {
                sub: s,
                profile: p,
                reason: DetachReason::TemplateDetached,
                minted_by: Some(t),
            }),
            about(s, Some(t)),
        );
        assert_eq!(
            diag_sub(&Diagnostic::SubRebound { sub: s, minted_by: Some(t) }),
            about(s, Some(t)),
        );
        assert_eq!(
            diag_sub(&Diagnostic::EffectCompleteOutsideAwaiting {
                sub: s,
                profile: p,
                correlation: CorrelationId::default(),
                minted_by: Some(t),
            }),
            about(s, Some(t)),
        );
        // A Sub the engine no longer holds names no template.
        for gone in [
            Diagnostic::DetachUnknownSub { sub: s },
            Diagnostic::RebindUnknownSub { sub: s },
            Diagnostic::EffectCompleteForUnknownSub { sub: s },
        ] {
            assert_eq!(diag_sub(&gone), about(s, None), "{gone:?}");
        }
        let path: Arc<Path> = Arc::from(Path::new("/srv/a"));
        assert_eq!(
            diag_sub(&Diagnostic::DiscoverySubReaped {
                template: t,
                sub: s,
                path: Arc::clone(&path),
            }),
            about(s, Some(t)),
        );
        assert_eq!(diag_sub(&Diagnostic::DiscoveryDenied { template: t, path }), about(t, None));
    }

    /// Profile-keyed and metadata-only variants project to `None` — they reach unfiltered
    /// subscribers, never filtered ones. Catches a future variant that carries a [`SubId`] but lands
    /// in the wrong arm.
    #[test]
    fn diag_sub_profile_keyed_returns_none() {
        let p = pid(0xAA);
        assert_eq!(
            diag_sub(&Diagnostic::ProfileReaped {
                profile: p,
                via: specter_core::ReapTrigger::Immediate,
            }),
            None
        );
        assert_eq!(diag_sub(&Diagnostic::ReapPendingCancelled { profile: p }), None);
        assert_eq!(
            diag_sub(&Diagnostic::ProbeVanished { profile: p, intent: BurstIntent::Standard }),
            None
        );
        assert_eq!(
            diag_sub(&Diagnostic::StaleProbeResponse {
                owner: p,
                correlation: ProbeCorrelation::from(7),
            }),
            None
        );
    }
}
