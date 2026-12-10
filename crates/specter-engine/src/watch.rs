//! A slot's watch: the claims that ask for it, the answer each ask brings, and what its news does
//! to the claims waiting at the slot.
//!
//! A claim's arrival or release, and an overflow, send the sensor what the Tree's edge says it is
//! owed ([`Tree::claim`], [`Tree::release`], [`Tree::reask`]), and a departure or a refusal unbinds
//! the slot ([`Tree::depart`], [`Tree::refuse`]). Every op is put to the watcher the engine is lent,
//! and its answer handled where it is put, in the step's round ([`Engine::answer_watches`]). Nothing
//! at the name is the slot's departure, not a failure; a failure routes one way, whatever the install
//! met; and a watch that binds answers with the stat taken once its registration stood, which the
//! engine compares with the views the registration cannot vouch for. A watch that stood vouches for
//! every change after it was registered, so what it cannot vouch for is a read taken before: the
//! view of a claim that read its entry first and has just asked, and — where the registration is
//! new — every view on the slot.

use crate::Engine;
use crate::output::StepOutput;
use crate::path::empty_path;
use crate::transitions::{NoteOrigin, ParkNarration};
use smallvec::SmallVec;
use specter_core::{
    ChildEntry, ClaimKind, ClassSet, ContribKey, Diagnostic, DirChild, DirMetadata, EntryKind,
    EntryNote, EntryStat, FsIdentity, LeafEntry, ProfileId, ProfileState, Release, ResourceId,
    Tree, TreeSnapshot, WatchFailure, WatchOutcome, Watcher, listing_at,
};
use std::mem;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

#[derive(Debug, Clone)]
pub enum WatchOp {
    /// Put `resource`'s watch on what `path` names, registered for `events` — the slot's union
    /// ([`specter_core::Resource::events_union`]); `ClassSet::EMPTY` registers the identity floor
    /// alone. `asker` is the claim whose arrival asked, none where a release narrowed the union;
    /// its answer echoes it ([`crate::Input::WatchResponse`]).
    Watch {
        resource: ResourceId,
        path: Arc<Path>,
        events: ClassSet,
        asker: Option<ContribKey>,
    },
    Unwatch {
        resource: ResourceId,
    },
}

impl WatchOp {
    /// The Resource this op targets. Every variant carries one — the match is exhaustive and `const`.
    /// This is the determinism-sort key for [`crate::StepOutput::watch_ops`].
    #[must_use]
    pub const fn resource(&self) -> ResourceId {
        match self {
            Self::Watch { resource, .. } | Self::Unwatch { resource } => *resource,
        }
    }
}

/// `key` claims `resource`'s watch with `mask`, in place of what it claimed there before, and the
/// sensor is asked, by `key`, where [`Tree::claim`] owes it an ask.
pub(crate) fn claim_watch(
    tree: &mut Tree, resource: ResourceId, key: ContribKey, mask: ClassSet, out: &mut StepOutput,
) {
    if let Some(events) = tree.claim(resource, key, mask) {
        let path = tree.path_of(resource).unwrap_or_else(empty_path);
        out.watch_ops.push(WatchOp::Watch { resource, path, events, asker: Some(key) });
    }
}

/// `key` lets go of `resource`'s watch, and the sensor is sent what [`Tree::release`] owes it: the
/// watch let go where no claim is left, or asked for again, by no claim, with the narrowed union.
/// The slot stays: what else holds it is the Tree's to weigh ([`Tree::try_reap`]), where a holder
/// lets go of it.
pub(crate) fn release_watch(
    tree: &mut Tree, resource: ResourceId, key: ContribKey, out: &mut StepOutput,
) {
    match tree.release(resource, key) {
        Release::Unchanged => {}
        Release::Narrowed(events) => {
            let path = tree.path_of(resource).unwrap_or_else(empty_path);
            out.watch_ops.push(WatchOp::Watch { resource, path, events, asker: None });
        }
        Release::Emptied => out.watch_ops.push(WatchOp::Unwatch { resource }),
    }
}

/// An overflow lost what `resource`'s watch said, and the sensor is asked for it again, by no claim,
/// where [`Tree::reask`] owes it an ask.
pub(crate) fn reask_watch(tree: &mut Tree, resource: ResourceId, out: &mut StepOutput) {
    if let Some(events) = tree.reask(resource) {
        let path = tree.path_of(resource).unwrap_or_else(empty_path);
        out.watch_ops.push(WatchOp::Watch { resource, path, events, asker: None });
    }
}

/// The Profiles waiting at a slot for what its watch says ([`Engine::classify_event_carriers`]).
/// The inline caps of 2 cover the typical shared scaffold, two Subs anchored at sibling children of
/// one parent, without a heap allocation.
///
/// `descents` (via `current_prefix`) and `recoveries` (`Parked`, via `watch_root_parent` or the
/// co-claimed anchor slot) are honest parallel fields: the entry helpers genuinely differ
/// ([`Engine::on_descent_event`] re-probes a live descent; `retry_anchor` re-enters descent from
/// the park), so a merged list would only force a match-dispatch back into the two distinct helpers.
/// After an observed loss the same Profile moves from the recoveries class to the descents class
/// within the loss step itself — only probe-`Failed` / watch-rejection Profiles linger in the
/// recoveries class.
pub(crate) struct EventCarriers {
    descents: SmallVec<[ProfileId; 2]>,
    recoveries: SmallVec<[ProfileId; 2]>,
}

impl EventCarriers {
    /// The no-carrier value: the O(1) carrier-gate return and the seed the scan pushes into. Both
    /// `SmallVec`s start inline-empty, no allocation.
    fn empty() -> Self {
        Self { descents: SmallVec::new(), recoveries: SmallVec::new() }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.descents.is_empty() && self.recoveries.is_empty()
    }

    /// The carriers but the descent that asked for the slot's watch: its walk went with the ask,
    /// and follows the registration.
    fn but_asker(mut self, asker: Option<ContribKey>) -> Self {
        if let Some(ContribKey::DescentPrefix(owner)) = asker {
            self.descents.retain(|descent| *descent != owner);
        }
        self
    }
}

/// A claim on a slot that holds a view of its entry — what a walk read of it.
#[derive(Copy, Clone)]
enum Viewer {
    /// The Profile's anchor: the root of its view, once its Seed has read.
    Anchor(ProfileId),
    /// An entry the Profile's listing holds below its anchor.
    Entry(ProfileId),
}

impl Viewer {
    const fn profile(self) -> ProfileId {
        match self {
            Self::Anchor(profile) | Self::Entry(profile) => profile,
        }
    }

    /// Who says what a bind `asker` asked for found against this view: the view's own claim, or
    /// another — or no claim, as an overflow's ask and a narrowed union's are.
    fn origin(self, asker: Option<ContribKey>) -> NoteOrigin {
        let own = match self {
            Self::Anchor(profile) => ContribKey::Anchor(profile),
            Self::Entry(profile) => ContribKey::Descendant(profile),
        };
        if asker == Some(own) { NoteOrigin::Own } else { NoteOrigin::Other }
    }
}

/// How a bound entry stands against a view of it.
#[derive(Debug, Eq, PartialEq)]
enum ViewVerdict {
    /// The bind found what the view holds.
    AsRead,
    /// The view's object, moved since it was read.
    Moved,
    /// Another object under the name.
    Other,
}

impl ViewVerdict {
    /// A leaf read as `leaf`: as read where the bind found a regular file of its identity and stamp.
    fn leaf(leaf: &LeafEntry, bound: &EntryStat) -> Self {
        match *bound {
            EntryStat::File { fs_id, stamp }
                if leaf.kind() == EntryKind::File && leaf.fs_id() == fs_id =>
            {
                if leaf.stamp() == Some(stamp) { Self::AsRead } else { Self::Moved }
            }
            EntryStat::File { .. } | EntryStat::Dir(_) => Self::Other,
        }
    }

    /// A directory listed under `read`.
    fn dir(read: DirMetadata, bound: &EntryStat) -> Self {
        match *bound {
            EntryStat::Dir(metadata) if metadata.fs_id() == read.fs_id() => {
                if metadata == read {
                    Self::AsRead
                } else {
                    Self::Moved
                }
            }
            EntryStat::File { .. } | EntryStat::Dir(_) => Self::Other,
        }
    }

    /// A directory the view holds by its identity alone: a boundary the shape does not list.
    fn identity(read: FsIdentity, bound: &EntryStat) -> Self {
        match *bound {
            EntryStat::Dir(metadata) if metadata.fs_id() == read => Self::AsRead,
            EntryStat::File { .. } | EntryStat::Dir(_) => Self::Other,
        }
    }
}

impl Engine {
    /// The Profiles waiting at `resource` for what its watch says, in one pass: an event at the slot
    /// ([`Engine::on_fs_event`]) and an answer to an ask for its watch ([`Self::on_watch_response`])
    /// each tell them.
    ///
    /// Two carrier classes:
    ///
    /// - **Descent** ([`ProfileId`]): Profiles currently descending whose
    ///   `DescentState.current_prefix() == resource` (`ProfileState::Pending(descent)`). Each descent
    ///   owner gets a fresh probe via [`Engine::on_descent_event`].
    /// - **Recovery** ([`ProfileId`]): `Parked` Profiles whose `watch_root_parent == Some(resource)`
    ///   **or** whose own anchor slot is `resource` (alive only via a co-claimer's FD — another
    ///   Profile's parent claim, a co-anchored Profile, a descent prefix; a free, legitimate recovery
    ///   signal). [`Engine::retry_anchor`] re-enters recovery descent. With `Parked` filtered out
    ///   of `covering_profiles`, this arm is the *only* consumer of events at a parked anchor's slot,
    ///   so the park's fate no longer depends on which event type arrives first. This is the
    ///   probe-`Failed` / watch-rejection fallback only: an *observed* loss re-enters descent inside
    ///   the loss step itself (`lose_anchor_to_descent`) and is `Pending` — the descents arm — before
    ///   any later parent event can select it here.
    ///
    /// **O(1) carrier gate.** The scan body is O(profiles), but under a sustained storm every Profile
    /// is in a steady `Active` burst, so it iterates the full registry only to return empty. The
    /// registry maintains a `nonsteady` count of the carrier-*eligible* owners
    /// ([`specter_core::Profile::is_nonsteady`]); when it is zero no carrier of either class can
    /// exist, so the scan is provably empty and skipped in O(1) — the keeps-up-storm win an operator
    /// feels as the daemon no longer pegging a core during a build.
    ///
    /// The count is over the pure state bucket `Pending ∨ Parked`, deliberately *not* the
    /// per-resource index a naïve reading invites: the carrier predicates key on per-Profile fields
    /// (`current_prefix`, `watch_root_parent`, the anchor slot), so a resource-keyed index would
    /// have to be rewritten at every descent advance and park edge. The bucket instead
    /// over-approximates to the state predicate — sound (every true carrier is `Pending` or `Parked`,
    /// so a zero gate is never a false skip; a channel-less park over-counts harmlessly) and *tight*
    /// where it matters: a healthy anchored `Idle` Profile and a steady `Active` burst are excluded,
    /// so a quiet watcher coexisting with a storm does not defeat the gate. Every membership edge
    /// flows through the `ProfileMap` state chokepoints (`transition_state` / `map_state` /
    /// `materialize_anchor`). A `#[cfg(debug_assertions)]` full recount tripwire below pins each
    /// maintained count every call; release pays only the O(1) compare.
    pub(crate) fn classify_event_carriers(&self, resource: ResourceId) -> EventCarriers {
        #[cfg(debug_assertions)]
        {
            debug_assert_eq!(
                self.profiles.nonsteady(),
                self.profiles.iter().filter(|(_, profile)| profile.is_nonsteady()).count(),
                "ProfileMap.nonsteady desynced from a full carrier recount",
            );
        }
        if self.profiles.nonsteady() == 0 {
            return EventCarriers::empty();
        }
        let mut carriers = EventCarriers::empty();
        for (id, profile) in self.profiles.iter() {
            match profile.state() {
                ProfileState::Pending(descent) if descent.current_prefix() == resource => {
                    carriers.descents.push(id);
                }
                ProfileState::Parked
                    if profile.watch_root_parent() == Some(resource)
                        || profile.resource() == resource =>
                {
                    carriers.recoveries.push(id);
                }
                ProfileState::Pending(_)
                | ProfileState::Parked
                | ProfileState::Idle
                | ProfileState::Active(_, _) => {}
            }
        }
        carriers
    }

    /// The object at `resource` left its name, and `carriers` are the slot's, taken before any acts:
    /// the slot is unbound ([`Tree::depart`]), each descent waiting there rewinds now
    /// ([`Self::on_descent_departure`]), and each park the slot can end re-descends. Taken after,
    /// the carriers would include a descent the rewind parked at `/`, which would descend again into
    /// the slot that just departed.
    pub(crate) fn depart(
        &mut self, resource: ResourceId, carriers: &EventCarriers, now: Instant,
        out: &mut StepOutput,
    ) {
        // Unbound before anything waiting there acts: a release of a claim on the slot then asks no
        // narrowed union at a name that holds nothing.
        self.tree.depart(resource);
        for &owner in &carriers.descents {
            self.on_descent_departure(owner, now, out);
        }
        for &profile in &carriers.recoveries {
            self.retry_anchor(profile, out);
        }
    }

    /// A slot's watch said something of its object other than its departure, and `carriers` are the
    /// slot's: each descent waiting there probes again, and each park the slot can end re-descends.
    pub(crate) fn reobserve(&mut self, carriers: &EventCarriers, out: &mut StepOutput) {
        for &owner in &carriers.descents {
            self.on_descent_event(owner, out);
        }
        for &profile in &carriers.recoveries {
            self.retry_anchor(profile, out);
        }
    }

    /// Put `out`'s watch ops to `watcher`, and handle each answer at `now` into `out`, until none
    /// is left: the asks an answer makes are the next round's.
    ///
    /// An answer's asks are put after every op of the round it was made in: it may let go of what a
    /// later op of that round asked for, and its op for that slot must follow. Each round's asks
    /// are put in slot order, a slot's in the order they were made.
    ///
    /// It ends. An answer asks for a watch in two ways only. It lets a claim go — an anchor's loss,
    /// a refusal's purge, a descent's rewind from a slot — and removes one of the contributions that
    /// exist; or a descent arrives at a slot — at an anchor's loss, which comes to a Profile once,
    /// since nothing in the loop anchors one; at a rewind, a segment toward `/`, which nothing in
    /// the loop undoes; or at a park's end, which an answer at the park's parent or anchor slot
    /// brings — once to a park from before the loop, and to one the loop made only after the loss
    /// or rewind that made it. No answer commits a view or fires. So the rounds are bounded by what
    /// each Profile can climb, and the loop asserts, in debug builds, a bound only a spin reaches:
    /// a climb from every slot, for every Profile, and back.
    pub fn answer_watches(
        &mut self, watcher: &mut impl Watcher, now: Instant, out: &mut StepOutput,
    ) {
        let bound = 2 * (self.tree.len() + 1) * (self.profiles.len() + 1);
        let mut rounds = 0;
        while !out.watch_ops.is_empty() {
            rounds += 1;
            debug_assert!(rounds <= bound, "the answers keep asking: {rounds} rounds");
            // Taken whole before the first ask, so the asks an answer pushes into `out` are the next
            // round's.
            for op in mem::take(&mut out.watch_ops) {
                match op {
                    WatchOp::Watch { resource, path, events, asker } => {
                        let outcome = watcher.watch(resource, &path, events);
                        self.on_watch_response(resource, asker, outcome, now, out);
                    }
                    WatchOp::Unwatch { resource } => watcher.unwatch(resource),
                }
            }
            out.sort_for_emission();
        }
    }

    /// Step `outcome`, the answer to `resource`'s watch, which `asker` asked for. A slot reaped, or
    /// one no claim leans on any more, since its op was emitted has nothing left to tell.
    pub(crate) fn on_watch_response(
        &mut self, resource: ResourceId, asker: Option<ContribKey>, outcome: WatchOutcome,
        now: Instant, out: &mut StepOutput,
    ) {
        match outcome {
            // The watch stood: only a claim that read its entry before it asked holds a read the
            // watch did not cover. One let go since its ask took its entry out of the view with it.
            WatchOutcome::Kept(bound) => {
                if let Some(ContribKey::Descendant(profile)) = asker {
                    self.check_view(
                        Viewer::Entry(profile),
                        NoteOrigin::Own,
                        resource,
                        &bound,
                        now,
                        out,
                    );
                }
            }
            // A new registration vouches for no read before it: what waits there for a watch looks
            // again — but a descent that asked, whose walk went with its ask — and every view on
            // the slot is compared.
            WatchOutcome::Placed(bound) => {
                let carriers = self.classify_event_carriers(resource).but_asker(asker);
                self.reobserve(&carriers, out);
                for viewer in self.viewers(resource) {
                    self.check_view(viewer, viewer.origin(asker), resource, &bound, now, out);
                }
            }
            // The slot's departure, told to every claim that leans on it, whatever its mask: each
            // that waits there, and each view of it — an anchor's whether its Seed read yet or not.
            WatchOutcome::Vanished => {
                let carriers = self.classify_event_carriers(resource);
                self.depart(resource, &carriers, now, out);
                for viewer in self.viewers(resource) {
                    self.depart_view(viewer, viewer.origin(asker), resource, now, out);
                }
            }
            WatchOutcome::Failed(failure) => self.refuse(resource, failure, out),
        }
    }

    /// The claims on `id` that hold a view of its entry.
    fn viewers(&self, id: ResourceId) -> SmallVec<[Viewer; 2]> {
        let Some(resource) = self.tree.get(id) else {
            return SmallVec::new();
        };
        resource
            .contributions()
            .keys()
            .filter_map(|key| match *key {
                ContribKey::Anchor(profile) => Some(Viewer::Anchor(profile)),
                ContribKey::Descendant(profile) => Some(Viewer::Entry(profile)),
                ContribKey::WatchRootParent(_) | ContribKey::DescentPrefix(_) => None,
            })
            .collect()
    }

    /// Compare what was bound at `resource` with `viewer`'s read of it, and tell the Profile, from
    /// `origin`, where it is not as read: an entry moved since is noted as what was compared, a
    /// directory's listing or a file; another object under its name is the read object's departure.
    fn check_view(
        &mut self, viewer: Viewer, origin: NoteOrigin, resource: ResourceId, bound: &EntryStat,
        now: Instant, out: &mut StepOutput,
    ) {
        match self.view_verdict(viewer, resource, bound) {
            // Read as bound, or not read yet: its read follows the watch.
            Some(ViewVerdict::AsRead) | None => {}
            Some(ViewVerdict::Moved) => {
                let note = match bound {
                    EntryStat::Dir(_) => EntryNote::Listing,
                    EntryStat::File { .. } => EntryNote::File,
                };
                self.note_finding(viewer.profile(), resource, note, origin, now, out);
            }
            Some(ViewVerdict::Other) => self.depart_view(viewer, origin, resource, now, out),
        }
    }

    /// How `bound` stands against `viewer`'s read of the entry at `resource` — an anchor's own, or
    /// the entry in the listing that holds it — `None` where the view holds no read of it.
    fn view_verdict(
        &self, viewer: Viewer, resource: ResourceId, bound: &EntryStat,
    ) -> Option<ViewVerdict> {
        let profile = self.profiles.get(viewer.profile())?;
        match viewer {
            Viewer::Anchor(_) => Some(match profile.view()? {
                TreeSnapshot::File(leaf) => ViewVerdict::leaf(&leaf, bound),
                TreeSnapshot::Dir(root) => ViewVerdict::dir(root.root_metadata(), bound),
            }),
            Viewer::Entry(_) => {
                let names = self.tree.names_between(profile.resource(), resource)?;
                let (name, above) = names.split_last()?;
                Some(match listing_at(profile.view_dir()?, above)?.entries().get(*name)? {
                    ChildEntry::Leaf(leaf) => ViewVerdict::leaf(leaf, bound),
                    ChildEntry::Dir(DirChild::Covered(entry_listing)) => {
                        ViewVerdict::dir(entry_listing.root_metadata(), bound)
                    }
                    ChildEntry::Dir(DirChild::Uncovered(read) | DirChild::Denied(read)) => {
                        ViewVerdict::identity(*read, bound)
                    }
                })
            }
        }
    }

    /// The entry at `resource`, which `profile`'s view does not hold as a bind found it, is noted
    /// for its next read as `note` says it of the entry's path, `origin` saying whose bind it was.
    /// A bind's finding is not an event, but it is noted as one is ([`Self::drive_burst`]), whatever
    /// the Profile's mask: the Profile asked for this watch, and a view that is not the disk with
    /// nothing stepped for it is the claim's own falsifier.
    fn note_finding(
        &mut self, profile: ProfileId, resource: ResourceId, note: fn(Arc<Path>) -> EntryNote,
        origin: NoteOrigin, now: Instant, out: &mut StepOutput,
    ) {
        out.diagnostics.push(Diagnostic::BoundNotAsRead { profile, resource });
        if let Some(path) = self.tree.path_of(resource) {
            self.drive_burst(profile, &note(path), origin, now, out);
        }
    }

    /// The name `resource` no longer holds the object `viewer` read — another object holds it, or
    /// none: an anchor departs ([`Self::depart_anchor`]), and an entry is noted gone, from `origin`,
    /// which a walk reads at the listing that held it ([`specter_core::EntryNotes::chains`]).
    fn depart_view(
        &mut self, viewer: Viewer, origin: NoteOrigin, resource: ResourceId, now: Instant,
        out: &mut StepOutput,
    ) {
        match viewer {
            Viewer::Anchor(profile) => {
                self.depart_anchor(profile, out);
            }
            Viewer::Entry(profile) => {
                self.note_finding(profile, resource, EntryNote::Gone, origin, now, out);
            }
        }
    }

    /// The one route of a watch op whose install failed, whatever it met: the slot is unbound
    /// ([`Tree::refuse`]), and every claim on it but a view's — as anchor, watch-root parent or
    /// descent prefix, several at once — is purged with its owner's bookkeeping. Each purge is
    /// narrated beside the slot's `WatchOpRejected`.
    ///
    /// A slot let go since its op was emitted — by the step that emitted it, or by an answer stepped
    /// before this one in the same forward — is a no-op beside the `WatchOpRejected` diagnostic:
    /// its claims left with their flags, so the slot names none.
    fn refuse(&mut self, resource: ResourceId, failure: WatchFailure, out: &mut StepOutput) {
        out.diagnostics.push(Diagnostic::WatchOpRejected { resource, failure });

        // The slot's claims name who leans on it, a claim's key being written with its owner's flag.
        // They are taken before any is purged: a purge moves its Profile out of the state that holds
        // the claim.
        let claims: SmallVec<[ContribKey; 4]> =
            self.tree.get(resource).map_or_default(|r| r.contributions().keys().copied().collect());

        // Unbound before any claim is purged: a purge's release then asks no narrowed union of the
        // watch the sensor refused, and the last one lets it go.
        self.tree.refuse(resource);

        for claim in claims {
            let (profile, kind) = match claim {
                // The park wrapper, deliberately not the descend wrapper: the anchor still exists
                // on disk, the kernel refused the watch, so a descent would loop materialize → Watch
                // → reject. Recovery: a parent or anchor-slot event, an overflow's one descent
                // attempt (re-trying the watch the kernel may now accept), or an operator re-attach.
                ContribKey::Anchor(profile) => {
                    self.lose_anchor_to_park(profile, out);
                    (profile, ClaimKind::Anchor)
                }
                // The Profile's anchor stays watched (another slot), but re-establishing the parent
                // watch after a rename or recreation requires an operator restart.
                ContribKey::WatchRootParent(profile) => {
                    self.release_watch_root_parent_claim(profile, out);
                    (profile, ClaimKind::WatchRootParent)
                }
                // The descent parks; its probe in flight is cancelled first, the release's contract.
                ContribKey::DescentPrefix(profile) => {
                    self.cancel_owner_probe(profile, out);
                    self.release_descent_prefix_claim(profile, ParkNarration::Operational, out);
                    (profile, ClaimKind::DescentPrefix)
                }
                // A view's claim stays on the unbound slot, its entry in the view, and the next claim
                // that arrives there asks again.
                ContribKey::Descendant(_) => continue,
            };
            out.diagnostics.push(Diagnostic::ProfileClaimPurged {
                profile,
                claim: kind,
                resource,
                failure,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{ViewVerdict, WatchOp, claim_watch, release_watch};
    use crate::Engine;
    use crate::input::Input;
    use crate::output::StepOutput;
    use crate::testkit::{
        DEFAULT_EVENTS, MAX_SETTLE, NO_EVENTS, PRESSURE, SETTLE, answer_probe, attach_returning,
        attach_seeded, pre_place_dir, refused, verify_walk, watch_response,
    };
    use specter_core::testkit::{
        anchor_ok, covered_at, dir_snapshot, dir_snapshot_nested, file_leaf, segment_observed,
    };
    use specter_core::{
        ClassSet, ContribKey, Departure, DescentState, DescentWitness, Diagnostic, DirMetadata,
        EntryKind, EntryStat, FsEvent, FsIdentity, ProbeOutcome, ProbeResponse, ProfileId,
        Resource, ResourceId, ResourceRole, Stamp, StateLabel, SubAttachAnchor, SubtreeScan, Tree,
        WatchOutcome,
    };
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant, UNIX_EPOCH};

    /// A regular file's stat, as the fixtures' leaves are read: size `size`, mtime the epoch.
    fn file(inode: u64, size: u64) -> EntryStat {
        EntryStat::File {
            fs_id: FsIdentity::synthetic(inode, 0),
            stamp: Stamp::synthetic(size, UNIX_EPOCH),
        }
    }

    /// A directory's stat, its mtime `secs` past the epoch the fixtures' listings are stamped at.
    fn dir(inode: u64, secs: u64) -> EntryStat {
        EntryStat::Dir(DirMetadata::synthetic(
            UNIX_EPOCH + Duration::from_secs(secs),
            FsIdentity::synthetic(inode, 0),
        ))
    }

    fn label(engine: &Engine, profile: ProfileId) -> StateLabel {
        engine.profiles().get(profile).expect("the watch's Profile").state().label()
    }

    fn not_as_read(out: &StepOutput) -> Vec<(ProfileId, ResourceId)> {
        out.diagnostics
            .iter()
            .filter_map(|d| match d {
                Diagnostic::BoundNotAsRead { profile, resource } => Some((*profile, *resource)),
                _ => None,
            })
            .collect()
    }

    /// The compare tells an entry as read from one moved since and from another object under its
    /// name: for a leaf, by identity, kind and stamp; for a listed directory, by its stamp; for one
    /// the view holds by identity alone, by that.
    #[test]
    fn the_compare_tells_a_read_entry_from_a_moved_one_and_another_object() {
        let leaf = file_leaf(EntryKind::File, 7);
        assert_eq!(ViewVerdict::leaf(&leaf, &file(7, 0)), ViewVerdict::AsRead);
        assert_eq!(ViewVerdict::leaf(&leaf, &file(7, 1)), ViewVerdict::Moved);
        assert_eq!(ViewVerdict::leaf(&leaf, &file(8, 0)), ViewVerdict::Other);
        assert_eq!(
            ViewVerdict::leaf(&leaf, &dir(7, 0)),
            ViewVerdict::Other,
            "a directory of its number"
        );
        let link = file_leaf(EntryKind::Symlink, 7);
        assert_eq!(
            ViewVerdict::leaf(&link, &file(7, 0)),
            ViewVerdict::Other,
            "a file of the link's number"
        );

        let listed = DirMetadata::synthetic(UNIX_EPOCH, FsIdentity::synthetic(3, 0));
        assert_eq!(ViewVerdict::dir(listed, &dir(3, 0)), ViewVerdict::AsRead);
        assert_eq!(ViewVerdict::dir(listed, &dir(3, 1)), ViewVerdict::Moved);
        assert_eq!(ViewVerdict::dir(listed, &dir(4, 0)), ViewVerdict::Other);

        let boundary = FsIdentity::synthetic(5, 0);
        assert_eq!(
            ViewVerdict::identity(boundary, &dir(5, 9)),
            ViewVerdict::AsRead,
            "no stamp is held"
        );
        assert_eq!(ViewVerdict::identity(boundary, &dir(6, 0)), ViewVerdict::Other);
    }

    /// A watch that stood vouches for the views on its slot, all but the asker's, which read its
    /// entry before it asked: as bound, it draws nothing; moved, it is named itself for a read, and
    /// opens a burst from rest.
    #[test]
    fn a_kept_watch_compares_the_view_of_the_claim_that_asked() {
        let mut engine = Engine::new();
        let w = pre_place_dir(&mut engine, &["w"]);
        let (_, profile, at) = attach_seeded(
            &mut engine,
            "w",
            SubAttachAnchor::Resource(w),
            SubtreeScan::builder().build(),
            DEFAULT_EVENTS,
            MAX_SETTLE,
            &dir_snapshot_nested(&[("d", covered_at(2, &[]))]),
            Instant::now(),
        );
        let d = engine.tree().find(Some(w), "d").expect("the read holds d");
        let kept = |stat| {
            watch_response(d, Some(ContribKey::Descendant(profile)), WatchOutcome::Kept(stat))
        };

        let as_read = engine.step(kept(dir(2, 0)), at);
        assert_eq!(not_as_read(&as_read), []);
        assert_eq!(label(&engine, profile), StateLabel::Idle);

        let moved = engine.step(kept(dir(2, 1)), at);
        assert_eq!(not_as_read(&moved), [(profile, d)]);
        assert_eq!(label(&engine, profile), StateLabel::Batching);

        let walked = verify_walk(&mut engine, at + SETTLE * 2).expect("the burst walks");
        assert_eq!(walked.as_path(), Path::new("/w/d"), "the moved directory, read itself");
        let _ = engine.cancel_all_probes();
    }

    /// A new registration vouches for no read before it: every view on its slot is compared. An
    /// anchor that finds another object under its name is lost, its descent born a witness; an entry
    /// of an outer listing that does is named by that listing, which its walk then reads.
    #[test]
    fn a_placed_watch_compares_every_view_on_its_slot() {
        let mut engine = Engine::new();
        let w = pre_place_dir(&mut engine, &["p", "w"]);
        let p = engine.tree().parent(w).expect("w's parent");
        let scan = SubtreeScan::builder().build();
        let start = Instant::now();
        let (_, inner, _) = attach_seeded(
            &mut engine,
            "inner",
            SubAttachAnchor::Resource(w),
            scan.clone(),
            DEFAULT_EVENTS,
            MAX_SETTLE,
            &dir_snapshot(&[]),
            start,
        );
        let (_, outer, at) = attach_seeded(
            &mut engine,
            "outer",
            SubAttachAnchor::Resource(p),
            scan,
            DEFAULT_EVENTS,
            MAX_SETTLE,
            &dir_snapshot_nested(&[("w", covered_at(2, &[]))]),
            start,
        );

        let out = engine.step(watch_response(w, None, WatchOutcome::Placed(dir(9, 0))), at);

        assert_eq!(label(&engine, inner), StateLabel::Pending, "the inner anchor is lost");
        assert_eq!(
            engine.descent_state(inner).map(DescentState::witness),
            Some(DescentWitness::Appeared)
        );
        assert_eq!(not_as_read(&out), [(outer, w)]);
        let walked = verify_walk(&mut engine, at + SETTLE * 2).expect("the outer burst walks");
        assert_eq!(walked.as_path(), Path::new("/p"), "the listing that held w");
        let _ = engine.cancel_all_probes();
    }

    /// An anchor's own read is compared as an entry's is: a file anchor bound as read draws nothing;
    /// moved, it is named itself, and opens a burst from rest; another file under its name is its
    /// loss, the descent born a witness.
    #[test]
    fn a_placed_watch_compares_a_file_anchors_own_read() {
        let mut engine = Engine::new();
        let now = Instant::now();
        let _ = pre_place_dir(&mut engine, &["w"]);
        let (_, profile, _) = attach_returning(
            &mut engine,
            "f",
            SubAttachAnchor::Path(PathBuf::from("/w/f")),
            SubtreeScan::builder().build(),
            DEFAULT_EVENTS,
            MAX_SETTLE,
            now,
        );
        let _ = answer_probe(&mut engine, profile, segment_observed(Some(EntryKind::File)), now);
        let _ = answer_probe(&mut engine, profile, anchor_ok(file_leaf(EntryKind::File, 7)), now);
        assert_eq!(label(&engine, profile), StateLabel::Idle);
        let anchor = engine.profiles().get(profile).expect("the watch's Profile").resource();
        let placed = |stat| watch_response(anchor, None, WatchOutcome::Placed(stat));

        let as_read = engine.step(placed(file(7, 0)), now);
        assert_eq!(not_as_read(&as_read), []);

        let moved = engine.step(placed(file(7, 1)), now);
        assert_eq!(not_as_read(&moved), [(profile, anchor)]);
        assert_eq!(label(&engine, profile), StateLabel::Batching);

        let _ = engine.step(placed(file(8, 0)), now);
        assert_eq!(label(&engine, profile), StateLabel::Pending);
        assert_eq!(
            engine.descent_state(profile).map(DescentState::witness),
            Some(DescentWitness::Appeared)
        );
        let _ = engine.cancel_all_probes();
    }

    /// On a new registration, what waits at the slot for a watch looks again: a park whose parent
    /// the slot is descends anew. The descent that asked does not walk again: its walk went with
    /// its ask.
    #[test]
    fn a_placed_watch_has_what_waits_at_its_slot_look_again_but_the_asker() {
        let mut engine = Engine::new();
        let now = Instant::now();
        let a = pre_place_dir(&mut engine, &["q", "a"]);
        let q = engine.tree().parent(a).expect("a's parent");
        let scan = SubtreeScan::builder().build();
        let (_, parked, _) = attach_returning(
            &mut engine,
            "parked",
            SubAttachAnchor::Resource(a),
            scan.clone(),
            NO_EVENTS,
            MAX_SETTLE,
            now,
        );
        let _ = engine.step(refused(a, PRESSURE), now);
        assert_eq!(label(&engine, parked), StateLabel::Parked);
        let (_, asker, _) = attach_returning(
            &mut engine,
            "asker",
            SubAttachAnchor::Path(PathBuf::from("/q/b/c")),
            scan,
            NO_EVENTS,
            MAX_SETTLE,
            now,
        );
        let walking = engine.pending_probe_for(asker).expect("the descent walks at q");

        let _ = engine.step(
            watch_response(
                q,
                Some(ContribKey::DescentPrefix(asker)),
                WatchOutcome::Placed(dir(4, 0)),
            ),
            now,
        );

        assert_eq!(label(&engine, parked), StateLabel::Pending, "the park descends anew from q");
        assert_eq!(engine.pending_probe_for(asker), Some(walking), "the asker's walk stands");
        let _ = engine.step(
            Input::ProbeResponse(ProbeResponse {
                owner: asker,
                correlation: walking,
                outcome: ProbeOutcome::SegmentObserved { kind: None },
            }),
            now,
        );
        assert_eq!(engine.pending_probe_for(asker), None, "and no second walk is owed after it");
        let _ = engine.cancel_all_probes();
    }

    /// A descent asks for its prefix's watch as it enters; nothing there is the prefix's departure,
    /// which rewinds the descent at once — never the park a refusal takes.
    #[test]
    fn a_descent_whose_prefix_holds_nothing_rewinds() {
        let mut engine = Engine::new();
        let now = Instant::now();
        let foo = pre_place_dir(&mut engine, &["foo"]);
        let root = engine.tree().parent(foo).expect("foo hangs under the FS root");
        let (_, profile, attach) = attach_returning(
            &mut engine,
            "guard",
            SubAttachAnchor::Path(PathBuf::from("/foo/bar")),
            SubtreeScan::builder().build(),
            NO_EVENTS,
            MAX_SETTLE,
            now,
        );
        let asker = ContribKey::DescentPrefix(profile);
        assert!(attach.watch_ops.iter().any(|op| matches!(
            op,
            WatchOp::Watch { resource, asker: Some(key), .. } if *resource == foo && *key == asker
        )));

        let out = engine.step(watch_response(foo, Some(asker), WatchOutcome::Vanished), now);

        assert_eq!(engine.descent_state(profile).map(DescentState::current_prefix), Some(root));
        assert!(!out.diagnostics.iter().any(|d| matches!(d, Diagnostic::ProfileParked { .. })));
        let _ = engine.cancel_all_probes();
    }

    /// A departure unbinds its slot before what waits there acts: the descent that rewinds off it,
    /// beside a claim of another mask, asks no narrowed union of a watch on nothing.
    #[test]
    fn a_departure_unbinds_its_slot_before_what_waits_there_acts() {
        let mut engine = Engine::new();
        let q = pre_place_dir(&mut engine, &["q"]);
        let scan = SubtreeScan::builder().build();
        let (_, _, at) = attach_seeded(
            &mut engine,
            "q",
            SubAttachAnchor::Resource(q),
            scan.clone(),
            ClassSet::CONTENT,
            MAX_SETTLE,
            &dir_snapshot(&[]),
            Instant::now(),
        );
        let _ = attach_returning(
            &mut engine,
            "deep",
            SubAttachAnchor::Path(PathBuf::from("/q/r/s")),
            scan,
            NO_EVENTS,
            MAX_SETTLE,
            at,
        );

        let out = engine
            .step(Input::FsEvent { resource: q, event: FsEvent::Gone(Departure::Removed) }, at);

        assert!(
            !out.watch_ops
                .iter()
                .any(|op| matches!(op, WatchOp::Watch { resource, .. } if *resource == q)),
            "{:?}",
            out.watch_ops
        );
        assert!(
            out.watch_ops
                .iter()
                .any(|op| matches!(op, WatchOp::Unwatch { resource } if *resource == q)),
            "the last claim's release lets the watch go: {:?}",
            out.watch_ops
        );
        let _ = engine.cancel_all_probes();
    }

    /// An anchor whose own watch finds nothing at its name is lost, whether its Seed has read or
    /// not: its claim would otherwise rest on no watch. The loss is witnessed, as an observed loss
    /// is.
    #[test]
    fn an_anchor_whose_watch_finds_nothing_is_lost_before_its_seed_reads() {
        let mut engine = Engine::new();
        let now = Instant::now();
        let w = pre_place_dir(&mut engine, &["w"]);
        let (_, profile, attach) = attach_returning(
            &mut engine,
            "w",
            SubAttachAnchor::Resource(w),
            SubtreeScan::builder().build(),
            DEFAULT_EVENTS,
            MAX_SETTLE,
            now,
        );
        assert!(engine.pending_probe_for(profile).is_some(), "the Seed walks: nothing read yet");
        let asker = ContribKey::Anchor(profile);
        assert!(attach.watch_ops.iter().any(|op| matches!(
            op,
            WatchOp::Watch { resource, asker: Some(key), .. } if *resource == w && *key == asker
        )));

        let _ = engine.step(watch_response(w, Some(asker), WatchOutcome::Vanished), now);

        assert_eq!(label(&engine, profile), StateLabel::Pending);
        assert_eq!(
            engine.descent_state(profile).map(DescentState::witness),
            Some(DescentWitness::Appeared)
        );
        let _ = engine.cancel_all_probes();
    }

    /// A watched directory that a bind finds gone is noted gone, and read at the listing that held
    /// it: its own name holds nothing to read.
    #[test]
    fn a_watched_directory_found_gone_is_read_at_its_listing() {
        let mut engine = Engine::new();
        let w = pre_place_dir(&mut engine, &["w"]);
        let (_, profile, at) = attach_seeded(
            &mut engine,
            "w",
            SubAttachAnchor::Resource(w),
            SubtreeScan::builder().build(),
            DEFAULT_EVENTS,
            MAX_SETTLE,
            &dir_snapshot_nested(&[("d", covered_at(2, &[]))]),
            Instant::now(),
        );
        let d = engine.tree().find(Some(w), "d").expect("the read holds d");

        let out = engine.step(watch_response(d, None, WatchOutcome::Vanished), at);

        assert_eq!(not_as_read(&out), [(profile, d)]);
        let walked = verify_walk(&mut engine, at + SETTLE * 2).expect("the burst walks");
        assert_eq!(walked.as_path(), Path::new("/w"));
        let _ = engine.cancel_all_probes();
    }

    /// A watched directory's own departure is read at the listing that held it, as a bind's finding
    /// is: the event alone, with no word from that listing's watch, roots the next walk there.
    #[test]
    fn a_watched_directorys_departure_is_read_at_its_listing() {
        let mut engine = Engine::new();
        let w = pre_place_dir(&mut engine, &["w"]);
        let (_, _, at) = attach_seeded(
            &mut engine,
            "w",
            SubAttachAnchor::Resource(w),
            SubtreeScan::builder().build(),
            DEFAULT_EVENTS,
            MAX_SETTLE,
            &dir_snapshot_nested(&[("d", covered_at(2, &[]))]),
            Instant::now(),
        );
        let d = engine.tree().find(Some(w), "d").expect("the read holds d");

        let _ = engine
            .step(Input::FsEvent { resource: d, event: FsEvent::Gone(Departure::Removed) }, at);

        let walked = verify_walk(&mut engine, at + SETTLE * 2).expect("the burst walks");
        assert_eq!(walked.as_path(), Path::new("/w"));
        let _ = engine.cancel_all_probes();
    }

    fn fresh() -> (Tree, ResourceId) {
        let mut tree = Tree::new();
        let resource = tree.ensure_root("anchor", ResourceRole::User);
        (tree, resource)
    }

    /// A claim the Tree owes an ask is sent as a `Watch` by its key, with the slot's path and union.
    #[test]
    fn claim_watch_asks_by_its_key() {
        let (mut tree, resource) = fresh();
        let mut out = StepOutput::default();
        let key = ContribKey::Anchor(ProfileId::default());
        claim_watch(&mut tree, resource, key, ClassSet::CONTENT, &mut out);
        assert!(matches!(
            &out.watch_ops[..],
            [WatchOp::Watch { resource: r, path, events: ClassSet::CONTENT, asker: Some(asker) }]
                if *r == resource && **path == *Path::new("anchor") && *asker == key
        ));
    }

    /// A release that narrows the union asks again by no claim; the last one lets the watch go.
    #[test]
    fn release_watch_asks_for_a_narrowed_union_and_lets_the_last_claim_go() {
        let (mut tree, resource) = fresh();
        let mut out = StepOutput::default();
        let profile = ProfileId::default();
        let (anchor, parent) = (ContribKey::Anchor(profile), ContribKey::WatchRootParent(profile));
        claim_watch(&mut tree, resource, anchor, ClassSet::CONTENT, &mut out);
        claim_watch(&mut tree, resource, parent, ClassSet::METADATA, &mut out);
        out.watch_ops.clear();

        release_watch(&mut tree, resource, anchor, &mut out);
        assert!(matches!(
            out.watch_ops[..],
            [WatchOp::Watch { resource: r, events: ClassSet::METADATA, asker: None, .. }] if r == resource
        ));
        out.watch_ops.clear();

        release_watch(&mut tree, resource, parent, &mut out);
        assert!(matches!(out.watch_ops[..], [WatchOp::Unwatch { resource: r }] if r == resource));
        assert_eq!(tree.get(resource).map(Resource::watch_demand), Some(0), "the slot stays");
    }

    /// The round, over a watcher a test scripts.
    mod round {
        use super::*;
        use crate::ProbeOp;
        use crate::testkit::{anchor_request, attach, probe_requests, probes, seed_to_idle};
        use specter_core::testkit::{leaf, proven};
        use specter_core::{ProbeRequest, SubRegistryDiff, Watcher};
        use std::collections::{BTreeMap, VecDeque};
        use std::sync::Arc;

        /// A watcher as a test scripts it: each ask answered by the next outcome set for it, else
        /// kept where it holds the slot and placed where it does not, with the stat served at the
        /// ask's path or a directory's at the zero identity, the root `dir_snapshot` lists under.
        /// Only a kept or placed watch holds its slot; what it holds, and the slots it was asked to
        /// watch, are read back.
        #[derive(Default)]
        struct MockWatcher {
            answers: VecDeque<WatchOutcome>,
            stats: BTreeMap<PathBuf, EntryStat>,
            held: BTreeMap<ResourceId, ClassSet>,
            asked: Vec<ResourceId>,
        }

        impl Watcher for MockWatcher {
            fn watch(
                &mut self, resource: ResourceId, path: &Arc<Path>, events: ClassSet,
            ) -> WatchOutcome {
                self.asked.push(resource);
                let stat = self.stats.get(path.as_ref()).copied().unwrap_or_else(|| dir(0, 0));
                let outcome = self.answers.pop_front().unwrap_or_else(|| {
                    if self.held.contains_key(&resource) {
                        WatchOutcome::Kept(stat)
                    } else {
                        WatchOutcome::Placed(stat)
                    }
                });
                if let WatchOutcome::Kept(_) | WatchOutcome::Placed(_) = outcome {
                    self.held.insert(resource, events);
                }
                outcome
            }

            fn unwatch(&mut self, resource: ResourceId) {
                self.held.remove(&resource);
            }
        }

        /// Every watch finds nothing at its name. A descent rewinds a segment toward `/` at each
        /// answer, and at `/`, which has no parent, it parks — once: the park is no carrier of the
        /// departure that made it, so the round ends with answers to spare.
        #[test]
        fn the_round_ends_where_no_watch_finds_anything() {
            let mut engine = Engine::new();
            let now = Instant::now();
            let y = pre_place_dir(&mut engine, &["x", "y"]);
            let x = engine.tree().parent(y).expect("y's parent");
            let root = engine.tree().parent(x).expect("x's parent");
            let (_, profile, mut out) = attach_returning(
                &mut engine,
                "a",
                SubAttachAnchor::Path(PathBuf::from("/x/y/a")),
                SubtreeScan::builder().build(),
                NO_EVENTS,
                MAX_SETTLE,
                now,
            );
            let mut watcher = MockWatcher {
                answers: VecDeque::from([WatchOutcome::Vanished; 16]),
                ..MockWatcher::default()
            };

            engine.answer_watches(&mut watcher, now, &mut out);

            assert_eq!(label(&engine, profile), StateLabel::Parked);
            assert_eq!(watcher.asked, [y, x, root], "y, x and `/` each found empty, once");
            let _ = engine.cancel_all_probes();
        }

        /// A round's asks are put in slot order, whichever answer made them: two descents whose
        /// prefixes hold nothing rewind in one round, the first to the later slot, and the next round
        /// asks for the earlier one first.
        #[test]
        fn a_rounds_asks_are_put_in_slot_order() {
            let mut engine = Engine::new();
            let now = Instant::now();
            let r = pre_place_dir(&mut engine, &["r"]);
            let a = pre_place_dir(&mut engine, &["q", "a"]);
            let q = engine.tree().parent(a).expect("a's parent");
            let b = pre_place_dir(&mut engine, &["r", "b"]);
            let descending =
                |name, path| anchor_request(name, SubAttachAnchor::Path(PathBuf::from(path)));
            let added = vec![descending("a", "/q/a/x"), descending("b", "/r/b/y")];
            let mut out = engine.step(
                Input::ConfigDiff(SubRegistryDiff { added, ..SubRegistryDiff::default() }),
                now,
            );
            let mut watcher = MockWatcher {
                answers: VecDeque::from([WatchOutcome::Vanished; 2]),
                ..MockWatcher::default()
            };

            engine.answer_watches(&mut watcher, now, &mut out);

            assert_eq!(watcher.asked, [a, b, r, q], "the rewind to q is made first, r asked first");
            let _ = engine.cancel_all_probes();
        }

        /// The step in which a descent finds its anchor asks for the anchor's watch beside the Seed's
        /// walk. The watcher refuses the watch, and the walk never leaves: the round takes in what
        /// the refusal does, which parks the watch and cancels the walk in its place.
        #[test]
        fn a_refused_anchors_walk_never_leaves() {
            let mut engine = Engine::new();
            let now = Instant::now();
            let _ = pre_place_dir(&mut engine, &["w"]);
            let (_, profile, mut attach) = attach_returning(
                &mut engine,
                "a",
                SubAttachAnchor::Path(PathBuf::from("/w/a")),
                SubtreeScan::builder().build(),
                DEFAULT_EVENTS,
                MAX_SETTLE,
                now,
            );
            let mut watcher = MockWatcher::default();
            engine.answer_watches(&mut watcher, now, &mut attach);
            let mut found =
                answer_probe(&mut engine, profile, segment_observed(Some(EntryKind::Dir)), now);
            let anchor = engine.profiles().get(profile).expect("the watch's Profile").resource();
            assert!(
                matches!(
                    found.watch_ops.as_slice(),
                    [WatchOp::Watch { resource, .. }] if *resource == anchor
                ),
                "the anchor's watch is the step's one op: {:?}",
                found.watch_ops,
            );
            assert!(probes(&found, profile), "the Seed's walk is emitted beside it");
            watcher.answers.push_back(WatchOutcome::Failed(PRESSURE));

            engine.answer_watches(&mut watcher, now, &mut found);

            assert!(!probes(&found, profile), "the Seed's walk never leaves");
            assert!(
                found
                    .probe_ops()
                    .iter()
                    .any(|op| matches!(op, ProbeOp::Cancel { owner } if *owner == profile)),
                "its cancel leaves in its place",
            );
            assert_eq!(label(&engine, profile), StateLabel::Parked);
            let _ = engine.cancel_all_probes();
        }

        /// A descent asks for its prefix's watch beside its walk there. The watcher finds nothing
        /// at the prefix: the round takes in what the answer does before the walk leaves, which
        /// rewinds the descent, so the walk the step hands on is the parent's.
        #[test]
        fn a_descent_whose_prefix_holds_nothing_walks_from_its_parent() {
            let mut engine = Engine::new();
            let now = Instant::now();
            let _ = pre_place_dir(&mut engine, &["w"]);
            let (_, profile, mut attach) = attach_returning(
                &mut engine,
                "a",
                SubAttachAnchor::Path(PathBuf::from("/w/a")),
                SubtreeScan::builder().build(),
                DEFAULT_EVENTS,
                MAX_SETTLE,
                now,
            );
            let mut watcher = MockWatcher {
                answers: VecDeque::from([WatchOutcome::Vanished]),
                ..MockWatcher::default()
            };

            engine.answer_watches(&mut watcher, now, &mut attach);

            let walks: Vec<&ProbeRequest> = probe_requests(&attach).collect();
            assert!(
                matches!(
                    walks.as_slice(),
                    [ProbeRequest::Descent { target_path, segment, .. }]
                        if target_path.as_ref() == Path::new("/") && segment == "w"
                ),
                "one walk, at the parent: {walks:?}",
            );
            assert_eq!(label(&engine, profile), StateLabel::Pending);
            let _ = engine.cancel_all_probes();
        }

        /// An outer watch's first read widens what an inner watch's anchor and one of its files are
        /// watched for, in one round; the watcher refuses the anchor's. Its answer parks the inner
        /// watch, which lets its claim on the file go: that narrowing is put after the round's
        /// widening of the same file, so the file is left watched for what the outer watch asks
        /// alone.
        #[test]
        fn an_answers_release_lands_after_the_op_of_its_round_it_narrows() {
            let outer_mask = ClassSet::STRUCTURE | ClassSet::METADATA;
            let mut engine = Engine::new();
            let now = Instant::now();
            let w = pre_place_dir(&mut engine, &["p", "w"]);
            let p = engine.tree().parent(w).expect("w's parent");
            let (_, inner, _) = attach_seeded(
                &mut engine,
                "inner",
                SubAttachAnchor::Resource(w),
                SubtreeScan::builder().build(),
                DEFAULT_EVENTS,
                MAX_SETTLE,
                &dir_snapshot(&[("f", EntryKind::File, 7)]),
                now,
            );
            let f = engine.tree().find(Some(w), "f").expect("the inner watch's read holds f");
            let (_, outer) = attach(
                &mut engine,
                "outer",
                SubAttachAnchor::Resource(p),
                SubtreeScan::builder().build(),
                outer_mask,
                MAX_SETTLE,
                now,
            );
            let read =
                dir_snapshot_nested(&[("w", covered_at(2, &[("f", leaf(EntryKind::File, 7))]))]);
            let mut first_read = answer_probe(&mut engine, outer, proven(read), now);
            let asked: Vec<ResourceId> =
                first_read.watch_ops.iter().map(WatchOp::resource).collect();
            assert_eq!(asked, [w, f], "the round widens the inner anchor, then its file");
            let mut watcher = MockWatcher {
                answers: VecDeque::from([WatchOutcome::Failed(PRESSURE)]),
                stats: BTreeMap::from([(PathBuf::from("/p/w/f"), file(7, 0))]),
                ..MockWatcher::default()
            };

            engine.answer_watches(&mut watcher, now, &mut first_read);

            assert_eq!(label(&engine, inner), StateLabel::Parked);
            assert!(!watcher.held.contains_key(&w), "the refused anchor holds no watch");
            assert_eq!(
                watcher.held.get(&f),
                Some(&outer_mask),
                "the file is watched for what the outer watch asks alone",
            );
            let _ = engine.cancel_all_probes();
        }

        /// A slot whose last claim goes is let go: the round puts the let-go to the watcher, which
        /// held the watch until then.
        #[test]
        fn a_let_go_reaches_the_watcher() {
            let mut engine = Engine::new();
            let now = Instant::now();
            let w = pre_place_dir(&mut engine, &["w"]);
            let (sub, profile, mut attach) = attach_returning(
                &mut engine,
                "w",
                SubAttachAnchor::Resource(w),
                SubtreeScan::builder().build(),
                NO_EVENTS,
                MAX_SETTLE,
                now,
            );
            let mut watcher = MockWatcher::default();
            engine.answer_watches(&mut watcher, now, &mut attach);
            let at = seed_to_idle(&mut engine, profile, &dir_snapshot(&[]), now);
            assert!(watcher.held.contains_key(&w), "the anchor holds its watch");
            let mut detach = engine.step(Input::DetachSub(sub), at);

            engine.answer_watches(&mut watcher, at, &mut detach);

            assert!(
                watcher.held.is_empty(),
                "every watch the attach placed is let go: {:?}",
                watcher.held
            );
        }
    }
}
