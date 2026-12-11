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
    /// A slot let go since its op was emitted — by the step that emitted it, or by an answer handled
    /// before this one in the same round — is a no-op beside the `WatchOpRejected` diagnostic: its
    /// claims left with their flags, so the slot names none.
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
        DEFAULT_EVENTS, Harness, PRESSURE, anchor_request, refused, watch_response,
    };
    use specter_core::testkit::file_leaf;
    use specter_core::{
        ClassSet, ContribKey, DescentState, DescentWitness, Diagnostic, DirMetadata, EntryKind,
        EntryStat, FsIdentity, ProbeOutcome, ProbeResponse, ProfileId, Resource, ResourceId,
        ResourceRole, Stamp, StateLabel, SubAttachAnchor, SubAttachRequest, Tree, TreeSnapshot,
        WatchOutcome,
    };
    use std::path::{Path, PathBuf};
    use std::time::{Duration, UNIX_EPOCH};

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

    /// The fixtures' watch `name` on `anchor`.
    fn request(name: &str, anchor: &str) -> SubAttachRequest {
        anchor_request(name, SubAttachAnchor::Path(PathBuf::from(anchor)))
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

    /// An anchor's own read is compared as an entry's is: a file anchor bound as read draws nothing;
    /// moved, it is named itself, and opens a burst from rest; another file under its name is its
    /// loss, the descent born a witness. No round places a watch on an anchor its Seed has read, so
    /// each answer is stepped by hand.
    #[test]
    fn a_placed_watch_compares_a_file_anchors_own_read() {
        let mut harness = Harness::new(["/w/f"]);
        harness.attach(SubAttachRequest { events: DEFAULT_EVENTS, ..request("f", "/w/f") });
        harness.read("f");
        let (profile, now) = (harness.watch("f").profile(), harness.now());
        let mut engine = harness.into_engine();
        let read = engine.profiles.get(profile).expect("at rest");
        let (anchor, Some(TreeSnapshot::File(leaf))) = (read.resource(), read.view()) else {
            panic!("a file anchor reads a leaf")
        };
        let placed = |stat| watch_response(anchor, None, WatchOutcome::Placed(stat));
        let stamp = leaf.stamp().expect("a regular file's");

        let as_read = engine.step(placed(EntryStat::File { fs_id: leaf.fs_id(), stamp }), now);
        assert_eq!(not_as_read(&as_read), []);

        let written = Stamp::synthetic(stamp.size() + 1, UNIX_EPOCH);
        let moved =
            engine.step(placed(EntryStat::File { fs_id: leaf.fs_id(), stamp: written }), now);
        assert_eq!(not_as_read(&moved), [(profile, anchor)]);
        assert_eq!(label(&engine, profile), StateLabel::Batching);

        let _ = engine.step(placed(file(99, 0)), now);
        assert_eq!(label(&engine, profile), StateLabel::Pending);
        assert_eq!(
            engine.descent_state(profile).map(DescentState::witness),
            Some(DescentWitness::Appeared)
        );
        let _ = engine.cancel_all_probes();
    }

    /// On a new registration, what waits at the slot for a watch looks again: a park whose parent
    /// the slot is descends anew. The descent that asked does not walk again: its walk went with
    /// its ask. The park's own claim on the parent holds its watch, so no round asks for it at the
    /// descent's arrival, and the answer is stepped by hand.
    #[test]
    fn a_placed_watch_has_what_waits_at_its_slot_look_again_but_the_asker() {
        let mut harness = Harness::new(["/q/a/"]);
        harness.refuse_next("/q/a", PRESSURE);
        harness.attach(request("parked", "/q/a"));
        assert_eq!(harness.watch("parked").label(), StateLabel::Parked);
        // The park's descent kinded `/q`: the asker's begins there, its look in flight.
        harness.step(Input::AttachSub(request("asker", "/q/b/c")));
        let (parked, asker) = (harness.watch("parked").profile(), harness.watch("asker").profile());
        let now = harness.now();
        let mut engine = harness.into_engine();
        let walking = engine.pending_probe_for(asker).expect("the descent walks at q");
        let q = engine.descent_state(asker).map(DescentState::current_prefix).expect("at q");

        let placed = WatchOutcome::Placed(dir(4, 0));
        let _ = engine.step(watch_response(q, Some(ContribKey::DescentPrefix(asker)), placed), now);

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

    /// A refusal at a slot no claim holds — every claim let go since its ask was put — is said, and
    /// moves nothing: no claim to purge, no watch to ask for or let go. Here `/`, which a descent
    /// held and left behind on its way to the anchor.
    #[test]
    fn a_refusal_at_a_slot_no_claim_holds_is_said_and_moves_nothing() {
        let mut harness = Harness::new(["/p/w/"]);
        harness.attach(request("w", "/p/w"));
        harness.read("w");
        let (profile, now) = (harness.watch("w").profile(), harness.now());
        let mut engine = harness.into_engine();
        let w = engine.profiles().get(profile).expect("at rest").resource();
        let root = engine.tree().ancestors(w).last().expect("w lies under /");

        let out = engine.step(refused(root, PRESSURE), now);

        assert!(out.watch_ops.is_empty(), "{:?}", out.watch_ops);
        let line = Diagnostic::WatchOpRejected { resource: root, failure: PRESSURE };
        assert_eq!(out.diagnostics[..], [line], "said alone");
        assert_eq!(label(&engine, profile), StateLabel::Idle);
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

    /// The round's own order, as a step runs it over a watcher that answers from a stated disk: what
    /// each answer does joins the step before its ops leave, an answer's asks are the next round's,
    /// a round's are put in slot order, and the rounds end.
    mod round {
        use super::*;
        use crate::ProbeOp;
        use crate::testkit::{DiskWatcher, probe_requests, probes};
        use specter_core::{Departure, FsEvent, ProbeRequest};

        /// No watch finds anything at its name: a descent waiting at `/x/y` hears it leave, and the
        /// round runs over a watcher of its own whose disk holds nothing, `/` answered empty as no
        /// disk answers it. The descent rewinds a segment toward `/` at each answer, and at `/`,
        /// which has no parent, it parks — once: the park is no carrier of the departure that made
        /// it, so the round ends.
        #[test]
        fn the_round_ends_where_no_watch_finds_anything() {
            let mut harness = Harness::new(["/x/y/"]);
            harness.attach(request("a", "/x/y/a"));
            let (profile, now) = (harness.watch("a").profile(), harness.now());
            let mut engine = harness.into_engine();
            let y =
                engine.descent_state(profile).map(DescentState::current_prefix).expect("at /x/y");
            let removed = FsEvent::Gone(Departure::Removed);
            let mut out = engine.step(Input::FsEvent { resource: y, event: removed }, now);
            let mut watcher = DiskWatcher::new([]);
            watcher.answer_next("/", WatchOutcome::Vanished);

            engine.answer_watches(&mut watcher, now, &mut out);

            assert_eq!(label(&engine, profile), StateLabel::Parked);
            assert_eq!(watcher.asks(), ["/x", "/"], "each found empty, once");
            let _ = engine.cancel_all_probes();
        }

        /// A round's asks are put in slot order, whichever answer made them. Two descents wait at
        /// `/q/a` and `/r/b`, `/r`'s slot made before `/q`'s by a watch since detached; both removed
        /// unheard, an overflow asks for both in one round, where each answer rewinds its descent
        /// to the parent, `/q`'s rewind made first, and the next round asks for `/r` first.
        #[test]
        fn a_rounds_asks_are_put_in_slot_order() {
            let mut harness = Harness::new(["/r/c/", "/q/a/", "/r/b/"]);
            harness.attach(request("c", "/r/c"));
            harness.read("c");
            harness.attach(request("a", "/q/a/x"));
            harness.attach(request("b", "/r/b/y"));
            harness.step(Input::DetachSub(harness.watch("c").id()));
            harness.disk_mut().remove("/q/a");
            harness.disk_mut().remove("/r/b");
            let asked = harness.watcher().asks().len();

            harness.step(Input::SensorOverflow);

            assert_eq!(
                harness.watcher().asks()[asked..],
                ["/q/a", "/r/b", "/r", "/q"],
                "the rewind to /q is made first, /r asked first"
            );
        }

        /// The step in which a descent finds its anchor asks for the anchor's watch beside the Seed's
        /// walk. The watcher refuses the watch, and the walk never leaves: the round takes in what
        /// the refusal does, which parks the watch and cancels the walk in its place.
        #[test]
        fn a_refused_anchors_walk_never_leaves() {
            let mut harness = Harness::new(["/w/a/"]);
            harness.step(Input::AttachSub(SubAttachRequest {
                events: DEFAULT_EVENTS,
                ..request("a", "/w/a")
            }));
            // `/` lists `w`: the descent's look at `/w` in flight.
            harness.read("a");
            harness.refuse_next("/w/a", PRESSURE);
            let asked = harness.watcher().asks().len();

            let found = harness.read("a");

            let profile = harness.watch("a").profile();
            assert_eq!(harness.watcher().asks()[asked..], ["/w/a"], "the anchor's, the step's one");
            assert!(!probes(&found, profile), "the Seed's walk never leaves");
            assert!(
                found
                    .probe_ops()
                    .iter()
                    .any(|op| matches!(op, ProbeOp::Cancel { owner } if *owner == profile)),
                "its cancel leaves in its place",
            );
            assert_eq!(harness.watch("a").label(), StateLabel::Parked);
        }

        /// A descent asks for its prefix's watch beside its walk there. The disk holds nothing at
        /// the prefix by then, the look that found it answered as the disk stood before: the round
        /// takes in what the answer does before the walk leaves, which rewinds the descent, so the
        /// walk the step hands on is the parent's.
        #[test]
        fn a_descent_whose_prefix_holds_nothing_walks_from_its_parent() {
            let mut harness = Harness::new(["/w/"]);
            harness.step(Input::AttachSub(SubAttachRequest {
                events: DEFAULT_EVENTS,
                ..request("a", "/w/a")
            }));
            // The descent's look at `/`, answered with `w` there, as it stood before its removal.
            let found = harness.disk().probe(harness.request("a"));
            harness.disk_mut().remove("/w");

            let advanced = harness.answer("a", found);

            let walks: Vec<&ProbeRequest> = probe_requests(&advanced).collect();
            assert!(
                matches!(
                    walks.as_slice(),
                    [ProbeRequest::Descent { target_path, segment, .. }]
                        if target_path.as_ref() == Path::new("/") && segment == "w"
                ),
                "one walk, at the parent: {walks:?}",
            );
            assert_eq!(harness.watch("a").label(), StateLabel::Pending);
        }

        /// An outer watch's first read widens what an inner watch's anchor and one of its files are
        /// watched for, in one round; the watcher refuses the anchor's. Its answer parks the inner
        /// watch, which lets its claim on the file go: that narrowing is put after the round's
        /// widening of the same file, so the file is left watched for what the outer watch asks
        /// alone.
        #[test]
        fn an_answers_release_lands_after_the_op_of_its_round_it_narrows() {
            let outer_mask = ClassSet::STRUCTURE | ClassSet::METADATA;
            let mut harness = Harness::new(["/p/w/f"]);
            harness.attach(SubAttachRequest { events: DEFAULT_EVENTS, ..request("inner", "/p/w") });
            harness.read("inner");
            harness.attach(SubAttachRequest { events: outer_mask, ..request("outer", "/p") });
            harness.refuse_next("/p/w", PRESSURE);
            let asked = harness.watcher().asks().len();

            harness.read("outer");

            assert_eq!(
                harness.watcher().asks()[asked..],
                ["/p/w", "/p/w/f", "/p/w/f"],
                "the round widens the inner anchor, then its file, and the next narrows the file"
            );
            assert_eq!(harness.watch("inner").label(), StateLabel::Parked);
            assert_eq!(
                harness.watcher().watched("/p/w/f"),
                Some(outer_mask),
                "the file is watched for what the outer watch asks alone",
            );
        }
    }
}
