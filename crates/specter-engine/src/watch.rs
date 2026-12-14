//! A slot's watch: the claims that ask for it, the answer each ask brings, and what its news does
//! to the claims waiting at the slot.
//!
//! A claim's arrival or release, and an overflow, owe the sensor a word of the slot where the Tree's
//! edge says so ([`Tree::claim`], [`Tree::release`], [`Tree::reask`]), and a departure or a refusal
//! unbinds the slot ([`Tree::depart`], [`Tree::refuse`]). A step's asks are the slots it owes a word
//! on, each beside the claims that asked: the step's round puts each to the watcher the engine is
//! lent once, as the Tree holds the slot at its turn, and handles its answer where it is put
//! ([`Engine::answer_watches`]). Nothing at the name is the slot's departure, not a failure; a
//! failure routes one way, whatever the install met; and a watch that binds answers with the stat
//! taken once its registration stood, which the engine compares with the views the registration
//! cannot vouch for. A watch that stood vouches for every change after it was registered, so what
//! it cannot vouch for is a read taken before: the view of a claim that read its entry first and
//! has just asked, and — where the registration is new — every view on the slot.

use crate::Engine;
use crate::model::{ContribKey, EntryNote, ProfileState, Tree, TreeSnapshot};
use crate::output::StepOutput;
use crate::transitions::{NoteOrigin, ParkNarration};
use smallvec::SmallVec;
use specter_core::{
    ChildEntry, ClaimKind, ClassSet, Diagnostic, DirChild, DirMetadata, EntryKind, EntryStat,
    FsIdentity, LeafEntry, ProfileId, ResourceId, WatchFailure, WatchOutcome, Watcher, listing_at,
};
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

/// `key` claims `resource`'s watch with `mask`, in place of what it claimed there before, and the
/// sensor is owed a word of the slot, `key` among the claims that asked, where [`Tree::claim`] says
/// so.
pub(crate) fn claim_watch(
    tree: &mut Tree, resource: ResourceId, key: ContribKey, mask: ClassSet, out: &mut StepOutput,
) {
    if tree.claim(resource, key, mask) {
        let askers = out.asks.entry(resource).or_default();
        if !askers.contains(&key) {
            askers.push(key);
        }
    }
}

/// `key` lets go of `resource`'s watch, and the sensor is owed a word of the slot where
/// [`Tree::release`] says so: the watch let go where no claim is left, or asked for again with the
/// narrowed union. A claim that asked stays among those that did: what an answer tells it reads what
/// it holds then ([`Engine::on_watch_outcome`]). The slot stays: what else holds it is the Tree's
/// to weigh ([`Tree::try_reap`]), where a holder lets go of it.
pub(crate) fn release_watch(
    tree: &mut Tree, resource: ResourceId, key: ContribKey, out: &mut StepOutput,
) {
    if tree.release(resource, key) {
        out.asks.entry(resource).or_default();
    }
}

/// An overflow lost what `resource`'s watch said, and the sensor is owed a word of the slot again,
/// by no claim, where [`Tree::reask`] says so.
pub(crate) fn reask_watch(tree: &mut Tree, resource: ResourceId, out: &mut StepOutput) {
    if tree.reask(resource) {
        out.asks.entry(resource).or_default();
    }
}

/// The Profiles waiting at a slot for what its watch says ([`Engine::classify_event_carriers`]).
/// The inline caps of 2 cover the typical shared parent, two Subs anchored at sibling children of
/// it, without a heap allocation.
///
/// `descents`, whose prefix the slot is, and `recoveries`, the parks it can end, are honest parallel
/// fields: the entry helpers genuinely differ ([`Engine::on_descent_event`] re-probes a live descent;
/// [`Engine::retry_anchor`] re-enters descent from the park), so a merged list would only force a
/// match-dispatch back into the two distinct helpers.
#[derive(Default)]
pub(crate) struct EventCarriers {
    descents: SmallVec<[ProfileId; 2]>,
    recoveries: SmallVec<[ProfileId; 2]>,
}

impl EventCarriers {
    pub(crate) fn is_empty(&self) -> bool {
        self.descents.is_empty() && self.recoveries.is_empty()
    }

    /// The carriers but each descent that asked for the slot's watch: its walk went with its ask,
    /// and follows the registration.
    fn but_askers(mut self, askers: &[ContribKey]) -> Self {
        self.descents.retain(|descent| !askers.contains(&ContribKey::DescentPrefix(*descent)));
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

    /// Who says what a bind `askers` asked for found against this view: the view's own claim, where
    /// it is among them, or another — or no claim, as an overflow's ask and a narrowed union's are.
    fn origin(self, askers: &[ContribKey]) -> NoteOrigin {
        let own = match self {
            Self::Anchor(profile) => ContribKey::Anchor(profile),
            Self::Entry(profile) => ContribKey::Descendant(profile),
        };
        if askers.contains(&own) { NoteOrigin::Own } else { NoteOrigin::Other }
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
    /// The Profiles waiting at `id` for what its watch says, as the slot names them: each descent
    /// whose prefix it is, by its claim there ([`ContribKey::DescentPrefix`]), which a descent holds
    /// only where it waits; then each park it can end, of the watches that claim it as their anchor's
    /// parent ([`ContribKey::WatchRootParent`]) and those anchored at it ([`Tree::profiles`]). A
    /// parent's claim and an anchoring are a resting watch's as much as a parked one's, so each is
    /// asked its state: at a directory many watches claim as their parent, one read a watch.
    ///
    /// They come in the slot's order: its claims', then its anchored Profiles'.
    pub(crate) fn classify_event_carriers(&self, id: ResourceId) -> EventCarriers {
        let Some(resource) = self.tree.get(id) else {
            return EventCarriers::default();
        };
        let parked = |profile: &ProfileId| {
            self.profiles.get(*profile).is_some_and(|p| matches!(p.state(), ProfileState::Parked))
        };
        let mut carriers = EventCarriers::default();
        for &claim in resource.contributions().keys() {
            match claim {
                ContribKey::DescentPrefix(profile) => carriers.descents.push(profile),
                ContribKey::WatchRootParent(profile) if parked(&profile) => {
                    carriers.recoveries.push(profile);
                }
                ContribKey::Anchor(_)
                | ContribKey::WatchRootParent(_)
                | ContribKey::Descendant(_) => {}
            }
        }
        carriers.recoveries.extend(self.tree.profiles(id).filter(parked));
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

    /// Put each slot `out` owes the sensor a word on to `watcher`, and handle its answer at `now`
    /// into `out`, until none is owed. The least slot owed is always next, one an answer has just
    /// owed among them, and is put once however many edges owed it, as the Tree holds it then: its
    /// watch asked for its union where a claim holds it, let go where none does.
    ///
    /// It ends. An answer owes a word in two ways only. It lets a claim go — an anchor's loss, a
    /// refusal's purge, a descent's rewind from a slot — and removes one of the contributions that
    /// exist; or a descent arrives at a slot — at an anchor's loss, which comes to a Profile once,
    /// since nothing in the loop anchors one; at a rewind, a segment toward `/`, which nothing in
    /// the loop undoes; or at a park's end, which an answer at the park's parent or anchor slot
    /// brings — once to a park from before the loop, and to one the loop made only after the loss
    /// or rewind that made it. No answer commits a view or fires. So the asks are bounded: the slots
    /// owed as the round starts, each once, whatever the step reaped, and what the answers owe by
    /// the claims each Profile holds and what it can climb. The loop asserts, in debug builds, a
    /// bound only a spin reaches: those slots, and two asks of every slot for every Profile.
    pub(crate) fn answer_watches(
        &mut self, watcher: &mut impl Watcher, now: Instant, out: &mut StepOutput,
    ) {
        let bound = out.asks.len() + 2 * (self.tree.len() + 1) * (self.profiles.len() + 1);
        let mut asked = 0;
        while let Some((id, askers)) = out.asks.pop_first() {
            asked += 1;
            debug_assert!(asked <= bound, "the answers keep asking: {asked} asks");
            match self.tree.get(id).filter(|resource| resource.is_claimed()) {
                Some(resource) => {
                    let outcome = watcher.watch(id, resource.path(), resource.events_union());
                    self.on_watch_outcome(id, &askers, outcome, now, out);
                }
                None => watcher.unwatch(id),
            }
        }
        out.sort_for_emission();
    }

    /// What `outcome`, the answer to `resource`'s watch that `askers` asked for, tells the claims
    /// at the slot.
    fn on_watch_outcome(
        &mut self, resource: ResourceId, askers: &[ContribKey], outcome: WatchOutcome,
        now: Instant, out: &mut StepOutput,
    ) {
        match outcome {
            // The watch stood: only a claim that read its entry before it asked holds a read the
            // watch did not cover. One let go since its ask took its entry out of the view with it.
            WatchOutcome::Kept(bound) => {
                for &asker in askers {
                    if let ContribKey::Descendant(profile) = asker {
                        let viewer = Viewer::Entry(profile);
                        self.check_view(viewer, NoteOrigin::Own, resource, &bound, now, out);
                    }
                }
            }
            // A new registration vouches for no read before it: what waits there for a watch looks
            // again — but each descent that asked, whose walk went with its ask — and every view on
            // the slot is compared.
            WatchOutcome::Placed(bound) => {
                let carriers = self.classify_event_carriers(resource).but_askers(askers);
                self.reobserve(&carriers, out);
                for viewer in self.viewers(resource) {
                    self.check_view(viewer, viewer.origin(askers), resource, &bound, now, out);
                }
            }
            // The slot's departure, told to every claim that leans on it, whatever its mask: each
            // that waits there, and each view of it — an anchor's whether its Seed read yet or not.
            WatchOutcome::Vanished => {
                let carriers = self.classify_event_carriers(resource);
                self.depart(resource, &carriers, now, out);
                for viewer in self.viewers(resource) {
                    self.depart_view(viewer, viewer.origin(askers), resource, now, out);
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
    /// which a walk reads at the listing that held it ([`crate::model::EntryNotes::chains`]).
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

    /// The one route of an ask the sensor refused, whatever its install met: the slot is unbound
    /// ([`Tree::refuse`]), and every claim on it but a view's — as anchor, watch-root parent or
    /// descent prefix, several at once — is purged with its owner's bookkeeping. Each purge is
    /// narrated beside the slot's `WatchOpRejected`.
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
    use super::{ViewVerdict, claim_watch, release_watch};
    use crate::Engine;
    use crate::input::Input;
    use crate::model::{ContribKey, DescentState, Resource, Tree, TreeSnapshot};
    use crate::output::StepOutput;
    use crate::testkit::{DEFAULT_EVENTS, Harness, PRESSURE, anchor_request, asks};
    use smallvec::smallvec;
    use specter_core::testkit::file_leaf;
    use specter_core::{
        ClassSet, DescentWitness, Diagnostic, DirMetadata, EntryKind, EntryStat, FsIdentity,
        ProbeOutcome, ProbeResponse, ProfileId, ResourceId, Stamp, StateLabel, SubAttachRequest,
        WatchOutcome,
    };
    use std::collections::BTreeMap;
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

    fn label(engine: &Engine, profile: ProfileId) -> StateLabel {
        engine.profiles.get(profile).expect("the watch's Profile").state().label()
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
    /// the cell hands the engine each answer itself.
    #[test]
    fn a_placed_watch_compares_a_file_anchors_own_read() {
        let mut harness = Harness::new(["/w/f"]);
        harness.attach(SubAttachRequest { events: DEFAULT_EVENTS, ..anchor_request("f", "/w/f") });
        harness.read("f");
        let (profile, now) = (harness.watch("f").profile(), harness.now());
        let mut engine = harness.into_engine();
        let read = engine.profiles.get(profile).expect("at rest");
        let (anchor, Some(TreeSnapshot::File(leaf))) = (read.resource(), read.view()) else {
            panic!("a file anchor reads a leaf")
        };
        let placed = |engine: &mut Engine, stat| {
            let mut out = StepOutput::default();
            engine.on_watch_outcome(anchor, &[], WatchOutcome::Placed(stat), now, &mut out);
            out
        };
        let stamp = leaf.stamp().expect("a regular file's");

        let as_read = placed(&mut engine, EntryStat::File { fs_id: leaf.fs_id(), stamp });
        assert_eq!(not_as_read(&as_read), []);

        let written = Stamp::synthetic(stamp.size() + 1, UNIX_EPOCH);
        let moved = placed(&mut engine, EntryStat::File { fs_id: leaf.fs_id(), stamp: written });
        assert_eq!(not_as_read(&moved), [(profile, anchor)]);
        assert_eq!(label(&engine, profile), StateLabel::Batching);

        let _ = placed(&mut engine, file(99, 0));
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
    /// descent's arrival, and the cell hands the engine the answer itself.
    #[test]
    fn a_placed_watch_has_what_waits_at_its_slot_look_again_but_the_asker() {
        let mut harness = Harness::new(["/q/a/"]);
        harness.refuse_next("/q/a", PRESSURE);
        harness.attach(anchor_request("parked", "/q/a"));
        assert_eq!(harness.watch("parked").label(), StateLabel::Parked);
        // The park's descent kinded `/q`: the asker's begins there, its look in flight.
        harness.want(anchor_request("asker", "/q/b/c"));
        let (parked, asker) = (harness.watch("parked").profile(), harness.watch("asker").profile());
        let now = harness.now();
        let mut engine = harness.into_engine();
        let walking = engine.probe_correlation(asker).expect("the descent walks at q");
        let q = engine.descent_state(asker).map(DescentState::current_prefix).expect("at q");

        let placed = WatchOutcome::Placed(dir(4, 0));
        let mut out = StepOutput::default();
        engine.on_watch_outcome(q, &[ContribKey::DescentPrefix(asker)], placed, now, &mut out);

        assert_eq!(label(&engine, parked), StateLabel::Pending, "the park descends anew from q");
        assert_eq!(engine.probe_correlation(asker), Some(walking), "the asker's walk stands");
        let _ = engine.dispatch(
            Input::ProbeResponse(ProbeResponse {
                owner: asker,
                correlation: walking,
                outcome: ProbeOutcome::SegmentObserved { kind: None },
            }),
            now,
        );
        assert_eq!(engine.probe_correlation(asker), None, "and no second walk is owed after it");
        let _ = engine.cancel_all_probes();
    }

    /// A Tree holding `/anchor`, which no claim holds yet.
    fn fresh() -> (Tree, ResourceId) {
        let mut tree = Tree::default();
        let fs_root = tree.ensure_root();
        let anchor = tree.ensure_child(fs_root, "anchor").expect("a live /");
        (tree, anchor)
    }

    /// A claim the Tree owes an ask owes its slot a word, the claim among those that asked, once
    /// however often it asks before the slot's turn: here again, for another class. The round puts
    /// the slot's union then.
    #[test]
    fn claim_watch_asks_by_its_key() {
        let (mut tree, resource) = fresh();
        let mut out = StepOutput::default();
        let key = ContribKey::Anchor(ProfileId::default());
        claim_watch(&mut tree, resource, key, ClassSet::CONTENT, &mut out);
        claim_watch(&mut tree, resource, key, ClassSet::METADATA, &mut out);
        assert_eq!(out.asks, BTreeMap::from([(resource, smallvec![key])]));
        assert_eq!(asks(&tree, &out), [(resource, Some(ClassSet::METADATA))]);
    }

    /// A release that narrows the union owes its slot a word, by no claim; so does the last one,
    /// which the round puts as a let-go.
    #[test]
    fn release_watch_asks_for_a_narrowed_union_and_lets_the_last_claim_go() {
        let (mut tree, resource) = fresh();
        let mut out = StepOutput::default();
        let profile = ProfileId::default();
        let (anchor, parent) = (ContribKey::Anchor(profile), ContribKey::WatchRootParent(profile));
        claim_watch(&mut tree, resource, anchor, ClassSet::CONTENT, &mut out);
        claim_watch(&mut tree, resource, parent, ClassSet::METADATA, &mut out);
        out.asks.clear();

        release_watch(&mut tree, resource, anchor, &mut out);
        assert_eq!(out.asks, BTreeMap::from([(resource, smallvec![])]));
        assert_eq!(asks(&tree, &out), [(resource, Some(ClassSet::METADATA))]);
        out.asks.clear();

        release_watch(&mut tree, resource, parent, &mut out);
        assert_eq!(asks(&tree, &out), [(resource, None)]);
        assert_eq!(tree.get(resource).map(Resource::watch_demand), Some(0), "the slot stays");
    }

    /// The round where no test of the edge reads it: a watcher of its own answers `/` empty, as no
    /// stated disk does, so the round ends where nothing is found even there; and a read an answer
    /// cancels in the step that would send it never leaves, which the step's probe ops alone show.
    mod round {
        use super::*;
        use crate::ProbeOp;
        use crate::testkit::{DiskWatcher, probes};
        use specter_core::{Departure, FsEvent};

        /// No watch finds anything at its name: a descent waiting at `/x/y` hears it leave, and the
        /// round runs over a watcher of its own whose disk holds nothing, `/` answered empty as no
        /// disk answers it. The descent rewinds a segment toward `/` at each answer, and at `/`,
        /// which has no parent, it parks — once: the park is no carrier of the departure that made
        /// it, so the round ends.
        #[test]
        fn the_round_ends_where_no_watch_finds_anything() {
            let mut harness = Harness::new(["/x/y/"]);
            harness.attach(anchor_request("a", "/x/y/a"));
            let (profile, now) = (harness.watch("a").profile(), harness.now());
            let mut engine = harness.into_engine();
            let y =
                engine.descent_state(profile).map(DescentState::current_prefix).expect("at /x/y");
            let mut watcher = DiskWatcher::new([]);
            watcher.answer_next("/", WatchOutcome::Vanished);
            let removed = FsEvent::Gone(Departure::Removed);

            let _ = engine.step(Input::FsEvent { resource: y, event: removed }, now, &mut watcher);

            assert_eq!(label(&engine, profile), StateLabel::Parked);
            assert_eq!(watcher.asks(), ["/x", "/"], "each found empty, once");
            let _ = engine.cancel_all_probes();
        }

        /// The step in which a descent finds its anchor asks for the anchor's watch beside the Seed's
        /// walk. The watcher refuses the watch, and the walk never leaves: the round takes in what
        /// the refusal does, which parks the watch and cancels the walk in its place.
        #[test]
        fn a_refused_anchors_walk_never_leaves() {
            let mut harness = Harness::new(["/w/a/"]);
            harness
                .want(SubAttachRequest { events: DEFAULT_EVENTS, ..anchor_request("a", "/w/a") });
            // `/` lists `w`: the descent's look at `/w` in flight.
            harness.read("a");
            harness.refuse_next("/w/a", PRESSURE);
            let asked = harness.watcher().asks().len();

            let found = harness.read("a");

            let profile = harness.watch("a").profile();
            assert_eq!(harness.watcher().asks()[asked..], ["/w/a"], "the anchor's, the step's one");
            assert!(!probes(&found, profile), "the Seed's walk never leaves");
            assert!(
                matches!(found.probe_ops().get(&profile), Some(ProbeOp::Cancel { .. })),
                "its cancel leaves in its place",
            );
            assert_eq!(harness.watch("a").label(), StateLabel::Parked);
        }
    }
}
