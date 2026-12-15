//! A slot's watch: the claims that ask for it, the answer each ask brings, and what its news tells
//! the watches that stand or wait there.
//!
//! A claim's arrival or release, an overflow, and a hold in doubt found whole owe the sensor a word
//! of the slot where the Tree's edge says so ([`Tree::claim`], [`Tree::release`], [`Tree::reask`]),
//! and a departure or a refusal unbinds the slot ([`Tree::depart`], [`Tree::refuse`]). A step's asks
//! are the slots it owes a word on, each beside the claims that asked: the step's round puts each
//! to the watcher the engine is lent once, as the Tree holds the slot at its turn, and handles its
//! answer where it is put; where no ask is left, the watches the step sent down their paths look, a
//! batch at a time ([`Engine::answer_watches`]). Nothing at the name is the slot's departure, not a
//! failure; a failure routes one way, whatever the install met; and a watch that binds answers with
//! the stat taken once its registration stood, which the engine compares with the views the
//! registration cannot vouch for. A watch that stood vouches for every change after it was
//! registered, so what it cannot vouch for is a read taken before: the view of a claim that read
//! its entry first and has just asked, and — where the registration is new — every view on the slot,
//! and every read in flight there, which may have read the object the registration left.
//!
//! A claim a watch without its anchor makes stands by its answer: the one above its anchor, and the
//! anchor's own ([`Engine::stand`], [`Engine::claim_anchor`]). Between its claim and that answer it
//! awaits, inside one round: a `Prefix` claim on a slot that is not its holder's prefix, an `Anchor`
//! claim whose holder holds no anchor.
//!
//! A watch that holds its anchor stands by whichever claim bound the directory it stands on, on an
//! object that name may no longer hold, and a note there says one object left one name. So news of
//! that directory puts the hold in doubt — it left its name, a watch was placed anew there, or, above
//! its anchor's directory, its listing moved — and the watch looks down its path to say whether it
//! still holds its anchor ([`Engine::descend`]).

use crate::Engine;
use crate::model::{ContribKey, DescentFinding, EntryNote, Tree, TreeSnapshot};
use crate::output::StepOutput;
use crate::transitions::NoteOrigin;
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

/// What `resource`'s watch said is in doubt — an overflow lost some of it, or news of the directory
/// a watch that holds its anchor there stands on put the hold in doubt — and the sensor is owed a
/// word of the slot again, by no claim, where [`Tree::reask`] says so.
pub(crate) fn reask_watch(tree: &mut Tree, resource: ResourceId, out: &mut StepOutput) {
    if tree.reask(resource) {
        out.asks.entry(resource).or_default();
    }
}

/// The watches waiting at a slot for what its watch says, as the slot names them
/// ([`Engine::classify_event_carriers`]). The inline caps of 2 cover the typical shared parent, two
/// Subs anchored at sibling children of it, without a heap allocation.
#[derive(Default)]
pub(crate) struct EventCarriers {
    /// The holders of its [`ContribKey::Prefix`] claims: each stands there, or awaits the slot's
    /// answer to.
    prefixes: SmallVec<[ProfileId; 2]>,
    /// The holders of its [`ContribKey::Anchor`] claims that hold no anchor: each awaits the slot's
    /// answer to hold it.
    anchors: SmallVec<[ProfileId; 2]>,
    /// The Profiles anchored at it that hold no anchor and no claim there: each waits elsewhere, or
    /// nowhere.
    anchored: SmallVec<[ProfileId; 2]>,
}

/// A claim on a slot that holds a view of its entry — what a walk read of it.
#[derive(Copy, Clone)]
enum Viewer {
    /// The Profile's anchor, which it holds: the root of its view, or of the read its Seed has in
    /// flight.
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
    /// The watches waiting at `id` for what its watch says, read off the slot: its claims' keys,
    /// then the Profiles anchored at it ([`Tree::profiles`]), each asked whether it holds its anchor.
    /// They are taken before any of them acts on the news: an act moves a Profile out of the state
    /// that named it, and into one the same news would name again.
    ///
    /// They come in the slot's order: its claims', then its anchored Profiles'.
    pub(crate) fn classify_event_carriers(&self, id: ResourceId) -> EventCarriers {
        let Some(resource) = self.tree.get(id) else {
            return EventCarriers::default();
        };
        let waits = |profile: &ProfileId| {
            self.profiles.get(*profile).is_some_and(|p| !p.state().holds_anchor())
        };
        let mut carriers = EventCarriers::default();
        for &claim in resource.contributions().keys() {
            match claim {
                ContribKey::Prefix(profile) => carriers.prefixes.push(profile),
                ContribKey::Anchor(profile) if waits(&profile) => carriers.anchors.push(profile),
                ContribKey::Anchor(_) | ContribKey::Descendant(_) => {}
            }
        }
        let anchored = self
            .tree
            .profiles(id)
            .filter(|profile| waits(profile) && !carriers.anchors.contains(profile));
        carriers.anchored.extend(anchored);
        carriers
    }

    /// The object at `resource` left its name — a note said so, an ask found nothing there, or a
    /// look found a held anchor's path stopped short of it ([`Self::descend`]) — and `carriers` are
    /// the slot's: the slot is unbound ([`Tree::depart`]), and each claim a watch holds there for
    /// its path goes. An anchor's, which awaited the answer, and a prefix's, with the prefix where
    /// the watch stood there: each such watch that holds no anchor has seen its path incomplete,
    /// and looks down it again. So does each watch anchored there with no claim: the name may hold
    /// its anchor now.
    ///
    /// A watch that holds its anchor and stood there looks down its path to say whether it still
    /// does ([`Self::descend`]): the departure says one object left one name, and nothing of what
    /// the names below it hold now. One whose claim there awaited the answer is stopped there, and
    /// stands on the directory above ([`Self::stop`]): its path was found whole in this step before
    /// the claim was made, and, put in doubt, it would look again at a name its look and its bind
    /// disagree on, without end.
    pub(crate) fn depart(
        &mut self, resource: ResourceId, carriers: &EventCarriers, out: &mut StepOutput,
    ) {
        // Unbound before any claim goes: a release then asks no narrowed union at a name that holds
        // nothing.
        self.tree.depart(resource);
        for &id in &carriers.anchors {
            release_watch(&mut self.tree, resource, ContribKey::Anchor(id), out);
            if let Some(profile) = self.profiles.get_mut(id) {
                profile.note_incomplete();
            }
            out.descents.insert(id);
        }
        for &id in &carriers.prefixes {
            release_watch(&mut self.tree, resource, ContribKey::Prefix(id), out);
            let Some(profile) = self.profiles.get_mut(id) else {
                continue;
            };
            let stood = profile.leave_prefix(resource);
            if !profile.state().holds_anchor() {
                profile.note_incomplete();
                out.descents.insert(id);
            } else if stood {
                out.doubts.insert(id);
            } else {
                self.stop(id, DescentFinding::Absent(resource), out);
            }
        }
        out.descents.extend(&carriers.anchored);
    }

    /// A slot's watch said something of its object other than its departure — its listing moved, or
    /// what an anchor's name holds did — and `carriers` are `resource`'s: each watch that stands
    /// there without its anchor, and each anchored there without it, looks down its path again.
    ///
    /// A watch that holds its anchor and stands there above its anchor's directory looks down its
    /// path to say whether it still does ([`Self::descend`]): the listing is its one word of the
    /// directories between. One that stands on its anchor's directory does nothing with the listing:
    /// its anchor's own watch says the anchor's going.
    pub(crate) fn reobserve(
        &self, resource: ResourceId, carriers: &EventCarriers, out: &mut StepOutput,
    ) {
        out.descents.extend(&carriers.anchors);
        for &id in &carriers.prefixes {
            let Some(profile) = self.profiles.get(id) else {
                continue;
            };
            if !profile.state().holds_anchor() {
                out.descents.insert(id);
            } else if self.tree.parent(profile.resource()) != Some(resource) {
                out.doubts.insert(id);
            }
        }
        out.descents.extend(&carriers.anchored);
    }

    /// Put each slot `out` owes the sensor a word on to `watcher`, and handle its answer at `now`
    /// into `out`; then, where none is owed, have the watches `out` sends down their paths look, a
    /// batch ([`Self::descend`]): those that look for their anchor, and those that say whether they
    /// still hold it; until neither is left. The least slot owed is always next, one an answer has
    /// just owed among them, and is put once however many edges owed it, as the Tree holds it then:
    /// its watch asked for its union where a claim holds it, let go where none does. A batch runs
    /// only where no ask is left, so every look follows every bind asked before it, and no claim
    /// awaits an answer as a batch starts.
    ///
    /// It ends. Between two batches the asks drain: an answer owes a word only by letting a claim
    /// go, which removes one of the claims that exist, or by a climb, a directory toward `/`. And
    /// over a disk that stands still a watch takes one descent, one more after the bind of the
    /// directory it comes to wait in, and one more for each directory a climb binds above a refusal;
    /// a further one needs the disk to move between a look and the bind after it. A hold is put in
    /// doubt inside a round by a claim its watch stood on going, once a claim, or by a watch placed
    /// anew on the directory it stands on, once a slot on a disk that stands still, and its look
    /// then owes two asks at most, its anchor's and its stand's. No answer commits a view or fires.
    /// The loop asserts, in debug builds, a bound a spin reaches: the slots owed as the round starts,
    /// whatever the step reaped, and two asks of every slot for every Profile, between two batches;
    /// and as many batches. A writer that moves a watched path under its looks that many times inside
    /// one step reaches it too. So does a name whose look finds a directory or a file where its bind
    /// finds nothing, for good: there a release build's round does not end.
    pub(crate) fn answer_watches(
        &mut self, watcher: &mut impl Watcher, now: Instant, out: &mut StepOutput,
    ) {
        let bound = out.asks.len() + 2 * (self.tree.len() + 1) * (self.profiles.len() + 1);
        let (mut asked, mut batches) = (0, 0);
        loop {
            if let Some((id, askers)) = out.asks.pop_first() {
                asked += 1;
                debug_assert!(asked <= bound, "the answers keep asking: {asked} asks");
                match self.tree.get(id).filter(|resource| resource.is_claimed()) {
                    Some(resource) => {
                        let outcome = watcher.watch(id, resource.path(), resource.events_union());
                        self.on_watch_outcome(id, &askers, outcome, now, out);
                    }
                    None => watcher.unwatch(id),
                }
            } else if out.descents.is_empty() && out.doubts.is_empty() {
                break;
            } else {
                batches += 1;
                debug_assert!(batches <= bound, "the descents keep looking: {batches} batches");
                asked = 0;
                let descents = std::mem::take(&mut out.descents);
                let doubts = std::mem::take(&mut out.doubts);
                self.descend(descents, doubts, watcher, now, out);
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
            // The watch stood, and is news to a claim that awaited it alone, the registration being
            // new for what that claim added: a prefix moves there, its watch looking down again where
            // it holds no anchor, and an anchor is held. Of the views, only a claim that read its
            // entry before it asked holds a read the watch did not cover; one let go since its ask
            // took its entry out of the view with it.
            WatchOutcome::Kept(bound) => {
                let carriers = self.classify_event_carriers(resource);
                for &id in &carriers.prefixes {
                    let Some(profile) = self.profiles.get(id) else {
                        continue;
                    };
                    if profile.prefix() != Some(resource) {
                        if !profile.state().holds_anchor() {
                            out.descents.insert(id);
                        }
                        self.move_prefix(id, resource, out);
                    }
                }
                for &profile in &carriers.anchors {
                    self.hold_anchor(profile, bound.kind(), now, out);
                }
                for &asker in askers {
                    if let ContribKey::Descendant(profile) = asker {
                        let viewer = Viewer::Entry(profile);
                        self.check_view(viewer, NoteOrigin::Own, resource, &bound, now, out);
                    }
                }
            }
            // A new registration vouches for no look and no read before it: beside the claims that
            // awaited it, told as a kept watch tells them, each watch that rests there on an absence
            // looks again, as each anchored there with no claim does, each that stands there holding
            // its anchor looks to say whether it still does, and every view on the slot is compared.
            // A watch that rests there on a refusal is told nothing: a registration puts no absence
            // in doubt. The views are taken before the answer's holds: a hold this answer makes
            // follows its registration, and one made before it was made over the object the
            // registration left, read or not.
            WatchOutcome::Placed(bound) => {
                let carriers = self.classify_event_carriers(resource);
                let viewers = self.viewers(resource);
                for &id in &carriers.prefixes {
                    let Some(profile) = self.profiles.get(id) else {
                        continue;
                    };
                    if profile.prefix() != Some(resource) {
                        if !profile.state().holds_anchor() {
                            out.descents.insert(id);
                        }
                        self.move_prefix(id, resource, out);
                    } else if profile.state().holds_anchor() {
                        out.doubts.insert(id);
                    } else if profile.state().finding().is_some_and(|f| !f.is_refusal()) {
                        out.descents.insert(id);
                    }
                }
                for &profile in &carriers.anchors {
                    self.hold_anchor(profile, bound.kind(), now, out);
                }
                out.descents.extend(&carriers.anchored);
                for viewer in viewers {
                    self.check_view(viewer, viewer.origin(askers), resource, &bound, now, out);
                }
            }
            // The slot's departure, told to every claim that leans on it, whatever its mask: each
            // that waits there, and each view of it — an anchor's whether its Seed read yet or not.
            WatchOutcome::Vanished => {
                let carriers = self.classify_event_carriers(resource);
                self.depart(resource, &carriers, out);
                for viewer in self.viewers(resource) {
                    self.depart_view(viewer, viewer.origin(askers), resource, now, out);
                }
            }
            WatchOutcome::Failed(failure) => self.refuse(resource, failure, out),
        }
    }

    /// The claims on `id` that hold a view of its entry: a view's own, and the anchor's of each
    /// Profile that holds its anchor.
    fn viewers(&self, id: ResourceId) -> SmallVec<[Viewer; 2]> {
        let Some(resource) = self.tree.get(id) else {
            return SmallVec::new();
        };
        resource
            .contributions()
            .keys()
            .filter_map(|key| match *key {
                ContribKey::Anchor(profile) => self
                    .profiles
                    .get(profile)
                    .is_some_and(|holder| holder.state().holds_anchor())
                    .then_some(Viewer::Anchor(profile)),
                ContribKey::Descendant(profile) => Some(Viewer::Entry(profile)),
                ContribKey::Prefix(_) => None,
            })
            .collect()
    }

    /// Compare what was bound at `resource` with `viewer`'s read of it, taken before the registration
    /// that bound it, and tell the Profile, from `origin`, where it is not as read: an entry moved
    /// since is noted as what was compared, a directory's listing or a file; another object under
    /// its name is the read object's departure.
    fn check_view(
        &mut self, viewer: Viewer, origin: NoteOrigin, resource: ResourceId, bound: &EntryStat,
        now: Instant, out: &mut StepOutput,
    ) {
        match self.view_verdict(viewer, resource, bound) {
            // Read as bound, or an entry the view holds no read of.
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
    /// the entry in the listing that holds it — `None` where the view holds no read of the entry.
    /// An anchor whose read is in flight stands as another object: that read, sent before the
    /// registration, may read the object the registration left.
    fn view_verdict(
        &self, viewer: Viewer, resource: ResourceId, bound: &EntryStat,
    ) -> Option<ViewVerdict> {
        let profile = self.profiles.get(viewer.profile())?;
        match viewer {
            Viewer::Anchor(_) => Some(match profile.view() {
                Some(TreeSnapshot::File(leaf)) => ViewVerdict::leaf(&leaf, bound),
                Some(TreeSnapshot::Dir(root)) => ViewVerdict::dir(root.root_metadata(), bound),
                None => ViewVerdict::Other,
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
    /// ([`Tree::refuse`]), and each claim on it but a view's goes, its watch stopped at the slot:
    /// it stands on the directory above, and a watch without its anchor rests on the refusal there
    /// ([`Self::stop`]). A held anchor goes by its discard ([`Self::refuse_anchor`]). A view's claim
    /// stays on the unbound slot, its entry in the view, and the next claim that arrives there asks
    /// again.
    ///
    /// The slot's line is said where the refusal is news: to a view's claim, and to a watch that
    /// does not rest on this slot's refusal already, as one that stood on the slot never does. A
    /// watch that rests on it asks again at each change of the directory it stands on, which is how
    /// a replaced directory or a repaired file is found, and a refusal that only repeats says
    /// nothing. [`Diagnostic::ProfileClaimPurged`] is said of a claim its watch stood on: one that
    /// awaited the refused answer never stood.
    fn refuse(&mut self, resource: ResourceId, failure: WatchFailure, out: &mut StepOutput) {
        // The slot's claims name who leans on it. They are taken before any goes: a claim's going
        // moves its Profile out of the state that holds it.
        let claims: SmallVec<[ContribKey; 4]> =
            self.tree.get(resource).map_or_default(|r| r.contributions().keys().copied().collect());

        let refusal = DescentFinding::Refused(resource);
        let news = claims.iter().any(|claim| match *claim {
            ContribKey::Anchor(profile) | ContribKey::Prefix(profile) => self
                .profiles
                .get(profile)
                .is_none_or(|holder| holder.state().finding() != Some(refusal)),
            ContribKey::Descendant(_) => true,
        });
        if news {
            out.diagnostics.push(Diagnostic::WatchOpRejected { resource, failure });
        }

        // Unbound before any claim goes: a release then asks no narrowed union of the watch the
        // sensor refused, and the last one lets it go.
        self.tree.refuse(resource);

        for claim in claims {
            match claim {
                ContribKey::Anchor(profile)
                    if self.profiles.get(profile).is_some_and(|p| p.state().holds_anchor()) =>
                {
                    out.diagnostics.push(Diagnostic::ProfileClaimPurged {
                        profile,
                        claim: ClaimKind::Anchor,
                        resource,
                        failure,
                    });
                    self.refuse_anchor(profile, refusal, out);
                }
                ContribKey::Anchor(profile) => {
                    release_watch(&mut self.tree, resource, claim, out);
                    self.stop(profile, refusal, out);
                }
                ContribKey::Prefix(profile) => {
                    release_watch(&mut self.tree, resource, claim, out);
                    if self.profiles.get_mut(profile).is_some_and(|p| p.leave_prefix(resource)) {
                        out.diagnostics.push(Diagnostic::ProfileClaimPurged {
                            profile,
                            claim: ClaimKind::Prefix,
                            resource,
                            failure,
                        });
                    }
                    self.stop(profile, refusal, out);
                }
                ContribKey::Descendant(_) => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{ViewVerdict, claim_watch, release_watch};
    use crate::Engine;
    use crate::input::Input;
    use crate::model::{ContribKey, ProfileState, Resource, Tree, TreeSnapshot};
    use crate::output::StepOutput;
    use crate::testkit::{DEFAULT_EVENTS, Harness, PRESSURE, anchor_request, asks};
    use smallvec::smallvec;
    use specter_core::testkit::file_leaf;
    use specter_core::{
        ClassSet, DescentWitness, Diagnostic, DirMetadata, EntryKind, EntryStat, FsIdentity,
        ProfileId, ResourceId, Stamp, StateLabel, SubAttachRequest, WatchOutcome,
    };
    use std::collections::{BTreeMap, BTreeSet};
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
    /// loss, its path seen incomplete. No round places a watch anew on the very object a Seed has
    /// read, which the first two answers are of, so the cell hands the engine each answer itself.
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

        let lost = placed(&mut engine, file(99, 0));
        let ProfileState::Pending(descent) = engine.profiles.get(profile).expect("lost").state()
        else {
            panic!("another file under its name is its loss")
        };
        assert_eq!(descent.witness(), DescentWitness::Appeared);
        assert_eq!(lost.descents, BTreeSet::from([profile]), "it looks down its path");
        let _ = engine.cancel_all_probes();
    }

    /// A new registration puts an absence in doubt, and no refusal: of two watches that rest on one
    /// directory, the one that waits for a name looks down its path again, and the one a refusal
    /// stopped is told nothing. A watch anchored at the slot with no claim there looks too: the name
    /// may hold its anchor now. No round places a watch on a slot a watch rests on that is not sent
    /// down by the step itself, so the cell hands the engine each answer itself.
    #[test]
    fn a_placed_watch_sends_down_what_rests_there_on_an_absence_or_is_anchored_there() {
        let mut harness = Harness::new(["/q/r/"]);
        harness.watcher_mut().refuse("/q/r", PRESSURE);
        harness.attach(anchor_request("waits", "/q/x"));
        harness.attach(anchor_request("refused", "/q/r/s"));
        let (waits, refused) = (harness.watch("waits"), harness.watch("refused"));
        assert_eq!((waits.label(), refused.label()), (StateLabel::Pending, StateLabel::Parked));
        let (waits, now) = (waits.profile(), harness.now());
        let mut engine = harness.into_engine();
        let x = engine.profiles.get(waits).expect("waiting").resource();
        let q = engine.tree.parent(x).expect("/q/x lies under /q");
        let placed = |engine: &mut Engine, slot| {
            let mut out = StepOutput::default();
            engine.on_watch_outcome(slot, &[], WatchOutcome::Placed(dir(4, 0)), now, &mut out);
            out.descents
        };

        assert_eq!(placed(&mut engine, q), BTreeSet::from([waits]), "where both rest");
        assert_eq!(placed(&mut engine, x), BTreeSet::from([waits]), "where one is anchored");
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
        let (anchor, prefix) = (ContribKey::Anchor(profile), ContribKey::Prefix(profile));
        claim_watch(&mut tree, resource, anchor, ClassSet::CONTENT, &mut out);
        claim_watch(&mut tree, resource, prefix, ClassSet::METADATA, &mut out);
        out.asks.clear();

        release_watch(&mut tree, resource, anchor, &mut out);
        assert_eq!(out.asks, BTreeMap::from([(resource, smallvec![])]));
        assert_eq!(asks(&tree, &out), [(resource, Some(ClassSet::METADATA))]);
        out.asks.clear();

        release_watch(&mut tree, resource, prefix, &mut out);
        assert_eq!(asks(&tree, &out), [(resource, None)]);
        assert_eq!(tree.get(resource).map(Resource::watch_demand), Some(0), "the slot stays");
    }

    /// The round where no test of the edge reads it: under a watcher of its own whose disk moves as
    /// a watch is put, which no stated disk does, the round ends in the batches the moves owe; and
    /// a read an answer cancels in the step that would send it never leaves, which the step's probe
    /// ops alone show.
    mod round {
        use super::*;
        use crate::ProbeOp;
        use crate::testkit::{DiskWatcher, probes, watches};
        use specter_core::{LookOutcome, Watcher};
        use std::path::Path;
        use std::sync::Arc;
        use std::time::Instant;

        /// A watcher whose disk loses `dir` as a watch is put there and holds it again before the
        /// next look, `moves` times: a writer that removes and makes a directory under the round.
        struct Moving {
            watcher: DiskWatcher,
            dir: String,
            moves: usize,
        }

        impl Watcher for Moving {
            fn watch(
                &mut self, resource: ResourceId, path: &Arc<Path>, events: ClassSet,
            ) -> WatchOutcome {
                if self.moves == 0 || **path != *Path::new(&self.dir) {
                    return self.watcher.watch(resource, path, events);
                }
                self.moves -= 1;
                self.watcher.disk_mut().remove(&self.dir);
                let outcome = self.watcher.watch(resource, path, events);
                self.watcher.disk_mut().create(&format!("{}/", self.dir));
                outcome
            }

            fn unwatch(&mut self, resource: ResourceId) {
                self.watcher.unwatch(resource);
            }

            fn look(&mut self, path: &Path) -> LookOutcome {
                self.watcher.look(path)
            }
        }

        /// A directory a watch would wait in is gone at each of `moves` asks and there again at the
        /// look after: the watch looks down its path once, once more after the bind that holds, and
        /// once more a move, each look a name of its path, and rests where its name is missing. The
        /// round's debug bound holds over the table: two batches more than the moves.
        #[test]
        fn a_directory_moved_under_its_bind_costs_a_batch_a_move() {
            for depth in 1..=6 {
                // `depth` directories, each named `d`.
                let dir = "/d".repeat(depth);
                for moves in 0..=8 {
                    let mut watcher =
                        Moving { watcher: DiskWatcher::new([]), dir: dir.clone(), moves };
                    for level in 1..=depth {
                        watcher.watcher.disk_mut().create(&format!("{}/", "/d".repeat(level)));
                    }
                    let mut engine = Engine::new();
                    let wanted = watches([anchor_request("a", &format!("{dir}/a"))]);

                    let _ = engine.step(wanted, Instant::now(), &mut watcher);

                    let (looks, asks) = (watcher.watcher.looks(), watcher.watcher.asks());
                    assert_eq!(looks.len(), (moves + 2) * (depth + 1), "depth {depth}, {moves}");
                    assert_eq!(asks.len(), moves + 1, "depth {depth}, {moves} moves: {asks:?}");
                    let rests = engine.watch("a").expect("attached").label();
                    assert_eq!(rests, StateLabel::Pending, "depth {depth}, {moves} moves");
                }
            }
        }

        /// A held anchor asked for again as its walk is sent, and refused: the walk never leaves.
        /// An overflow reseeds the watch at rest and asks for its anchor's watch again in one step;
        /// the round takes in what the refusal does, which discards the anchor and cancels the walk
        /// in its place.
        #[test]
        fn a_held_anchor_refused_as_its_walk_is_sent_never_sends_it() {
            let mut harness = Harness::new(["/w/a/"]);
            harness
                .attach(SubAttachRequest { events: DEFAULT_EVENTS, ..anchor_request("a", "/w/a") });
            harness.read("a");
            harness.refuse_next("/w/a", PRESSURE);
            let profile = harness.watch("a").profile();

            let overflowed = harness.step(Input::SensorOverflow);

            assert!(!probes(&overflowed, profile), "the reseed's walk never leaves");
            assert!(
                matches!(overflowed.probe_ops().get(&profile), Some(ProbeOp::Cancel { .. })),
                "its cancel leaves in its place",
            );
            assert_eq!(harness.watch("a").label(), StateLabel::Parked);
        }
    }
}
