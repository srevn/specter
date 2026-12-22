//! A slot's watch: the claims that ask for it, the answer each ask brings, and what its news tells
//! the watches that stand or wait there.
//!
//! A claim's arrival or release, an overflow, and a hold in doubt found whole owe the sensor a word
//! of the slot where the Tree's edge says so ([`Tree::claim`], [`Tree::release`], [`Tree::reask`]),
//! and what the kernel says of it moves it: an answer binds it ([`Tree::bind`]), and a departure or
//! a refusal unbinds it ([`Tree::depart`], [`Tree::refuse`]). A step's asks are the slots it owes a
//! word on, each beside the claims that asked: the step's round puts each to the watcher the engine
//! is lent once, as the Tree holds the slot at its turn, and handles its answer where it is put;
//! where no ask is left, the watches the step sent down their paths look, a batch at a time
//! ([`Engine::answer_watches`]). Nothing at the name is the slot's departure, not a failure; a
//! failure routes one way, whatever the install met; and a watch that binds answers with the stat
//! taken once its registration stood, which the engine compares with the views the registration
//! cannot vouch for. A watch that stood vouches for every change after it was registered, so what
//! it cannot vouch for is a read taken before: the view of a claim that read its entry first and
//! has just asked, and — where the registration is new, or stood through a refusal of the slot's
//! last ask — every view on the slot, and every read in flight there, which may have read the object
//! the registration left.
//!
//! A claim a watch without its anchor makes stands by an answer: the anchor's by its own, which it
//! asks whoever else's watch stands there ([`Engine::claim_anchor`]), and the one above the anchor
//! by whichever claim's answer bound that directory ([`Engine::stand`]). Between its claim and that
//! answer it awaits, inside one round: a `Prefix` claim on a slot that is not its holder's prefix,
//! an `Anchor` claim whose holder holds no anchor. An answer that finds nothing at the name, or
//! refuses, is what the watch rests on, standing on the directory above ([`Engine::vanish`],
//! [`Engine::refuse`]).
//!
//! A watch that holds its anchor stands by whichever claim bound the directory it stands on, on an
//! object that name may no longer hold, and a note there says one object left one name. So news of
//! that directory puts the hold in doubt — it left its name, a watch was placed anew there, or, above
//! its anchor's directory, its listing moved — and the watch looks down its path to say whether it
//! still holds its anchor ([`Engine::descend`]).

use crate::Engine;
use crate::model::{ClaimKey, DescentFinding, EntryNote, Resource, Tree, TreeSnapshot};
use crate::output::StepOutput;
use crate::transitions::NoteOrigin;
use smallvec::SmallVec;
use specter_core::{
    ChildEntry, ClaimKind, ClassSet, Diagnostic, DirChild, DirMetadata, EntryKind, EntryStat,
    FsIdentity, LeafEntry, LossyPath, ResourceId, WatchFailure, WatchId, WatchOutcome, Watcher,
    listing_at,
};
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

/// `key` claims `resource`'s watch with `mask`, in place of what it claimed there before, and the
/// sensor is owed a word of the slot, `key` among the claims that asked, where [`Tree::claim`] says
/// so.
pub(crate) fn claim_watch(
    tree: &mut Tree, resource: ResourceId, key: ClaimKey, mask: ClassSet, out: &mut StepOutput,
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
    tree: &mut Tree, resource: ResourceId, key: ClaimKey, out: &mut StepOutput,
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

/// A claim on a slot that holds a view of its entry — what a walk read of it.
#[derive(Copy, Clone)]
enum Viewer {
    /// The watch's anchor, which it holds: the root of its view, or of the read its Seed has in
    /// flight.
    Anchor(WatchId),
    /// An entry the watch's listing holds below its anchor.
    Entry(WatchId),
}

impl Viewer {
    const fn watch(self) -> WatchId {
        match self {
            Self::Anchor(watch) | Self::Entry(watch) => watch,
        }
    }

    /// Who says what a bind `askers` asked for found against this view: the view's own claim, where
    /// it is among them, or another — or no claim, as an overflow's ask and a narrowed union's are.
    fn origin(self, askers: &[ClaimKey]) -> NoteOrigin {
        let own = match self {
            Self::Anchor(watch) => ClaimKey::Anchor(watch),
            Self::Entry(watch) => ClaimKey::Descendant(watch),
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
    /// The claims on `resource`, by their keys: who its news is told to, read before any of them
    /// acts on it, since a claim that goes changes the map and moves its holder out of the state
    /// that holds it. They come in the keys' order, an anchor's before a prefix's: where one answer
    /// holds an anchor and moves another watch's stand off the anchor's directory, the hold claims
    /// that directory first and stands on the watch still there, and the move's release asks nothing.
    fn claims(&self, resource: ResourceId) -> SmallVec<[ClaimKey; 4]> {
        self.tree.get(resource).map_or_default(|r| r.claims().keys().copied().collect())
    }

    /// The watches anchored at `resource` that hold no anchor and no claim there: each waits
    /// elsewhere, or nowhere. Read before any claim on the slot goes: an anchor's that goes leaves
    /// its holder among them.
    fn anchored_without_claim(&self, resource: ResourceId) -> impl Iterator<Item = WatchId> + '_ {
        let claims = self.tree.get(resource).map(Resource::claims);
        self.watches.anchored_at(&self.tree, resource).filter_map(move |(id, watch)| {
            (!watch.state().holds_anchor()
                && !claims.is_some_and(|c| c.contains_key(&ClaimKey::Anchor(id))))
            .then_some(id)
        })
    }

    /// A slot's watch said something of its object other than its departure — its listing moved, or
    /// what an anchor's name holds did: each watch that stands there without its anchor, and each
    /// anchored there without it, looks down its path again.
    ///
    /// A watch that holds its anchor and stands there above its anchor's directory looks down its
    /// path to say whether it still does ([`Self::descend`]): the listing is its one word of the
    /// directories between. One that stands on its anchor's directory does nothing with the listing:
    /// its anchor's own watch says the anchor's going.
    pub(crate) fn reobserve(&self, resource: ResourceId, out: &mut StepOutput) {
        out.descents.extend(self.anchored_without_claim(resource));
        for claim in self.claims(resource) {
            match claim {
                ClaimKey::Prefix(id) => {
                    let Some(watch) = self.watches.get(id) else {
                        continue;
                    };
                    if !watch.state().holds_anchor() {
                        out.descents.insert(id);
                    } else if self.tree.parent(watch.anchor()) != Some(resource) {
                        out.doubts.insert(id);
                    }
                }
                // The note's dispatch tells them, to the watches that cover the slot.
                ClaimKey::Anchor(_) | ClaimKey::Descendant(_) => {}
            }
        }
    }

    /// The object at `resource` left its name — a note said so, or a look found a held anchor's path
    /// stopped short of it ([`Self::descend`]): the slot is unbound ([`Tree::depart`]), and each
    /// claim a watch stands on there goes, with the prefix. A watch that holds no anchor has seen
    /// its path incomplete, and looks down it again; so does each watch anchored there with no claim:
    /// the name may hold its anchor now. A watch that holds its anchor looks down its path to say
    /// whether it still does ([`Self::descend`]): the departure says one object left one name, and
    /// nothing of what the names below it hold now.
    ///
    /// Neither sayer meets a claim that awaits its answer: a note is stepped before its step's round,
    /// and a batch of looks starts with none, its doubts claiming only directories their looks found,
    /// before any anchor is claimed.
    pub(crate) fn depart(&mut self, resource: ResourceId, out: &mut StepOutput) {
        out.descents.extend(self.anchored_without_claim(resource));
        let claims = self.claims(resource);
        // Unbound before any claim goes: a release then asks no narrowed union at a name that holds
        // nothing.
        self.tree.depart(resource);
        for claim in claims {
            match claim {
                ClaimKey::Prefix(id) => {
                    release_watch(&mut self.tree, resource, claim, out);
                    let Some(watch) = self.watches.get_mut(id) else {
                        continue;
                    };
                    watch.leave_prefix(resource);
                    if watch.state().holds_anchor() {
                        out.doubts.insert(id);
                    } else {
                        watch.note_incomplete();
                        out.descents.insert(id);
                    }
                }
                // The sayer tells them: a note's dispatch, to the watches that cover the slot; a
                // look, its own watch's anchor.
                ClaimKey::Anchor(_) | ClaimKey::Descendant(_) => {}
            }
        }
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
    /// go, which removes one of the claims that exist, or by a climb, a directory toward `/`. No
    /// answer that finds nothing or refuses sends a watch without its anchor down its path: it rests
    /// on the answer ([`Self::vanish`], [`Self::refuse`]). So over a disk that stands still a watch
    /// takes one descent, one more after the bind of the directory it comes to wait in, one more
    /// for each directory a climb binds above an absence or a refusal an ask met, and one more where
    /// another claim's ask binds its anchor's slot anew ([`Self::place`]); a further one needs the
    /// disk to move between a bind and the look after it, or the sensor to refuse what it bound and
    /// bind it again. A hold is put in doubt inside a round by a claim its watch stood on going,
    /// once a claim, or by a watch placed anew on the directory it stands on, once a slot on a disk
    /// that stands still, and its look then owes two asks at most, its anchor's and its stand's. No
    /// answer commits a view or fires. The loop asserts, in debug builds, a bound a spin reaches:
    /// the slots owed as the round starts, whatever the step reaped, and two asks of every slot for
    /// every watch, between two batches; and as many batches. A writer that moves a watched path
    /// under its looks that many times inside one step reaches it too.
    pub(crate) fn answer_watches(
        &mut self, watcher: &mut impl Watcher, now: Instant, out: &mut StepOutput,
    ) {
        let bound = out.asks.len() + 2 * (self.tree.len() + 1) * (self.watches.len() + 1);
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
                self.descend(descents, doubts, watcher, out);
            }
        }
    }

    /// What `outcome`, the answer to `resource`'s watch that `askers` asked for, says of the slot
    /// and tells the claims there. A watch kept at a slot held refused is told as one placed anew
    /// is ([`Self::place`]). Each route tells the Tree before it tells a claim, so a claim that goes
    /// reads the slot as the answer left it.
    fn on_watch_outcome(
        &mut self, resource: ResourceId, askers: &[ClaimKey], outcome: WatchOutcome, now: Instant,
        out: &mut StepOutput,
    ) {
        match outcome {
            WatchOutcome::Kept(bound) if self.tree.refusal(resource).is_none() => {
                self.keep(resource, askers, &bound, now, out);
            }
            WatchOutcome::Kept(bound) | WatchOutcome::Placed(bound) => {
                self.place(resource, askers, &bound, now, out);
            }
            WatchOutcome::Vanished => self.vanish(resource, askers, now, out),
            WatchOutcome::Failed(failure) => self.refuse(resource, failure, out),
        }
    }

    /// The watch stood on the object it was on, as `bound`, at a slot not held refused, which is
    /// bound ([`Tree::bind`]): news to a claim that awaited it alone, the registration being new
    /// for what that claim added. An anchor is held ([`Self::hold_anchor`]), and a prefix moves there
    /// ([`Self::move_prefix`]), its watch looking down again where it holds no anchor. Of the views,
    /// only a claim that read its entry before it asked holds a read the watch did not cover; one
    /// let go since its ask took its entry out of the view with it.
    fn keep(
        &mut self, resource: ResourceId, askers: &[ClaimKey], bound: &EntryStat, now: Instant,
        out: &mut StepOutput,
    ) {
        self.tree.bind(resource, bound.kind());
        for claim in self.claims(resource) {
            match claim {
                ClaimKey::Anchor(id) => {
                    let Some(watch) = self.watches.get(id) else {
                        continue;
                    };
                    if !watch.state().holds_anchor() {
                        self.hold_anchor(id, bound.kind(), now, out);
                    }
                }
                ClaimKey::Prefix(id) => {
                    let Some(watch) = self.watches.get(id) else {
                        continue;
                    };
                    if watch.prefix() != Some(resource) {
                        if !watch.state().holds_anchor() {
                            out.descents.insert(id);
                        }
                        self.move_prefix(id, resource, out);
                    }
                }
                ClaimKey::Descendant(id) => {
                    if askers.contains(&claim) {
                        self.check_view(Viewer::Entry(id), askers, resource, bound, now, out);
                    }
                }
            }
        }
    }

    /// The watch is on the object the name holds, as `bound`, by a registration that vouches for no
    /// look and no read before it: one placed anew, or one kept at a slot held refused, which heard
    /// until now what the claims before that refusal asked for. The slot is bound ([`Tree::bind`]).
    /// Beside the claims that awaited it, told as [`Self::keep`] tells them, each watch anchored
    /// there with no claim looks down its path again, as each that rests there on an absence does;
    /// each that stands there holding its anchor looks to say whether it still does; and every view
    /// of the slot is compared. A watch that rests there on a refusal is told nothing: a registration
    /// puts no absence in doubt.
    ///
    /// Each anchor's holder is read at its own claim's turn: a hold this answer makes follows the
    /// registration, and is not compared; one made before it was made over the object the
    /// registration left, and is compared, read or not.
    fn place(
        &mut self, resource: ResourceId, askers: &[ClaimKey], bound: &EntryStat, now: Instant,
        out: &mut StepOutput,
    ) {
        self.tree.bind(resource, bound.kind());
        out.descents.extend(self.anchored_without_claim(resource));
        for claim in self.claims(resource) {
            match claim {
                ClaimKey::Anchor(id) => {
                    let Some(watch) = self.watches.get(id) else {
                        continue;
                    };
                    if watch.state().holds_anchor() {
                        self.check_view(Viewer::Anchor(id), askers, resource, bound, now, out);
                    } else {
                        self.hold_anchor(id, bound.kind(), now, out);
                    }
                }
                ClaimKey::Prefix(id) => {
                    let Some(watch) = self.watches.get(id) else {
                        continue;
                    };
                    if watch.prefix() != Some(resource) {
                        if !watch.state().holds_anchor() {
                            out.descents.insert(id);
                        }
                        self.move_prefix(id, resource, out);
                    } else if watch.state().holds_anchor() {
                        out.doubts.insert(id);
                    } else if watch.state().finding().is_some_and(|f| !f.is_refusal()) {
                        out.descents.insert(id);
                    }
                }
                ClaimKey::Descendant(id) => {
                    self.check_view(Viewer::Entry(id), askers, resource, bound, now, out);
                }
            }
        }
    }

    /// The watch found nothing at the slot's name, or another object than the one it registered: an
    /// observation taken as the ask was put, which a watch rests on as on a look's ([`Self::stand`]).
    /// The slot is unbound ([`Tree::depart`]). A watch that holds no anchor is stopped at the slot,
    /// its claim there gone, and rests on the absence standing on the directory above
    /// ([`Self::stop`]); so does one that holds its anchor and whose claim there awaited the answer,
    /// for which a stop is the climb alone. One that holds its anchor and stood there looks down
    /// its path to say whether it still does ([`Self::descend`]), its claim there gone. Each view
    /// of the slot departs, an anchor's whether its Seed read yet or not. Who is anchored there with
    /// no claim is told nothing: it waits elsewhere, and the answer says the name holds nothing.
    ///
    /// No watch without its anchor is sent down by it: sent down, one would look again at a name
    /// its look and its bind disagree on, without end, and two anchored at that name would send each
    /// other down. So where another object took the name as the ask was put, a watch may rest a step
    /// on a name that is not empty, the directory above owing the note that sends it down; and a
    /// name whose look and bind disagree for good is said to be awaited while the disk holds it.
    fn vanish(
        &mut self, resource: ResourceId, askers: &[ClaimKey], now: Instant, out: &mut StepOutput,
    ) {
        let claims = self.claims(resource);
        // Unbound before any claim goes: a release then asks no narrowed union at a name that holds
        // nothing.
        self.tree.depart(resource);
        for claim in claims {
            match claim {
                ClaimKey::Anchor(id) => {
                    let Some(watch) = self.watches.get(id) else {
                        continue;
                    };
                    if watch.state().holds_anchor() {
                        self.depart_view(Viewer::Anchor(id), askers, resource, now, out);
                    } else {
                        release_watch(&mut self.tree, resource, claim, out);
                        self.stop(id, DescentFinding::Absent(resource), out);
                    }
                }
                ClaimKey::Prefix(id) => {
                    release_watch(&mut self.tree, resource, claim, out);
                    let Some(watch) = self.watches.get_mut(id) else {
                        continue;
                    };
                    if watch.leave_prefix(resource) && watch.state().holds_anchor() {
                        out.doubts.insert(id);
                    } else {
                        self.stop(id, DescentFinding::Absent(resource), out);
                    }
                }
                ClaimKey::Descendant(id) => {
                    self.depart_view(Viewer::Entry(id), askers, resource, now, out);
                }
            }
        }
    }

    /// The one route of an ask the sensor refused, whatever its install met: the slot is unbound
    /// ([`Tree::refuse`]), and each claim on it but a view's goes, its watch stopped at the slot:
    /// it stands on the directory above, and a watch without its anchor rests on the refusal there
    /// ([`Self::stop`]). A held anchor goes by its discard, but where its run is awaited
    /// ([`Self::refuse_anchor`]). A view's claim stays on the unbound slot, its entry in the view,
    /// and the next claim that arrives there asks again.
    ///
    /// The slot's line is said where the refusal is news to the slot, as the Tree answers, and each
    /// watch that comes to rest on it says so on its own ([`Self::wait`]). One that rests there asks
    /// again at each change of the directory it stands on, which is how a replaced directory or a
    /// repaired file is found, and a refusal that only repeats says nothing.
    /// [`Diagnostic::WatchClaimPurged`] is said of a claim its watch stood on and gives up: one that
    /// awaited the refused answer never stood, and an anchor's whose holder awaits its run stays.
    fn refuse(&mut self, resource: ResourceId, failure: WatchFailure, out: &mut StepOutput) {
        // Its one caller asked for a claimed slot's watch: a slot the Tree lacks holds no claim to
        // tell.
        let Some(path) = self.tree.path_of(resource).map(LossyPath::from) else {
            return;
        };
        let claims = self.claims(resource);
        let refusal = DescentFinding::Refused(resource);
        // Unbound before any claim goes: a release then asks no narrowed union of the watch the
        // sensor refused, and the last one lets it go.
        if self.tree.refuse(resource, failure) {
            out.diagnostics.push(Diagnostic::KernelWatchRefused { path: path.clone(), failure });
        }
        for claim in claims {
            match claim {
                ClaimKey::Anchor(id) => {
                    let Some(watch) = self.watches.get(id) else {
                        continue;
                    };
                    if watch.state().holds_anchor() {
                        if !watch.state().awaits_run() {
                            out.diagnostics.push(Diagnostic::WatchClaimPurged {
                                watch: watch.reference(id),
                                claim: ClaimKind::Anchor,
                                path: path.clone(),
                                failure,
                            });
                        }
                        self.refuse_anchor(id, refusal, out);
                    } else {
                        release_watch(&mut self.tree, resource, claim, out);
                        self.stop(id, refusal, out);
                    }
                }
                ClaimKey::Prefix(id) => {
                    release_watch(&mut self.tree, resource, claim, out);
                    if let Some(watch) = self.watches.get_mut(id)
                        && watch.leave_prefix(resource)
                    {
                        out.diagnostics.push(Diagnostic::WatchClaimPurged {
                            watch: watch.reference(id),
                            claim: ClaimKind::Prefix,
                            path: path.clone(),
                            failure,
                        });
                    }
                    self.stop(id, refusal, out);
                }
                ClaimKey::Descendant(_) => {}
            }
        }
    }

    /// Compare what was bound at `resource` with `viewer`'s read of it, taken before the registration
    /// that bound it, and tell the watch where it is not as read, from whichever of `askers` asked
    /// ([`Viewer::origin`]): an entry moved since is noted as what was compared, a directory's
    /// listing or a file; another object under its name is the read object's departure.
    fn check_view(
        &mut self, viewer: Viewer, askers: &[ClaimKey], resource: ResourceId, bound: &EntryStat,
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
                let origin = viewer.origin(askers);
                self.note_finding(viewer.watch(), resource, note, origin, now, out);
            }
            Some(ViewVerdict::Other) => self.depart_view(viewer, askers, resource, now, out),
        }
    }

    /// How `bound` stands against `viewer`'s read of the entry at `resource` — an anchor's own, or
    /// the entry in the listing that holds it — `None` where the view holds no read of the entry.
    /// An anchor whose read is in flight stands as another object: that read, sent before the
    /// registration, may read the object the registration left.
    fn view_verdict(
        &self, viewer: Viewer, resource: ResourceId, bound: &EntryStat,
    ) -> Option<ViewVerdict> {
        let watch = self.watches.get(viewer.watch())?;
        match viewer {
            Viewer::Anchor(_) => Some(match watch.view() {
                Some(TreeSnapshot::File(leaf)) => ViewVerdict::leaf(&leaf, bound),
                Some(TreeSnapshot::Dir(root)) => ViewVerdict::dir(root.root_metadata(), bound),
                None => ViewVerdict::Other,
            }),
            Viewer::Entry(_) => {
                let names = self.tree.names_between(watch.anchor(), resource)?;
                let (name, above) = names.split_last()?;
                Some(
                    match listing_at(watch.view_dir()?, above.iter().copied())?
                        .entries()
                        .get(*name)?
                    {
                        ChildEntry::Leaf(leaf) => ViewVerdict::leaf(leaf, bound),
                        ChildEntry::Dir(DirChild::Covered(entry_listing)) => {
                            ViewVerdict::dir(entry_listing.root_metadata(), bound)
                        }
                        ChildEntry::Dir(DirChild::Uncovered(read) | DirChild::Denied(read)) => {
                            ViewVerdict::identity(*read, bound)
                        }
                    },
                )
            }
        }
    }

    /// The entry at `resource`, which `id`'s view does not hold as a bind found it, is noted for
    /// its next read as `note` says it of the entry's path, `origin` saying whose bind it was. A
    /// bind's finding is not an event, but it is noted as one is ([`Self::drive_burst`]), whatever
    /// the watch's mask: it asked for the slot's watch, and a view that is not the disk with nothing
    /// stepped for it is the claim's own falsifier.
    fn note_finding(
        &mut self, id: WatchId, resource: ResourceId, note: fn(Arc<Path>) -> EntryNote,
        origin: NoteOrigin, now: Instant, out: &mut StepOutput,
    ) {
        let (Some(watch), Some(path)) = (self.watches.get(id), self.tree.path_of(resource)) else {
            return;
        };
        out.diagnostics.push(Diagnostic::BoundNotAsRead {
            watch: watch.reference(id),
            path: Arc::clone(&path).into(),
        });
        self.drive_burst(id, &note(path), origin, now, out);
    }

    /// The name `resource` no longer holds the object `viewer` read — another object holds it, or
    /// none: an anchor departs ([`Self::depart_anchor`]), and an entry is noted gone, from whichever
    /// of `askers` asked ([`Viewer::origin`]), which a walk reads at the listing that held it
    /// ([`crate::model::EntryNotes::chains`]).
    fn depart_view(
        &mut self, viewer: Viewer, askers: &[ClaimKey], resource: ResourceId, now: Instant,
        out: &mut StepOutput,
    ) {
        match viewer {
            Viewer::Anchor(watch) => {
                self.depart_anchor(watch, out);
            }
            Viewer::Entry(watch) => {
                let origin = viewer.origin(askers);
                self.note_finding(watch, resource, EntryNote::Gone, origin, now, out);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{ViewVerdict, claim_watch, release_watch};
    use crate::Engine;
    use crate::input::Input;
    use crate::model::{ClaimKey, Resource, Tree, TreeSnapshot, WatchState};
    use crate::output::StepOutput;
    use crate::testkit::{DEFAULT_EVENTS, Harness, PRESSURE, anchor_request, asks};
    use smallvec::smallvec;
    use specter_core::testkit::file_leaf;
    use specter_core::{
        ClassSet, DescentWitness, Diagnostic, DirMetadata, EntryKind, EntryStat, FsIdentity,
        LossyPath, ResourceId, Stamp, StateLabel, WatchId, WatchOutcome, WatchRequest,
    };
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::Path;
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

    fn label(engine: &Engine, watch: WatchId) -> StateLabel {
        engine.watches.get(watch).expect("an attached watch").state().label()
    }

    fn not_as_read(out: &StepOutput) -> Vec<(WatchId, LossyPath)> {
        out.diagnostics
            .iter()
            .filter_map(|d| match d {
                Diagnostic::BoundNotAsRead { watch, path } => Some((watch.id, path.clone())),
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
        harness.attach(WatchRequest { events: DEFAULT_EVENTS, ..anchor_request("f", "/w/f") });
        harness.read("f");
        let (watch, now) = (harness.watch("f").id(), harness.now());
        let mut engine = harness.into_engine();
        let read = engine.watches.get(watch).expect("at rest");
        let (anchor, Some(TreeSnapshot::File(leaf))) = (read.anchor(), read.view()) else {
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
        assert_eq!(not_as_read(&moved), [(watch, LossyPath::from(Path::new("/w/f")))]);
        assert_eq!(label(&engine, watch), StateLabel::Batching);

        let lost = placed(&mut engine, file(99, 0));
        let WatchState::Pending(descent) = engine.watches.get(watch).expect("lost").state() else {
            panic!("another file under its name is its loss")
        };
        assert_eq!(descent.witness(), DescentWitness::Appeared);
        assert_eq!(lost.descents, BTreeSet::from([watch]), "it looks down its path");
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
        let key = ClaimKey::Anchor(WatchId::default());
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
        let watch = WatchId::default();
        let (anchor, prefix) = (ClaimKey::Anchor(watch), ClaimKey::Prefix(watch));
        claim_watch(&mut tree, resource, anchor, ClassSet::CONTENT, &mut out);
        claim_watch(&mut tree, resource, prefix, ClassSet::METADATA, &mut out);
        out.asks.clear();

        release_watch(&mut tree, resource, anchor, &mut out);
        assert_eq!(out.asks, BTreeMap::from([(resource, smallvec![])]));
        assert_eq!(asks(&tree, &out), [(resource, Some(ClassSet::METADATA))]);
        out.asks.clear();

        release_watch(&mut tree, resource, prefix, &mut out);
        assert_eq!(asks(&tree, &out), [(resource, None)]);
        assert_eq!(tree.get(resource).map(Resource::is_claimed), Some(false), "the slot stays");
    }

    /// The round where no test of the edge reads it: under a watcher of its own whose disk moves as
    /// a watch is put, which no stated disk does, the round ends, each watch resting on the absence
    /// a bind finds however often the disk moves; and a read an answer cancels in the step that would
    /// send it never leaves, which the step's probe ops alone show.
    mod round {
        use super::*;
        use crate::ProbeOp;
        use crate::testkit::{DiskWatcher, probes, watches};
        use specter_core::{LookOutcome, LossyPath, StateAccount, Watcher};
        use std::path::Path;
        use std::sync::Arc;
        use std::time::Instant;

        /// A watcher whose disk loses `dir` as a watch is put there and holds it again before the
        /// next look, `moves` times: a writer that removes and makes a directory under the round,
        /// or, moved without end, a name whose look and bind disagree for good.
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

        /// A watch that waits for `name` under `dir`.
        fn waiting(name: &str, dir: &str) -> StateAccount {
            let under = LossyPath::from(Path::new(dir));
            StateAccount::Pending { awaits: name.into(), under, unwatchable: None }
        }

        /// A directory a watch would wait in is gone at each of `moves` asks and there again at the
        /// look after: the watch rests on the absence an ask there finds, standing on the directory
        /// above, so it asks three times at most, and looks down its path twice, a look a name, or
        /// three times where one move leaves the directory there at the third ask. From two moves
        /// on it waits for the directory under its parent, where a kernel's note of the move would
        /// send it down.
        #[test]
        fn a_directory_moved_under_its_bind_costs_three_asks_at_most() {
            for depth in 1..=6 {
                // `depth` directories, each named `d`.
                let dir = "/d".repeat(depth);
                let parent = if depth == 1 { "/".to_owned() } else { "/d".repeat(depth - 1) };
                for moves in 0..=8 {
                    let mut watcher =
                        Moving { watcher: DiskWatcher::new([]), dir: dir.clone(), moves };
                    for level in 1..=depth {
                        watcher.watcher.disk_mut().create(&format!("{}/", "/d".repeat(level)));
                    }
                    let mut engine = Engine::new();
                    let wanted = watches([anchor_request("a", &format!("{dir}/a"))]);
                    let now = Instant::now();

                    let _ = engine.step(wanted, now, &mut watcher);

                    let (looks, asks) = (watcher.watcher.looks(), watcher.watcher.asks());
                    let (batches, asked, rests) = match moves {
                        0 => (2, 1, waiting("a", &dir)),
                        1 => (3, 3, waiting("a", &dir)),
                        _ => (2, 3, waiting("d", &parent)),
                    };
                    assert_eq!(looks.len(), batches * (depth + 1), "depth {depth}, {moves} moves");
                    assert_eq!(asks.len(), asked, "depth {depth}, {moves} moves: {asks:?}");
                    let state = engine.watch("a").expect("attached").state(now);
                    assert_eq!(state, rests, "depth {depth}, {moves} moves");
                }
            }
        }

        /// Two watches at one name whose bind never finds it, attached a step apart, each rest on
        /// the absence its own ask finds. The first looks down its path twice and asks three times,
        /// its anchor's watch before and after its directory's; the second looks once and asks once,
        /// standing by the first's directory, and its answer tells the first nothing.
        #[test]
        fn two_watches_at_a_name_its_bind_never_finds_each_rest_on_their_own_ask() {
            let mut watcher = Moving {
                watcher: DiskWatcher::new(["/w/a/"]),
                dir: "/w/a".into(),
                moves: usize::MAX,
            };
            let mut engine = Engine::new();
            let now = Instant::now();
            let first = anchor_request("p", "/w/a");
            let _ = engine.step(watches([first.clone()]), now, &mut watcher);
            assert_eq!(watcher.watcher.looks(), ["/w", "/w/a", "/w", "/w/a"]);
            assert_eq!(watcher.watcher.asks(), ["/w/a", "/w", "/w/a"]);
            let (looked, asked) = (watcher.watcher.looks().len(), watcher.watcher.asks().len());

            let _ = engine.step(watches([first, anchor_request("q", "/w/a")]), now, &mut watcher);

            assert_eq!(watcher.watcher.looks()[looked..], ["/w", "/w/a"]);
            assert_eq!(watcher.watcher.asks()[asked..], ["/w/a"]);
            for name in ["p", "q"] {
                let state = engine.watch(name).expect("attached").state(now);
                assert_eq!(state, waiting("a", "/w"), "{name}");
            }
        }

        /// A held anchor asked for again at an overflow, its bind never finding it again: the answer
        /// is the anchor's departure, and the watch, looking down its path for it, finds its name
        /// and rests on the absence its claim's ask finds, all in the overflow's step.
        #[test]
        fn a_held_anchor_its_bind_never_finds_again_rests_in_the_step() {
            let mut watcher =
                Moving { watcher: DiskWatcher::new(["/w/a/"]), dir: "/w/a".into(), moves: 0 };
            let mut engine = Engine::new();
            let now = Instant::now();
            let _ = engine.step(watches([anchor_request("a", "/w/a")]), now, &mut watcher);
            assert_eq!(engine.watch("a").expect("attached").label(), StateLabel::Verifying);
            watcher.moves = usize::MAX;
            let asked = watcher.watcher.asks().len();

            let _ = engine.step(Input::SensorOverflow, now, &mut watcher);

            assert_eq!(watcher.watcher.asks()[asked..], ["/w", "/w/a", "/w/a"]);
            assert_eq!(engine.watch("a").expect("attached").state(now), waiting("a", "/w"));
        }

        /// A held anchor asked for again as its walk is sent, and refused: the walk never leaves.
        /// An overflow reseeds the watch at rest and asks for its anchor's watch again in one step;
        /// the round takes in what the refusal does, which discards the anchor and cancels the walk
        /// in its place.
        #[test]
        fn a_held_anchor_refused_as_its_walk_is_sent_never_sends_it() {
            let mut harness = Harness::new(["/w/a/"]);
            harness.attach(WatchRequest { events: DEFAULT_EVENTS, ..anchor_request("a", "/w/a") });
            harness.read("a");
            harness.refuse_next("/w/a", PRESSURE);
            let watch = harness.watch("a").id();

            let overflowed = harness.step(Input::SensorOverflow);

            assert!(!probes(&overflowed, watch), "the reseed's walk never leaves");
            assert!(
                matches!(overflowed.probe_ops().get(&watch), Some(ProbeOp::Cancel { .. })),
                "its cancel leaves in its place",
            );
            assert_eq!(harness.watch("a").label(), StateLabel::Parked);
        }
    }
}
