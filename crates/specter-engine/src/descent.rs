//! A watch without its anchor: the look down its path, the anchor it finds claimed and held by its
//! answer, and the directory it stands on and waits in where its path stops.
//!
//! A watch that holds no anchor looks down its path from `/`, a name at a time, by the watcher the
//! step's round is lent ([`Engine::descend`]): nothing is bound on the way, so no directory it passes
//! is refused, spends a descriptor or raises a note. Where its anchor is there it claims it, and
//! holds it once that watch stands ([`Engine::claim_anchor`], [`Engine::hold_anchor`]); where its
//! path stops it stands on the directory it stopped in and waits there ([`Engine::stop`]).
//!
//! An attach, a loss, a refusal lifted, a directory gone above the watch, an overflow and a join
//! all run that one procedure, and differ in what the watch has seen of its path when it starts. It
//! converges from wherever the watch stands, so nothing of a look is kept between steps: only where
//! the watch stands ([`Profile::prefix`]), what it came to rest on ([`DescentFinding`]) and whether
//! it has seen its path incomplete ([`DescentWitness`]).

use crate::Engine;
use crate::engine::appearance;
use crate::model::{ContribKey, DescentFinding, EntryNote, Profile};
use crate::output::StepOutput;
use crate::watch::{claim_watch, release_watch};
use smallvec::SmallVec;
use specter_core::{
    ClassSet, DescentWitness, Diagnostic, EntryKind, LookOutcome, ProfileId, ResourceId,
    ResourceKind, Watcher,
};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

impl Engine {
    /// One batch: each Profile of `batch` that still lives and holds no anchor looks down its path
    /// ([`Self::look_down`]), and claims the anchor it finds or stops where its path does. A name
    /// is looked at once a batch, whichever watches' paths run through it: a batch's looks are
    /// microseconds apart, so the one answer is each watch's.
    ///
    /// The round runs a batch only where no ask is left ([`Self::answer_watches`]): every look
    /// follows every bind asked before it, and what a batch claims is asked after it.
    pub(crate) fn descend(
        &mut self, batch: BTreeSet<ProfileId>, watcher: &mut impl Watcher, now: Instant,
        out: &mut StepOutput,
    ) {
        let mut seen = BTreeMap::new();
        for profile in batch {
            // A watch an answer held, or a step reaped, since it was sent down looks at nothing.
            let Some(anchor) = self
                .profiles
                .get(profile)
                .filter(|p| !p.state().holds_anchor())
                .map(Profile::resource)
            else {
                continue;
            };
            match self.look_down(anchor, watcher, &mut seen) {
                Ok(kind) => self.claim_anchor(profile, kind, now, out),
                Err(finding) => self.stop(profile, finding, out),
            }
        }
    }

    /// What `anchor`'s path holds, looked at a name at a time from the one under `/`: the anchor's
    /// kind, where each name above it holds a directory and its own a file or a directory; else what
    /// stopped the path, at the name it stopped at. `seen` is what each name its batch has looked
    /// at holds. It reads the Tree and the watcher, and writes neither.
    ///
    /// It starts at `/` whatever the watch stands on: a directory renamed away above a prefix raises
    /// nothing on the prefix, whose object lives on, and only a look at the path finds it. Each name
    /// is the last of the path looked at, so a link on the way is a name not there yet, never
    /// followed. `/` is held by axiom, and never looked at.
    fn look_down(
        &self, anchor: ResourceId, watcher: &mut impl Watcher,
        seen: &mut BTreeMap<ResourceId, LookOutcome>,
    ) -> Result<ResourceKind, DescentFinding> {
        let mut look = |name: ResourceId| {
            // A slot of a live anchor's path is live; one the Tree lost holds nothing.
            *seen.entry(name).or_insert_with(|| {
                self.tree.get(name).map_or(LookOutcome::Vanished, |slot| watcher.look(slot.path()))
            })
        };
        let dirs: SmallVec<[ResourceId; 8]> = self.tree.ancestors(anchor).collect();
        // The path's directories below `/`, top down; none where `anchor` is `/` itself.
        let Some((_root, dirs)) = dirs.split_last() else {
            return Ok(ResourceKind::Dir);
        };
        for &name in dirs.iter().rev() {
            match look(name) {
                LookOutcome::Found(EntryKind::Dir) => {}
                LookOutcome::Found(_) | LookOutcome::Vanished => {
                    return Err(DescentFinding::Absent(name));
                }
                LookOutcome::Failed(failure) => return Err(DescentFinding::Failed(name, failure)),
            }
        }
        match look(anchor) {
            LookOutcome::Found(kind) => ResourceKind::try_from(kind)
                .map_err(|unwatchable| DescentFinding::Unwatchable(anchor, unwatchable)),
            LookOutcome::Vanished => Err(DescentFinding::Absent(anchor)),
            LookOutcome::Failed(failure) => Err(DescentFinding::Failed(anchor, failure)),
        }
    }

    /// `profile`'s anchor is there, as `kind`: a look found it, or a listing says so of a match.
    /// The watch claims it, and holds it once its watch stands ([`Self::hold_anchor`]): at the
    /// answer, where an ask of the slot is out ([`Self::on_watch_outcome`]), which holds it, or tells
    /// it the anchor is gone or refuses; at once where none is, the slot's watch having stood before
    /// the anchor was found. So no Seed is born for an answer to cancel.
    pub(crate) fn claim_anchor(
        &mut self, profile: ProfileId, kind: ResourceKind, now: Instant, out: &mut StepOutput,
    ) {
        let Some((anchor, events)) = self.profiles.get(profile).map(|p| (p.resource(), p.events()))
        else {
            return;
        };
        claim_watch(&mut self.tree, anchor, ContribKey::Anchor(profile), events, out);
        if !out.asks.contains_key(&anchor) {
            self.hold_anchor(profile, kind, now, out);
        }
    }

    /// `id` holds its anchor, whose watch stands — the one tail of every anchor found, whether a
    /// look or a listing found it. `Pending → Idle`, classified by `kind`; where the watch had come
    /// to rest, [`Diagnostic::PendingPathMaterialized`] says its wait lifted, with the word it read;
    /// it stands on its anchor's directory, where it has one ([`Self::stand`]); and its Seed starts,
    /// reading the anchor whole at its birth ([`Self::start_seed_burst`]).
    ///
    /// Where its path was seen incomplete the anchor appeared, and the Seed is told so by its two
    /// readers: every template on the Profile closes its enumeration ([`Self::close_enumerations`]),
    /// a baseline never set is absence ([`Profile::note_appeared`]), and the appearance is the Seed's
    /// trigger, noted as what it is at the anchor — a directory's listing moved, a file changed —
    /// so its window opens. A path never seen incomplete tells the Seed nothing: what a watch
    /// attached over is never run on.
    pub(crate) fn hold_anchor(
        &mut self, id: ProfileId, kind: ResourceKind, now: Instant, out: &mut StepOutput,
    ) {
        let Some(profile) = self.profiles.get_mut(id) else {
            return;
        };
        let anchor = profile.resource();
        let Some(descent) = profile.materialize_anchor(kind) else {
            return;
        };
        if descent.finding().is_some() {
            out.diagnostics.push(Diagnostic::PendingPathMaterialized {
                profile: id,
                anchor,
                prior: descent.label(),
                witness: descent.witness(),
            });
        }
        if let Some(dir) = self.tree.parent(anchor) {
            self.stand(id, dir, out);
        }
        let trigger = match descent.witness() {
            DescentWitness::Unobserved => None,
            DescentWitness::Appeared => {
                self.close_enumerations(id);
                if let Some(profile) = self.profiles.get_mut(id) {
                    profile.note_appeared();
                }
                Some(EntryNote::new(self.anchor_path(anchor), appearance(kind)))
            }
        };
        self.start_seed_burst(id, trigger, now, out);
    }

    /// `id` is stopped at `finding`: a look down its path met it, or the slot refused the watch its
    /// stand or its anchor. An absence marks its path seen incomplete, believed or not; then the
    /// watch comes to stand on the directory above the finding's slot, and waits there
    /// ([`Self::wait`]) — now where it stands there, and by the answer where its claim there awaits
    /// one ([`Self::on_watch_outcome`]). So a refusal climbs: a watch refused the directory it would
    /// stand on stands on the one above, and where it ends does not turn on where it stood. Where
    /// no directory is above, `/` having refused its watch, it waits standing where it stood, deaf
    /// to its path until an overflow, a watch that joins it or a reload.
    pub(crate) fn stop(&mut self, id: ProfileId, finding: DescentFinding, out: &mut StepOutput) {
        if !finding.is_refusal()
            && let Some(profile) = self.profiles.get_mut(id)
        {
            profile.note_incomplete();
        }
        if let Some(dir) = self.tree.parent(finding.resource())
            && !self.stand(id, dir, out)
        {
            return;
        }
        self.wait(id, finding, out);
    }

    /// Whether `id` stands on `dir`, a directory of its path, now: where it does, what stopped it
    /// below `dir` is something to rest on.
    ///
    /// A name made after a directory's watch stood raises a note there, and one made before it is
    /// in any look taken after. So a look is believed where the watch of the directory it stopped
    /// in stood before it, and the watch that rests on it is told every note that directory raises
    /// from then on: its claim is made in the step of the look, and no note is stepped inside a step.
    ///
    /// - On its own prefix it stands: it came to stand there by an answer, and an ask out for that
    ///   slot now is another claim's, for another class.
    /// - Elsewhere it claims `dir` for `structure`. Where that claim owes no ask and none is out,
    ///   an answer put that watch there, whichever claim asked: its prefix moves to `dir`
    ///   ([`Self::move_prefix`]), and it stands.
    /// - While an ask for `dir` is out, its own claim's or another's, it does not: the answer tells
    ///   it. From here to that answer, and no longer, it holds a claim on a slot that is not its
    ///   prefix.
    ///
    /// Make before break: it keeps where it stood until `dir` has answered, so its path is heard
    /// across the move. That is also what ends a refused move: the watch climbs back to a directory
    /// it still stands on, and rests. Let go first, that directory would be asked for again, its
    /// answer would send the watch down, and the refusal would be met again, without end.
    fn stand(&mut self, id: ProfileId, dir: ResourceId, out: &mut StepOutput) -> bool {
        let Some(profile) = self.profiles.get(id) else {
            return false;
        };
        if profile.prefix() == Some(dir) {
            return true;
        }
        claim_watch(&mut self.tree, dir, ContribKey::Prefix(id), ClassSet::STRUCTURE, out);
        if out.asks.contains_key(&dir) {
            return false;
        }
        self.move_prefix(id, dir, out);
        true
    }

    /// `profile` comes to stand on `dir`, which its claim holds and an answer bound: its prefix moves
    /// there, and its claim on the directory it leaves is let go.
    pub(crate) fn move_prefix(
        &mut self, profile: ProfileId, dir: ResourceId, out: &mut StepOutput,
    ) {
        let Some(left) = self.profiles.get_mut(profile).and_then(|p| p.replace_prefix(dir)) else {
            return;
        };
        release_watch(&mut self.tree, left, ContribKey::Prefix(profile), out);
    }

    /// `id` comes to rest on `finding`, standing where it does: the one writer of what a watch
    /// without its anchor rests on ([`Profile::wait_on`]), which says a line where that is news and
    /// nothing where the watch rested on it already. A watch that holds its anchor rests on nothing:
    /// its stand was refused, and it stands above.
    fn wait(&mut self, id: ProfileId, finding: DescentFinding, out: &mut StepOutput) {
        let Some(profile) = self.profiles.get_mut(id) else {
            return;
        };
        if !profile.wait_on(finding) {
            return;
        }
        let prefix = profile.prefix();
        // What a look met is at a name below the directory the watch stands on.
        let below = prefix.zip(self.tree.name(finding.resource()));
        match (finding, below) {
            (DescentFinding::Absent(_), Some((prefix, segment))) => {
                out.diagnostics.push(Diagnostic::PendingPathAwaitingSegment {
                    profile: id,
                    prefix,
                    segment: segment.into(),
                });
            }
            (DescentFinding::Unwatchable(_, kind), Some((prefix, segment))) => {
                out.diagnostics.push(Diagnostic::PendingPathUnwatchable {
                    profile: id,
                    prefix,
                    segment: segment.into(),
                    kind,
                });
            }
            (DescentFinding::Failed(_, failure), Some((prefix, _))) => {
                out.diagnostics.push(Diagnostic::PendingPathLookFailed {
                    profile: id,
                    prefix,
                    failure,
                });
                out.diagnostics
                    .push(Diagnostic::ProfileParked { profile: id, recovery: Some(prefix) });
            }
            (DescentFinding::Refused(_), _) => {
                out.diagnostics.push(Diagnostic::ProfileParked { profile: id, recovery: prefix });
            }
            // A look's finding is met below a directory the watch stands on, at a slot its anchor
            // holds live: a miss says nothing rather than a line with no place.
            (
                DescentFinding::Absent(_)
                | DescentFinding::Unwatchable(..)
                | DescentFinding::Failed(..),
                None,
            ) => {}
        }
    }
}
