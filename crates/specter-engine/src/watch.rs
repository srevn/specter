//! What a watch op answered, and what the engine does with it.
//!
//! Every answer is stepped in the forward that applied its op ([`Engine::on_watch_response`]).
//! Nothing at the name is the slot's departure, not a failure; a failure routes one way, whatever
//! the install met; and a watch that binds answers with the stat taken once its registration stood,
//! which the engine compares with the views the registration cannot vouch for. A watch that stood
//! vouches for every change after it was registered, so what it cannot vouch for is a read taken
//! before: the view of a claim that read its entry first and has just asked, and — where the
//! registration is new — every view on the slot.

use crate::Engine;
use crate::transitions::ParkNarration;
use smallvec::SmallVec;
use specter_core::{
    AnchorClaim, ChildEntry, ClaimKind, ContribKey, Diagnostic, DirChild, DirMeta, EntryKind,
    EntryStat, FsIdentity, LeafEntry, ProfileId, ProfileState, ResourceId, StepOutput,
    TreeSnapshot, WatchFailure, WatchOutcome, WatchResponse, subtree_at_dir,
};
use std::time::Instant;

/// A claim on a slot that holds a view of its entry — what a walk read of it.
#[derive(Copy, Clone)]
enum Viewer {
    /// The Profile's anchor: the root of its `current`, once its Seed has read.
    Anchor(ProfileId),
    /// An entry the Profile's listing holds below its anchor.
    Entry(ProfileId),
}

impl Viewer {
    const fn profile(self) -> ProfileId {
        match self {
            Self::Anchor(pid) | Self::Entry(pid) => pid,
        }
    }
}

/// How a bound entry stands against a view of it.
#[derive(Debug, Eq, PartialEq)]
enum Against {
    /// The bind found what the view holds.
    AsRead,
    /// The view's object, moved since it was read.
    Moved,
    /// Another object under the name.
    Other,
}

impl Against {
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
    fn dir(read: DirMeta, bound: &EntryStat) -> Self {
        match *bound {
            EntryStat::Dir(meta) if meta.fs_id() == read.fs_id() => {
                if meta == read {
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
            EntryStat::Dir(meta) if meta.fs_id() == read => Self::AsRead,
            EntryStat::File { .. } | EntryStat::Dir(_) => Self::Other,
        }
    }
}

impl Engine {
    /// Step a watch op's answer. A slot reaped, or one no claim leans on any more, since its op was
    /// emitted has nothing left to tell.
    pub(crate) fn on_watch_response(
        &mut self, WatchResponse { resource, asker, outcome }: WatchResponse, now: Instant,
        out: &mut StepOutput,
    ) {
        match outcome {
            // The watch stood: only a claim that read its entry before it asked holds a read the
            // watch did not cover, and only while it still claims the slot.
            WatchOutcome::Kept(bound) => {
                if let Some(key @ ContribKey::ProfileDescendant(pid)) = asker
                    && self.tree.get(resource).is_some_and(|r| r.contributions().contains_key(&key))
                {
                    self.check_view(Viewer::Entry(pid), resource, &bound, now, out);
                }
            }
            // A new registration vouches for no read before it: what waits there for a watch looks
            // again — but a descent that asked, whose walk went with its ask — and every view on
            // the slot is compared.
            WatchOutcome::Placed(bound) => {
                let carriers = self.classify_event_carriers(resource).but_asker(asker);
                self.reobserve(&carriers, out);
                for viewer in self.viewers(resource) {
                    self.check_view(viewer, resource, &bound, now, out);
                }
            }
            // The slot's departure, told to every claim that leans on it, whatever its mask: each
            // that waits there, and each view of it — an anchor's whether its Seed read yet or not.
            WatchOutcome::Vanished => {
                let carriers = self.classify_event_carriers(resource);
                self.depart(&carriers, now, out);
                for viewer in self.viewers(resource) {
                    self.departed(viewer, resource, now, out);
                }
            }
            WatchOutcome::Failed(failure) => self.refused(resource, failure, out),
        }
    }

    /// The claims on `resource` that hold a view of its entry.
    fn viewers(&self, resource: ResourceId) -> SmallVec<[Viewer; 2]> {
        let Some(slot) = self.tree.get(resource) else {
            return SmallVec::new();
        };
        slot.contributions()
            .keys()
            .filter_map(|key| match *key {
                ContribKey::ProfileAnchor(pid) => Some(Viewer::Anchor(pid)),
                ContribKey::ProfileDescendant(pid) => Some(Viewer::Entry(pid)),
                ContribKey::ProfileParent(_) | ContribKey::ProfileDescent(_) => None,
            })
            .collect()
    }

    /// Compare what was bound at `resource` with `viewer`'s read of it, and tell the Profile where
    /// it is not as read: an entry moved since is named itself for a read; another object under its
    /// name is the read object's departure.
    fn check_view(
        &mut self, viewer: Viewer, resource: ResourceId, bound: &EntryStat, now: Instant,
        out: &mut StepOutput,
    ) {
        match self.against(viewer, resource, bound) {
            // Read as bound, or not read yet: its read follows the watch.
            Some(Against::AsRead) | None => {}
            Some(Against::Moved) => self.unread(viewer.profile(), resource, resource, now, out),
            Some(Against::Other) => self.departed(viewer, resource, now, out),
        }
    }

    /// How `bound` stands against `viewer`'s read of the entry at `resource` — an anchor's own, or
    /// the entry in the listing that holds it — `None` where the view holds no read of it.
    fn against(&self, viewer: Viewer, resource: ResourceId, bound: &EntryStat) -> Option<Against> {
        let profile = self.profiles.get(viewer.profile())?;
        match viewer {
            Viewer::Anchor(_) => Some(match profile.current()? {
                TreeSnapshot::File(leaf) => Against::leaf(&leaf, bound),
                TreeSnapshot::Dir(root) => Against::dir(root.root_meta(), bound),
            }),
            Viewer::Entry(_) => {
                let listing = subtree_at_dir(
                    profile.current_dir()?,
                    profile.resource(),
                    self.tree.parent(resource)?,
                    &self.tree,
                )?;
                Some(match listing.entries().get(self.tree.name(resource)?)? {
                    ChildEntry::Leaf(leaf) => Against::leaf(leaf, bound),
                    ChildEntry::Dir(DirChild::Covered(dir)) => Against::dir(dir.root_meta(), bound),
                    ChildEntry::Dir(DirChild::Uncovered(read) | DirChild::Denied(read)) => {
                        Against::identity(*read, bound)
                    }
                })
            }
        }
    }

    /// The entry at `resource`, which `pid`'s view does not hold as a bind found it, is named for
    /// its next read at `named`. A bind's finding is not an event, but it is named as one is
    /// ([`Self::drive_burst`]), whatever the Profile's mask: the Profile asked for this watch, and
    /// a view that is not the disk with nothing stepped for it is the claim's own falsifier.
    fn unread(
        &mut self, pid: ProfileId, resource: ResourceId, named: ResourceId, now: Instant,
        out: &mut StepOutput,
    ) {
        out.diagnostics.push(Diagnostic::BoundNotAsRead { profile: pid, resource });
        if let Some(path) = self.tree.path_of(named) {
            self.drive_burst(pid, named, &path, now, out);
        }
    }

    /// The name `resource` no longer holds the object `viewer` read — another object holds it, or
    /// none: an anchor is lost, and an entry is named for a read by the listing that held it. Named
    /// itself, a directory gone would root the walk at nothing, and its `Vanished` would take the
    /// whole Profile through its anchor's loss.
    fn departed(
        &mut self, viewer: Viewer, resource: ResourceId, now: Instant, out: &mut StepOutput,
    ) {
        match viewer {
            Viewer::Anchor(pid) => self.finalize_anchor_lost_and_descend(pid, out),
            Viewer::Entry(pid) => {
                let listing = self.tree.parent(resource).unwrap_or(resource);
                self.unread(pid, resource, listing, now, out);
            }
        }
    }

    /// The one route of a watch op whose install failed, whatever it met: the slot is vacated, and
    /// every Profile's claim on it — as anchor, watch-root parent or descent prefix, several at once
    /// — is purged with its owner's bookkeeping, which would otherwise contradict the vacated slot
    /// and hand a later release the wrong union. Each purge is narrated beside the slot's
    /// `WatchOpRejected`.
    ///
    /// A slot let go since its op was emitted — by the step that emitted it, or by an answer stepped
    /// before this one in the same forward — is a no-op beside the `WatchOpRejected` diagnostic:
    /// its claims left with their flags, so the per-claim walk finds none.
    fn refused(&mut self, resource: ResourceId, failure: WatchFailure, out: &mut StepOutput) {
        out.diagnostics.push(Diagnostic::WatchOpRejected { resource, failure });

        // Every claimer is taken before any is purged: a purge moves its Profile out of the state
        // that names it one (a descent at `resource` leaves `Pending`).
        let mut anchor_claimers: SmallVec<[ProfileId; 2]> = SmallVec::new();
        let mut parent_claimers: SmallVec<[ProfileId; 2]> = SmallVec::new();
        let mut descent_claimers: SmallVec<[ProfileId; 2]> = SmallVec::new();
        for (pid, p) in self.profiles.iter() {
            if matches!(p.anchor_claim(), AnchorClaim::Held) && p.resource() == resource {
                anchor_claimers.push(pid);
            }
            if p.watch_root_parent() == Some(resource) {
                parent_claimers.push(pid);
            }
            if let ProfileState::Pending(d) = p.state()
                && d.current_prefix() == resource
            {
                descent_claimers.push(pid);
            }
        }

        // Atomic terminus for the rejected slot: clear the contributions map, emitting the closing
        // `Unwatch`. The per-claimer loops below run their owner-bookkeeping and call `sub_watch`,
        // which short-circuits on the post-vacate state (absent key). One slot, one terminus.
        //
        // The three claimer classes below — anchor, watch-root parent, descent prefix — are the only
        // owners notified. A vacated `ProfileDescendant` contribution notifies no one, and the
        // post-graft reconciler re-watches only diff-created entries, so a rejected chain /
        // descendant watch never self-heals while the entry stays in the snapshot; observation
        // converges opportunistically through probes from still-watched ancestors. Accepted debt: a
        // refusal is rare — a descriptor or watch limit, or an entry the daemon may not open.
        self.tree.vacate(resource, out);

        // Anchor claimers: synthesise an anchor-loss and park. The park wrapper — deliberately not
        // the descend wrapper: the anchor still exists on disk, the *kernel* refused the watch, so
        // a descent would re-materialize and loop materialize → Watch → reject. The coordinator
        // cancels any in-flight Active probe, releases the anchor flag (silent no-op on the
        // post-vacate contributions map), finishes the burst, and parks. Net Sensor ops match the
        // pre-vacate accounting. Recovery: a parent / anchor-slot event, an overflow's one descent
        // attempt (re-trying the watch the kernel may now accept), or an operator re-attach.
        for pid in anchor_claimers {
            self.finalize_anchor_lost_and_park(pid, out);
            out.diagnostics.push(Diagnostic::ProfileClaimPurged {
                profile: pid,
                claim: ClaimKind::Anchor,
                resource,
                failure,
            });
        }

        // Watch-root parent claimers: clear the flag. The Profile's anchor stays watched (different
        // `resource`), but re-establishing the parent watch after a rename / recreation requires an
        // operator restart; there is no auto-recovery.
        for pid in parent_claimers {
            self.release_watch_root_parent_claim(pid, out);
            out.diagnostics.push(Diagnostic::ProfileClaimPurged {
                profile: pid,
                claim: ClaimKind::WatchRootParent,
                resource,
                failure,
            });
        }

        // Descent claimers: `cancel_owner_probe` (disarm + Cancel iff a descent probe was in flight,
        // idempotent), then release the prefix claim (transitions Profile → Idle). Without the
        // cancel-before-release, a late `ProbeResponse` would arrive after the Profile transitions
        // out of Pending and drop with `StaleProbeResponse` — wasted I/O.
        for pid in descent_claimers {
            self.cancel_owner_probe(pid, out);
            self.release_descent_prefix_claim(pid, ParkNarration::Operational, out);
            out.diagnostics.push(Diagnostic::ProfileClaimPurged {
                profile: pid,
                claim: ClaimKind::DescentPrefix,
                resource,
                failure,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Against;
    use crate::Engine;
    use crate::testkit::{
        DEFAULT_EVENTS, MAX_SETTLE, NO_EVENTS, SETTLE, attach_returning, attach_seeded,
        descent_advance, last_probe_path, pre_place_dir, respond_anchor_file,
    };
    use specter_core::testkit::{MockSensor, covered_at, dir_snap, dir_snap_nested, file_leaf};
    use specter_core::{
        ContribKey, DescentState, DescentWitness, Diagnostic, DirMeta, EntryKind, EntryStat,
        FsIdentity, Input, ProbeOutcome, ProbeResponse, ProfileId, ResourceId, Stamp, StateLabel,
        StepOutput, SubAttachAnchor, SubtreeScan, WatchFailure, WatchOp, WatchOutcome,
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
        EntryStat::Dir(DirMeta::synthetic(
            UNIX_EPOCH + Duration::from_secs(secs),
            FsIdentity::synthetic(inode, 0),
        ))
    }

    fn label(e: &Engine, pid: ProfileId) -> StateLabel {
        e.profiles().get(pid).expect("the watch's Profile").state().label()
    }

    fn unread(out: &StepOutput) -> Vec<(ProfileId, ResourceId)> {
        out.diagnostics
            .iter()
            .filter_map(|d| match d {
                Diagnostic::BoundNotAsRead { profile, resource } => Some((*profile, *resource)),
                _ => None,
            })
            .collect()
    }

    /// The settle timer of `pid`'s burst expires: the walk its verify emits.
    fn verify_walk(e: &mut Engine, at: Instant) -> Option<PathBuf> {
        let mut walked = None;
        while let Some(due) = e.pop_expired(at) {
            let out = e
                .step(Input::TimerExpired { profile: due.profile, kind: due.kind, id: due.id }, at);
            walked = last_probe_path(&out).or(walked);
        }
        walked
    }

    /// The compare tells an entry as read from one moved since and from another object under its
    /// name: for a leaf, by identity, kind and stamp; for a listed directory, by its stamp; for one
    /// the view holds by identity alone, by that.
    #[test]
    fn the_compare_tells_a_read_entry_from_a_moved_one_and_another_object() {
        let leaf = file_leaf(EntryKind::File, 7);
        assert_eq!(Against::leaf(&leaf, &file(7, 0)), Against::AsRead);
        assert_eq!(Against::leaf(&leaf, &file(7, 1)), Against::Moved);
        assert_eq!(Against::leaf(&leaf, &file(8, 0)), Against::Other);
        assert_eq!(Against::leaf(&leaf, &dir(7, 0)), Against::Other, "a directory of its number");
        let link = file_leaf(EntryKind::Symlink, 7);
        assert_eq!(
            Against::leaf(&link, &file(7, 0)),
            Against::Other,
            "a file of the link's number"
        );

        let listed = DirMeta::synthetic(UNIX_EPOCH, FsIdentity::synthetic(3, 0));
        assert_eq!(Against::dir(listed, &dir(3, 0)), Against::AsRead);
        assert_eq!(Against::dir(listed, &dir(3, 1)), Against::Moved);
        assert_eq!(Against::dir(listed, &dir(4, 0)), Against::Other);

        let boundary = FsIdentity::synthetic(5, 0);
        assert_eq!(Against::identity(boundary, &dir(5, 9)), Against::AsRead, "no stamp is held");
        assert_eq!(Against::identity(boundary, &dir(6, 0)), Against::Other);
    }

    /// A watch that stood vouches for the views on its slot, all but the asker's, which read its
    /// entry before it asked: as bound, it draws nothing; moved, it is named itself for a read, and
    /// opens a burst from rest. An asker whose claim an answer before it let go is told nothing.
    #[test]
    fn a_kept_watch_compares_the_view_of_the_claim_that_asked() {
        let mut e = Engine::new();
        let w = pre_place_dir(&mut e, &["w"]);
        let (_, pid, at) = attach_seeded(
            &mut e,
            "w",
            SubAttachAnchor::Resource(w),
            SubtreeScan::builder().build(),
            DEFAULT_EVENTS,
            MAX_SETTLE,
            &dir_snap_nested(&[("d", covered_at(2, &[]))]),
            Instant::now(),
        );
        let d = e.tree().lookup(Some(w), "d").expect("the read holds d");
        let kept = |stat| {
            MockSensor::watch_response(
                d,
                Some(ContribKey::ProfileDescendant(pid)),
                WatchOutcome::Kept(stat),
            )
        };

        let as_read = e.step(kept(dir(2, 0)), at);
        assert_eq!(unread(&as_read), []);
        assert_eq!(label(&e, pid), StateLabel::Idle);

        let moved = e.step(kept(dir(2, 1)), at);
        assert_eq!(unread(&moved), [(pid, d)]);
        assert_eq!(label(&e, pid), StateLabel::Batching);

        let _ = e.step(MockSensor::refused(d, WatchFailure::Pressure { errno: 24 }), at);
        let after_release = e.step(kept(dir(2, 2)), at);
        assert_eq!(unread(&after_release), [], "the refusal let the asker's claim go");

        let walked = verify_walk(&mut e, at + SETTLE * 2).expect("the burst walks");
        assert_eq!(walked.as_path(), Path::new("/w/d"), "the moved directory, read itself");
        let _ = e.cancel_all_in_flight_probes();
    }

    /// A new registration vouches for no read before it: every view on its slot is compared. An
    /// anchor that finds another object under its name is lost, its descent born a witness; an entry
    /// of an outer listing that does is named by that listing, which its walk then reads.
    #[test]
    fn a_placed_watch_compares_every_view_on_its_slot() {
        let mut e = Engine::new();
        let w = pre_place_dir(&mut e, &["p", "w"]);
        let p = e.tree().parent(w).expect("w's parent");
        let scan = SubtreeScan::builder().build();
        let start = Instant::now();
        let (_, inner, _) = attach_seeded(
            &mut e,
            "inner",
            SubAttachAnchor::Resource(w),
            scan.clone(),
            DEFAULT_EVENTS,
            MAX_SETTLE,
            &dir_snap(&[]),
            start,
        );
        let (_, outer, at) = attach_seeded(
            &mut e,
            "outer",
            SubAttachAnchor::Resource(p),
            scan,
            DEFAULT_EVENTS,
            MAX_SETTLE,
            &dir_snap_nested(&[("w", covered_at(2, &[]))]),
            start,
        );

        let out = e.step(MockSensor::watch_response(w, None, WatchOutcome::Placed(dir(9, 0))), at);

        assert_eq!(label(&e, inner), StateLabel::Pending, "the inner anchor is lost");
        assert_eq!(
            e.descent_state(inner).map(DescentState::witness),
            Some(DescentWitness::Appeared)
        );
        assert_eq!(unread(&out), [(outer, w)]);
        let walked = verify_walk(&mut e, at + SETTLE * 2).expect("the outer burst walks");
        assert_eq!(walked.as_path(), Path::new("/p"), "the listing that held w");
        let _ = e.cancel_all_in_flight_probes();
    }

    /// An anchor's own read is compared as an entry's is: a file anchor bound as read draws nothing;
    /// moved, it is named itself, and opens a burst from rest; another file under its name is its
    /// loss, the descent born a witness.
    #[test]
    fn a_placed_watch_compares_a_file_anchors_own_read() {
        let mut e = Engine::new();
        let now = Instant::now();
        let _ = pre_place_dir(&mut e, &["w"]);
        let (_, pid, _) = attach_returning(
            &mut e,
            "f",
            SubAttachAnchor::Path(PathBuf::from("/w/f")),
            SubtreeScan::builder().build(),
            DEFAULT_EVENTS,
            MAX_SETTLE,
            now,
        );
        let _ = descent_advance(&mut e, pid, Some(EntryKind::File), now);
        let _ = respond_anchor_file(&mut e, pid, 7, now);
        assert_eq!(label(&e, pid), StateLabel::Idle);
        let f = e.profiles().get(pid).expect("the watch's Profile").resource();
        let placed = |stat| MockSensor::watch_response(f, None, WatchOutcome::Placed(stat));

        let as_read = e.step(placed(file(7, 0)), now);
        assert_eq!(unread(&as_read), []);

        let moved = e.step(placed(file(7, 1)), now);
        assert_eq!(unread(&moved), [(pid, f)]);
        assert_eq!(label(&e, pid), StateLabel::Batching);

        let _ = e.step(placed(file(8, 0)), now);
        assert_eq!(label(&e, pid), StateLabel::Pending);
        assert_eq!(e.descent_state(pid).map(DescentState::witness), Some(DescentWitness::Appeared));
        let _ = e.cancel_all_in_flight_probes();
    }

    /// On a new registration, what waits at the slot for a watch looks again: a park whose parent
    /// the slot is descends anew. The descent that asked does not walk again: its walk went with
    /// its ask.
    #[test]
    fn a_placed_watch_has_what_waits_at_its_slot_look_again_but_the_asker() {
        let mut e = Engine::new();
        let now = Instant::now();
        let a = pre_place_dir(&mut e, &["q", "a"]);
        let q = e.tree().parent(a).expect("a's parent");
        let scan = SubtreeScan::builder().build();
        let (_, parked, _) = attach_returning(
            &mut e,
            "parked",
            SubAttachAnchor::Resource(a),
            scan.clone(),
            NO_EVENTS,
            MAX_SETTLE,
            now,
        );
        let _ = e.step(MockSensor::refused(a, WatchFailure::Pressure { errno: 24 }), now);
        assert_eq!(label(&e, parked), StateLabel::Parked);
        let (_, asker, _) = attach_returning(
            &mut e,
            "asker",
            SubAttachAnchor::Path(PathBuf::from("/q/b/c")),
            scan,
            NO_EVENTS,
            MAX_SETTLE,
            now,
        );
        let walking = e.pending_probe_for(asker).expect("the descent walks at q");

        let _ = e.step(
            MockSensor::watch_response(
                q,
                Some(ContribKey::ProfileDescent(asker)),
                WatchOutcome::Placed(dir(4, 0)),
            ),
            now,
        );

        assert_eq!(label(&e, parked), StateLabel::Pending, "the park descends anew from q");
        assert_eq!(e.pending_probe_for(asker), Some(walking), "the asker's walk stands");
        let _ = e.step(
            Input::ProbeResponse(ProbeResponse {
                owner: asker,
                correlation: walking,
                outcome: ProbeOutcome::SegmentObserved { kind: None },
            }),
            now,
        );
        assert_eq!(e.pending_probe_for(asker), None, "and no second walk is owed after it");
        let _ = e.cancel_all_in_flight_probes();
    }

    /// A descent asks for its prefix's watch as it enters; nothing there is the prefix's departure,
    /// which rewinds the descent at once — never the park a refusal takes.
    #[test]
    fn a_descent_whose_prefix_holds_nothing_rewinds() {
        let mut e = Engine::new();
        let now = Instant::now();
        let foo = pre_place_dir(&mut e, &["foo"]);
        let root = e.tree().parent(foo).expect("foo hangs under the FS root");
        let (_, pid, attach) = attach_returning(
            &mut e,
            "guard",
            SubAttachAnchor::Path(PathBuf::from("/foo/bar")),
            SubtreeScan::builder().build(),
            NO_EVENTS,
            MAX_SETTLE,
            now,
        );
        let asker = ContribKey::ProfileDescent(pid);
        assert!(attach.watch_ops.iter().any(|op| matches!(
            op,
            WatchOp::Watch { resource, asker: Some(key), .. } if *resource == foo && *key == asker
        )));

        let out = e.step(MockSensor::watch_response(foo, Some(asker), WatchOutcome::Vanished), now);

        assert_eq!(e.descent_state(pid).map(DescentState::current_prefix), Some(root));
        assert!(!out.diagnostics.iter().any(|d| matches!(d, Diagnostic::ProfileParked { .. })));
        let _ = e.cancel_all_in_flight_probes();
    }

    /// An anchor whose own watch finds nothing at its name is lost, whether its Seed has read or
    /// not: its claim would otherwise rest on no watch. The loss is witnessed, as an observed loss
    /// is.
    #[test]
    fn an_anchor_whose_watch_finds_nothing_is_lost_before_its_seed_reads() {
        let mut e = Engine::new();
        let now = Instant::now();
        let w = pre_place_dir(&mut e, &["w"]);
        let (_, pid, attach) = attach_returning(
            &mut e,
            "w",
            SubAttachAnchor::Resource(w),
            SubtreeScan::builder().build(),
            DEFAULT_EVENTS,
            MAX_SETTLE,
            now,
        );
        assert!(e.pending_probe_for(pid).is_some(), "the Seed walks: nothing read yet");
        let asker = ContribKey::ProfileAnchor(pid);
        assert!(attach.watch_ops.iter().any(|op| matches!(
            op,
            WatchOp::Watch { resource, asker: Some(key), .. } if *resource == w && *key == asker
        )));

        let _ = e.step(MockSensor::watch_response(w, Some(asker), WatchOutcome::Vanished), now);

        assert_eq!(label(&e, pid), StateLabel::Pending);
        assert_eq!(e.descent_state(pid).map(DescentState::witness), Some(DescentWitness::Appeared));
        let _ = e.cancel_all_in_flight_probes();
    }

    /// A watched directory that a watch finds gone is named by the listing that held it: rooted at
    /// the directory itself, the walk would find nothing and take the whole Profile through its
    /// anchor's loss.
    #[test]
    fn a_watched_directory_found_gone_is_named_by_its_listing() {
        let mut e = Engine::new();
        let w = pre_place_dir(&mut e, &["w"]);
        let (_, pid, at) = attach_seeded(
            &mut e,
            "w",
            SubAttachAnchor::Resource(w),
            SubtreeScan::builder().build(),
            DEFAULT_EVENTS,
            MAX_SETTLE,
            &dir_snap_nested(&[("d", covered_at(2, &[]))]),
            Instant::now(),
        );
        let d = e.tree().lookup(Some(w), "d").expect("the read holds d");

        let out = e.step(MockSensor::watch_response(d, None, WatchOutcome::Vanished), at);

        assert_eq!(unread(&out), [(pid, d)]);
        let walked = verify_walk(&mut e, at + SETTLE * 2).expect("the burst walks");
        assert_eq!(walked.as_path(), Path::new("/w"));
        let _ = e.cancel_all_in_flight_probes();
    }
}
