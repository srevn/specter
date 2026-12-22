//! The engine's end of the prober: the request a walk is sent with, and what its answer says.

use crate::Engine;
use crate::discovery::narrate_denied;
use crate::model::{HeldAnchor, PreFireBurst, TreeSnapshot, Walk, Watch};
use crate::output::StepOutput;
use specter_core::{
    Denial, Diagnostic, EntryPath, NonEmptyPathSet, ProbeFailure, ProbeOutcome, ProbeRead,
    ProbeRequest, ProofAuthority, ProofObligation, ResourceId, ResourceKind, SubtreeWalk, WatchId,
    listing_at,
};
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;

#[derive(Debug, Clone)]
pub enum ProbeOp {
    Probe { request: ProbeRequest },
    Cancel { owner: WatchId },
}

impl ProbeOp {
    /// The watch this op addresses. Both variants carry one (the `Probe` variant via its nested
    /// [`ProbeRequest`]). This is the determinism-sort key for [`crate::StepOutput::probe_ops`].
    #[must_use]
    pub const fn owner(&self) -> WatchId {
        match self {
            Self::Probe { request } => request.owner,
            Self::Cancel { owner } => *owner,
        }
    }
}

impl Engine {
    /// `owner`'s walk in flight ([`crate::model::HeldAnchor::walk`]) is asked of the prober, to read
    /// `obligation`: a file anchor's `lstat`, or a walk over the view's listing at its root. Every
    /// launch writes its walk to the phase that waits for it, then calls this, which reads it back:
    /// one that found no burst to write to asks for nothing, so no walk is out that no burst waits
    /// for.
    pub(crate) fn emit_owner_probe(
        &self, owner: WatchId, obligation: ProofObligation, out: &mut StepOutput,
    ) {
        let Some((watch, held, walk)) = self.watches.get(owner).and_then(|watch| {
            let held = watch.held()?;
            Some((watch, held, held.walk()?))
        }) else {
            return;
        };
        out.push_probe_op(ProbeOp::Probe {
            request: ProbeRequest {
                owner,
                correlation: walk.correlation,
                anchor_path: Arc::clone(watch.path()),
                read: match held.kind() {
                    ResourceKind::File => ProbeRead::AnchorFile,
                    ResourceKind::Dir => ProbeRead::Subtree(SubtreeWalk {
                        root: walk.root.clone(),
                        scan_config: Arc::clone(watch.scan_config()),
                        prior: watch
                            .view_dir()
                            .and_then(|view| listing_at(view, walk.root.segments()))
                            .cloned(),
                        obligation,
                    }),
                },
            },
        });
    }
}

/// What a walk's answer says of its watch's tree, whatever the walk was sent for.
#[derive(Debug)]
pub(crate) enum WalkAnswer {
    /// The walk read all it was sent for: the tree at its root.
    Read(EntryPath, TreeSnapshot),
    /// The walk had cause to read these directories and could not; none, where it lacked a resource.
    /// Nothing of its answer is the view: a region no read saw must never become the baseline.
    Unread(Option<NonEmptyPathSet>),
    /// Nothing is at the walk's root, this directory below the anchor.
    Gone(Arc<Path>),
    /// Nothing is at the anchor.
    Vanished,
    /// The anchor, at this slot, refused the read.
    Denied(ResourceId),
}

/// What `outcome`, the answer of `walk`, says of the tree `watch` holds as `held`. It says the
/// answer's own lines and writes nothing: each side of the fire acts on the word
/// ([`Engine::on_read_answer`], [`Engine::on_rebase_answer`]).
pub(crate) fn certify_answer(
    id: WatchId, watch: &Watch, held: &HeldAnchor, walk: &Walk, outcome: ProbeOutcome,
    out: &mut StepOutput,
) -> WalkAnswer {
    let root = &walk.root;
    let (tree, authority) = match outcome {
        // One `lstat` has nothing to skip, so its answer carries no certificate.
        ProbeOutcome::AnchorOk(leaf) => (TreeSnapshot::File(leaf), ProofAuthority::Authoritative),
        ProbeOutcome::SubtreeProven { snapshot, authority } => {
            (TreeSnapshot::Dir(snapshot), authority)
        }
        ProbeOutcome::Vanished if root.is_base() => {
            out.diagnostics.push(Diagnostic::ProbeVanished { watch: watch.reference(id) });
            return WalkAnswer::Vanished;
        }
        // An `rm -rf` racing the walk: the anchor stands, and no line is said.
        ProbeOutcome::Vanished => return WalkAnswer::Gone(Arc::from(root.under(watch.path()))),
        // The root is a directory the walk had cause to read and could not, as one its certificate
        // names is. Taken for the anchor's, a refusal there would give up a healthy view.
        ProbeOutcome::Failed(ProbeFailure::Denied { .. }) if !root.is_base() => {
            let unread = BTreeSet::from([Arc::from(root.under(watch.path()))]);
            return WalkAnswer::Unread(NonEmptyPathSet::new(unread));
        }
        ProbeOutcome::Failed(failure) => {
            out.diagnostics.push(Diagnostic::ProbeFailed { watch: watch.reference(id), failure });
            return match failure {
                ProbeFailure::Denied { .. } => WalkAnswer::Denied(watch.anchor()),
                ProbeFailure::Pressure { .. } => WalkAnswer::Unread(None),
            };
        }
    };
    let (prior_kind, response_kind) = (held.kind(), tree.kind());
    if prior_kind != response_kind {
        // The walker's breach, for it answers every swap of a file and a directory `Vanished`: taken
        // as that, loud in a debug build.
        debug_assert!(
            false,
            "walker contract violated: response {response_kind:?} \
             for kind {prior_kind:?} (watch = {id:?})",
        );
        out.diagnostics.push(Diagnostic::AnchorKindMismatch {
            watch: watch.reference(id),
            prior_kind,
            response_kind,
        });
        return certify_answer(id, watch, held, walk, ProbeOutcome::Vanished, out);
    }
    match authority {
        ProofAuthority::Authoritative => WalkAnswer::Read(root.clone(), tree),
        // At its ceiling a bounded proof goes on over what was read, naming what it went on without
        // before the pass that follows.
        ProofAuthority::Undischarged { denied }
            if watch.scan_config().denial() == Denial::Bound
                && watch.pre_fire_burst().is_some_and(PreFireBurst::reads_last) =>
        {
            narrate_denied(&watch.reference(id), &denied, out);
            WalkAnswer::Read(root.clone(), tree)
        }
        ProofAuthority::Undischarged { denied } => WalkAnswer::Unread(Some(denied)),
    }
}
