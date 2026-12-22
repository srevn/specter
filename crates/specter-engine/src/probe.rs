//! What a step asks of the prober: the reads it sends and cancels, by their owner, and the one site
//! that builds the request a read is sent with.

use crate::Engine;
use crate::output::StepOutput;
use specter_core::{
    ProbeRead, ProbeRequest, ProofObligation, ResourceKind, SubtreeWalk, WatchId, listing_at,
};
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
