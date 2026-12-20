//! Probe requests as tests build them: a file anchor's, a walk at a default a test writes what it
//! varies over, and the path a request's read roots at.

use crate::{
    EntryPath, ProbeCorrelation, ProbeRead, ProbeRequest, ProofObligation, ScanConfig, SubtreeScan,
    SubtreeWalk, WatchId,
};
use std::borrow::Cow;
use std::path::Path;
use std::sync::Arc;

/// `owner`'s read of its file anchor at `anchor_path`, correlated `correlation`.
#[must_use]
pub fn anchor_file_request(owner: WatchId, anchor_path: &Path, correlation: u64) -> ProbeRequest {
    ProbeRequest {
        owner,
        correlation: ProbeCorrelation::from(correlation),
        anchor_path: Arc::from(anchor_path),
        read: ProbeRead::AnchorFile,
    }
}

/// A walk as no burst in particular sends it: of its anchor's whole tree, under the default scan,
/// over no earlier listing.
#[must_use]
pub fn subtree_walk() -> SubtreeWalk {
    SubtreeWalk {
        root: EntryPath::BASE,
        scan_config: Arc::new(ScanConfig::from(SubtreeScan::builder().build())),
        prior: None,
        obligation: ProofObligation::WholeSubtree,
    }
}

/// The path `request`'s read roots at: a file anchor's own, or a walk's root under its anchor.
#[must_use]
pub fn root_path(request: &ProbeRequest) -> Cow<'_, Path> {
    match &request.read {
        ProbeRead::AnchorFile => Cow::Borrowed(&request.anchor_path),
        ProbeRead::Subtree(walk) => walk.root.under(&request.anchor_path),
    }
}
