//! A probe request read without matching its variant: production reads none back after the engine
//! emits it, and the walker matches each variant for its other fields too.

use crate::ProbeRequest;
use std::path::Path;

/// The filesystem path `request` targets: every variant carries exactly one.
#[must_use]
pub fn target_path(request: &ProbeRequest) -> &Path {
    match request {
        ProbeRequest::AnchorFile { target_path, .. }
        | ProbeRequest::Subtree { target_path, .. }
        | ProbeRequest::Descent { target_path, .. } => target_path,
    }
}
