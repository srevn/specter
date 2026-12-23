//! The engine's end of the prober: what a step asks of it.

use specter_core::{ProbeRequest, WatchId};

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
