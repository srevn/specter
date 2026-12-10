//! The worker prober end to end, on a real file system: each module submits probes to a
//! `WorkerProber` and reads its answers off the channel the engine would.

mod basic;
mod cancel;
mod concurrency;
mod emfile;
mod recursive;
mod seam;
mod shutdown;

use specter_core::{ProbeCorrelation, ProbeRequest, ProfileId};
use std::path::PathBuf;
use std::sync::Arc;

fn anchor_request(profile: ProfileId, target_path: PathBuf, correlation: u64) -> ProbeRequest {
    ProbeRequest::AnchorFile {
        owner: profile,
        correlation: ProbeCorrelation::from(correlation),
        target_path: Arc::from(target_path),
    }
}
