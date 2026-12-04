//! The worker prober end to end, on a real file system: each module submits probes to a
//! `WorkerProber` and reads its answers off the channel the engine would.

#![cfg(unix)]

mod basic;
mod cancel;
mod concurrency;
mod emfile;
mod recursive;
mod seam;
mod shutdown;

use crossbeam::channel::Sender;
use specter_core::{Input, ProbeCorrelation, ProbeRequest, ProfileId};
use specter_sensor::{ProbeResponse, ProberResponseSender, SendError};
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::sync::Arc;

/// Mirror of the bin's `DriverProberSender` — wraps a single `Sender<Input>` clone and rewraps each
/// `ProbeResponse` as `Input::ProbeResponse(_)` on the wire.
struct Sink(Sender<Input>);

impl ProberResponseSender for Sink {
    fn send(&self, response: ProbeResponse) -> Result<(), SendError> {
        self.0.send(Input::ProbeResponse(response)).map_err(|_| SendError::Disconnected)
    }
}

fn sink(tx: Sender<Input>) -> Arc<dyn ProberResponseSender> {
    Arc::new(Sink(tx))
}

const fn nz(n: usize) -> NonZeroUsize {
    NonZeroUsize::new(n).expect("non-zero literal in test fixture")
}

fn anchor_request(profile: ProfileId, target_path: PathBuf, correlation: u64) -> ProbeRequest {
    ProbeRequest::AnchorFile {
        owner: profile,
        correlation: ProbeCorrelation::from(correlation),
        target_path: Arc::from(target_path),
    }
}
