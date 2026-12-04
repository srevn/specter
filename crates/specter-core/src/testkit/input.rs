//! The sensor's answers to the engine's watch ops, as the [`Input`]s a test steps.

use crate::{ContribKey, Input, ResourceId, WatchFailure, WatchOutcome, WatchResponse};

/// A watch refused for want of a descriptor: `EMFILE`, 24 on every supported kernel, written as a
/// number since core keeps no `libc`.
pub const PRESSURE: WatchFailure = WatchFailure::Pressure { errno: 24 };

/// The sensor's answer to `resource`'s watch, which `asker` asked for.
#[must_use]
pub const fn watch_response(
    resource: ResourceId, asker: Option<ContribKey>, outcome: WatchOutcome,
) -> Input {
    Input::WatchResponse(WatchResponse { resource, asker, outcome })
}

/// The sensor's refusal of `resource`'s watch, an op no claim's arrival asked for.
#[must_use]
pub const fn refused(resource: ResourceId, failure: WatchFailure) -> Input {
    watch_response(resource, None, WatchOutcome::Failed(failure))
}
