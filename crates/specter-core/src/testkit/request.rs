//! A watch wanted as a test spells it.

use crate::{WantedWatch, WatchRequest};
use std::sync::Arc;

/// The watch `request` asks for, its path taken to lead to itself.
#[must_use]
pub fn wanted_watch(request: impl Into<Arc<WatchRequest>>) -> WantedWatch {
    let request = request.into();
    let anchor = request.target.written_path().clone();
    WantedWatch { request, anchor }
}
