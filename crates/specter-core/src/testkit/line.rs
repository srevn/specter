//! A watch's line as a test spells it.

use crate::testkit::watch_name;
use crate::{Diagnostic, Line};

/// `diagnostic`, said of the watch `watch` names ([`watch_name`]).
#[must_use]
pub fn line(watch: &str, diagnostic: Diagnostic) -> Line {
    Line { watch: Some(watch_name(watch)), diagnostic }
}
