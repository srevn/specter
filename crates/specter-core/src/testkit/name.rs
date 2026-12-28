//! A watch's name as a test spells it.

use crate::WatchName;
use std::path::Path;

/// The name `text` spells, whichever kind it is, made as the daemon makes one of that kind.
#[must_use]
pub fn watch_name(text: &str) -> WatchName {
    match text.split_once('@') {
        None => WatchName::declared(text).expect("a watch's name is not empty"),
        Some(("", _)) => WatchName::reserved(text),
        Some((block, path)) => watch_name(block).match_at(Path::new(path)),
    }
}
