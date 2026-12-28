//! A watch's name, and its grammar: a `[[watch]]` block's, a match's, and the daemon's own.

use serde::{Deserialize, Serialize};
use std::borrow::Borrow;
use std::fmt;
use std::ops::Deref;
use std::path::Path;
use std::sync::Arc;

/// The name a watch is asked for and told of by: a `[[watch]]` block's, as the file writes it; a
/// match's, `<block>@<path>`; or a watch's of the daemon's own, `@<word>`.
///
/// No block's is empty or holds an `@`. So no name is of two kinds, no two matches are named alike,
/// and [`Self::block`] reads a match's whatever its path holds. A client reads one back as the daemon
/// wrote it.
#[derive(Clone, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(transparent)]
pub struct WatchName(Arc<str>);

/// Why [`WatchName::declared`] refuses a text, told as a predicate of it: whoever holds the text
/// opens the sentence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WatchNameError {
    Empty,
    /// It holds an `@`, which ends the block's name in a match's, and opens the daemon's own.
    Reserved,
}

impl fmt::Display for WatchNameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "must not be empty",
            Self::Reserved => {
                "must not contain `@`: a dynamic watch names each of its matches `<watch>@<path>`"
            }
        })
    }
}

impl std::error::Error for WatchNameError {}

impl WatchName {
    /// The name a `[[watch]]` writes.
    pub fn declared(text: &str) -> Result<Self, WatchNameError> {
        if text.is_empty() {
            Err(WatchNameError::Empty)
        } else if text.contains('@') {
            Err(WatchNameError::Reserved)
        } else {
            Ok(Self(text.into()))
        }
    }

    /// The name of a watch of the daemon's own, which no block declares. It opens with an `@`, loud
    /// in a debug build where it does not.
    #[must_use]
    pub fn reserved(text: &str) -> Self {
        debug_assert!(text.starts_with('@'), "a name a `[[watch]]` may take: {text}");
        Self(text.into())
    }

    /// The name of the match at `path` of the dynamic watch this names.
    #[must_use]
    pub fn match_at(&self, path: &Path) -> Self {
        Self(format!("{self}@{}", path.display()).into())
    }

    /// The name of the block that declares its watch: its own, or, a match's, its dynamic watch's.
    /// Empty for a watch of the daemon's own.
    #[must_use]
    pub fn block(&self) -> &str {
        self.split_once('@').map_or(self, |(block, _)| block)
    }
}

impl Deref for WatchName {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
    }
}

/// A map keyed by names is asked by a text.
impl Borrow<str> for WatchName {
    fn borrow(&self) -> &str {
        self
    }
}

impl PartialEq<str> for WatchName {
    fn eq(&self, text: &str) -> bool {
        **self == *text
    }
}

impl fmt::Display for WatchName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&**self, f)
    }
}

/// As its text: the log prints a set of names by it.
impl fmt::Debug for WatchName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}

#[cfg(test)]
mod tests {
    use super::{WatchName, WatchNameError};
    use crate::testkit::watch_name;

    /// A name of each kind, beside the block that declares its watch: `logs2` is not `logs`, an `@`
    /// in a match's path is its path's, and no block declares the daemon's own.
    #[test]
    fn a_name_says_the_block_that_declares_its_watch() {
        for (text, block) in [
            ("logs", "logs"),
            ("logs@/srv/a", "logs"),
            ("logs2@/srv/a", "logs2"),
            ("logs@/srv/a@b/c", "logs"),
            ("@config", ""),
        ] {
            let name = watch_name(text);
            assert_eq!((&*name, name.block()), (text, block));
            assert_eq!(format!("{name:?}"), format!("{text:?}"), "it prints as its text");
        }
    }

    #[test]
    fn a_text_that_is_empty_or_holds_an_at_is_no_blocks_name() {
        assert_eq!(WatchName::declared(""), Err(WatchNameError::Empty));
        for text in ["@config", "logs@/srv/a", "logs@"] {
            assert_eq!(WatchName::declared(text), Err(WatchNameError::Reserved), "{text}");
        }
    }
}
