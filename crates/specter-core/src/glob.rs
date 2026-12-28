//! A glob: a text compiled to match a path below an anchor, and why one is refused.

use compact_str::CompactString;
use globset::GlobMatcher;
use serde::{Deserialize, Serialize, Serializer};
use std::cmp::Ordering;
use std::fmt;
use std::path::Path;

/// A glob: the canonical `source` text and its compiled matcher.
///
/// `source` is the sole identity axis across `PartialEq`/`Eq`/`Ord`. `matcher` is a transient
/// compiled artifact derived from `source` — never key any of those three on it.
///
/// It crosses as its text, and is compiled again where it is read.
#[derive(Clone, Deserialize)]
#[serde(try_from = "CompactString")]
pub struct Glob {
    source: CompactString,
    matcher: GlobMatcher,
}

impl Glob {
    /// `source` compiled, or why no walk can use it: `globset` refuses it ([`GlobError::Invalid`]),
    /// or takes it and it matches no path below an anchor ([`GlobError::Unreachable`]).
    ///
    /// The second is refused here, so whoever holds a `Glob` holds one that may match: the `target/`
    /// a `.gitignore` takes is told, where a walk would pass it over in silence.
    pub fn compile(source: impl Into<CompactString>) -> Result<Self, GlobError> {
        let source: CompactString = source.into();
        validate_source_reachability(source.as_str())?;
        // The kind alone: the error's own words say the glob again.
        let glob = globset::Glob::new(&source)
            .map_err(|error| GlobError::Invalid { message: error.kind().to_string() })?;
        Ok(Self { source, matcher: glob.compile_matcher() })
    }

    #[must_use]
    pub fn source(&self) -> &str {
        &self.source
    }

    #[must_use]
    pub fn matches_path(&self, path: &Path) -> bool {
        self.matcher.is_match(path)
    }
}

impl TryFrom<CompactString> for Glob {
    type Error = GlobError;
    fn try_from(source: CompactString) -> Result<Self, GlobError> {
        Self::compile(source)
    }
}

impl Serialize for Glob {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.source)
    }
}

impl PartialEq for Glob {
    fn eq(&self, other: &Self) -> bool {
        self.source == other.source
    }
}

impl Eq for Glob {}

impl Ord for Glob {
    fn cmp(&self, other: &Self) -> Ordering {
        self.source.cmp(&other.source)
    }
}

impl PartialOrd for Glob {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Debug for Glob {
    /// The glob as written: a derive prints its compiled matcher.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Glob").field(&self.source).finish()
    }
}

/// Why [`Glob::compile`] refuses a glob, told as a predicate of its text: whoever holds the text
/// opens the sentence.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GlobError {
    /// `globset` refuses it, as `message` says: a bracket left open, a malformed alternation.
    Invalid { message: String },
    /// `globset` takes it, and it matches no path below an anchor, for `reason`.
    Unreachable { reason: &'static str },
}

impl fmt::Display for GlobError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid { message } => write!(f, "is no glob: {message}"),
            Self::Unreachable { reason } => write!(f, "matches no entry: {reason}"),
        }
    }
}

impl std::error::Error for GlobError {}

/// Refuse a glob that `globset` compiles and that matches no path below an anchor. The four shapes
/// were found by trying each on `globset` 0.4. One that matches every path, as `**`, is taken: as
/// an `include` it says what none at all says.
fn validate_source_reachability(source: &str) -> Result<(), GlobError> {
    let reason = match source {
        "" => "it is empty",
        "." | ".." => "a path below the watched one is never `.` or `..`",
        _ if source.starts_with('/') => {
            "a path below the watched one begins with no `/`, so drop it"
        }
        _ if source.ends_with('/') => "a path below the watched one ends in no `/`, so drop it",
        _ => return Ok(()),
    };
    Err(GlobError::Unreachable { reason })
}

#[cfg(test)]
mod tests {
    use super::{Glob, GlobError};
    use std::cmp::Ordering;
    use std::path::Path;

    fn glob(source: &str) -> Glob {
        Glob::compile(source).expect("test glob compiles")
    }

    #[test]
    fn compile_failure_returns_invalid() {
        assert!(matches!(Glob::compile("[invalid"), Err(GlobError::Invalid { .. })));
    }

    #[test]
    fn eq_over_source_only() {
        let first = glob("*.rs");
        let second = glob("*.rs");
        assert_eq!(first, second);
        assert_eq!(first.cmp(&second), Ordering::Equal);
    }

    #[test]
    fn matches_path_by_the_source() {
        let glob = glob("*.rs");
        assert!(glob.matches_path(Path::new("foo.rs")));
        assert!(!glob.matches_path(Path::new("foo.txt")));
    }
}
