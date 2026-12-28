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
    /// `source` compiled, or why no walk can use it: a segment of it is one no entry's path holds
    /// ([`GlobError::Unreachable`]), or `globset` refuses it ([`GlobError::Invalid`]).
    ///
    /// The first is read off the text, a brace's branches with the rest: `{./a,b}` is taken, whose
    /// first branch matches nothing, and `{a,//}` refused, whose first would match.
    pub fn compile(source: impl Into<CompactString>) -> Result<Self, GlobError> {
        let source: CompactString = source.into();
        // Told here, for a walk would pass it over in silence: a `.gitignore`'s `target/`, a shell's
        // `./target`.
        if source.split('/').any(|segment| matches!(segment, "" | "." | "..")) {
            return Err(GlobError::Unreachable);
        }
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
    /// A segment of it is empty, `.` or `..`, which no entry's path holds.
    Unreachable,
}

impl fmt::Display for GlobError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid { message } => write!(f, "is no glob: {message}"),
            Self::Unreachable => {
                f.write_str("matches no entry: `dir` names one, `dir/**` all it holds")
            }
        }
    }
}

impl std::error::Error for GlobError {}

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
