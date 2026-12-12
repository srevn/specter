//! A dynamic watch's path, parted where the segment holding its first glob character begins: the
//! path its template attaches at, and the chain of names and globs it matches below.

use crate::path::{AttachPath, AttachPathError};
use crate::scan::{GlobError, GlobPattern};
use compact_str::CompactString;
use std::fmt;
use std::path::Path;
use std::sync::Arc;

/// The characters that make a segment a glob, and a path that holds one a pattern.
const GLOB_CHARACTERS: [char; 4] = ['*', '?', '[', '{'];

/// A dynamic watch's path: where its template attaches, and what it matches below.
///
/// Any prefix beside any chain is a pattern: [`Self::parse`] parts one written whole, and the config
/// puts the prefix the filesystem resolves in place of the one written.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PatternSpec {
    /// Where a template of this pattern attaches: the segments before the first glob, read as a
    /// static path is.
    pub prefix: AttachPath,
    /// Shared with the scan of the Profile that walks it.
    pub chain: Arc<MatchChain>,
}

/// What a pattern matches below its prefix: a component a level, each a name or a glob, the first a
/// glob. A match ends [`Self::terminus_depth`] levels below the anchor.
pub struct MatchChain {
    /// The components as written, a `/` between them: the chain's identity, in equality and in the
    /// scan's bytes. The components are a function of it.
    source: CompactString,
    components: Box<[PatternComponent]>,
}

/// One level of a [`MatchChain`]: the name an entry must have, or a glob its name must match.
///
/// A brace (`{a,b}`) is one glob, its alternatives matched by `globset`.
enum PatternComponent {
    Literal(CompactString),
    Glob(GlobPattern),
}

/// Why [`PatternSpec::parse`] refuses a dynamic watch's path.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PatternError {
    /// A `**`: a glob matches within one segment.
    GlobstarUnsupported,
    /// `globset` refused a segment's glob.
    InvalidGlob { source: String, message: String },
    /// It does not begin at `/`.
    NonAbsolute,
    /// A `..` anywhere, or a `.` in the chain, which no listed entry is named.
    NonCanonical,
    /// An empty segment in the chain: a `//`, or a trailing `/`, from the first glob on.
    EmptySegment,
    /// It holds no glob character: a static path.
    NotDynamic,
}

impl fmt::Display for PatternError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::GlobstarUnsupported => f.write_str("`**` (recursive glob) is not supported"),
            Self::InvalidGlob { source, message } => {
                write!(f, "invalid glob segment `{source}`: {message}")
            }
            Self::NonAbsolute => f.write_str("pattern must be absolute (start with `/`)"),
            Self::NonCanonical => {
                f.write_str("`..` segments are not allowed, nor `.` segments after the first glob")
            }
            Self::EmptySegment => {
                f.write_str("empty path segment (consecutive `/` or trailing `/`)")
            }
            Self::NotDynamic => f.write_str(
                "pattern is pure-literal (no `*`, `?`, `[`, `{`); not a dynamic watch pattern",
            ),
        }
    }
}

impl std::error::Error for PatternError {}

/// A segment the chain compiles holds a glob character, so it is never empty, `.` or `..`, and holds
/// no `/`: no pattern meets [`GlobError::Unreachable`], which folds into
/// [`PatternError::InvalidGlob`] beside what `globset` refuses.
impl From<GlobError> for PatternError {
    fn from(error: GlobError) -> Self {
        match error {
            GlobError::Invalid { source, message } => Self::InvalidGlob { source, message },
            GlobError::Unreachable { source, reason } => {
                Self::InvalidGlob { source, message: reason }
            }
        }
    }
}

/// The prefix's refusals, each the pattern's of the same name.
impl From<AttachPathError> for PatternError {
    fn from(error: AttachPathError) -> Self {
        match error {
            AttachPathError::NonAbsolute => Self::NonAbsolute,
            AttachPathError::NonCanonical => Self::NonCanonical,
        }
    }
}

impl PatternSpec {
    /// Whether `source` is a pattern: whether it holds a glob character.
    #[must_use]
    pub fn is_dynamic(source: &str) -> bool {
        source.contains(GLOB_CHARACTERS)
    }

    /// `source` parted where the segment holding its first glob character begins: the prefix before
    /// it, read as a static path is, and the chain from it on.
    pub fn parse(source: &str) -> Result<Self, PatternError> {
        let first_glob = source.find(GLOB_CHARACTERS).ok_or(PatternError::NotDynamic)?;
        // With no `/` before the first glob the prefix is empty, and so not absolute.
        let (prefix, chain) =
            source.split_at(source[..first_glob].rfind('/').map_or(0, |slash| slash + 1));
        Ok(Self { prefix: AttachPath::parse(prefix)?, chain: Arc::new(MatchChain::parse(chain)?) })
    }
}

impl MatchChain {
    /// The chain `source` spells, a component a segment: a glob where the segment holds a glob
    /// character, a name where it holds none. A segment no listed entry is named is refused where
    /// it is written.
    fn parse(source: &str) -> Result<Self, PatternError> {
        let components = source
            .split('/')
            .map(|segment| match segment {
                "" => Err(PatternError::EmptySegment),
                "." | ".." => Err(PatternError::NonCanonical),
                _ if segment.contains("**") => Err(PatternError::GlobstarUnsupported),
                _ if segment.contains(GLOB_CHARACTERS) => {
                    Ok(PatternComponent::Glob(GlobPattern::compile(segment)?))
                }
                _ => Ok(PatternComponent::Literal(segment.into())),
            })
            .collect::<Result<_, PatternError>>()?;
        Ok(Self { source: source.into(), components })
    }

    /// The components as written, a `/` between them.
    #[must_use]
    pub fn source(&self) -> &str {
        &self.source
    }

    /// How many levels below the anchor a match ends: the chain's length.
    #[must_use]
    pub fn terminus_depth(&self) -> u32 {
        u32::try_from(self.components.len()).unwrap_or(u32::MAX)
    }

    /// Whether `segment`, the name of an entry `depth` levels below the anchor, matches the chain's
    /// component at that level: none does at the anchor's depth `0` or past the terminus.
    ///
    /// A name compares by its bytes, a `\` among them never an escape; a glob runs its matcher.
    #[must_use]
    pub fn matches_at(&self, depth: u32, segment: &str) -> bool {
        match depth.checked_sub(1).and_then(|level| self.components.get(level as usize)) {
            Some(PatternComponent::Literal(name)) => name.as_str() == segment,
            Some(PatternComponent::Glob(glob)) => glob.matches_path(Path::new(segment)),
            None => false,
        }
    }
}

impl PartialEq for MatchChain {
    fn eq(&self, other: &Self) -> bool {
        self.source == other.source
    }
}

impl Eq for MatchChain {}

impl fmt::Debug for MatchChain {
    /// The chain as written: a derive prints each glob's compiled matcher.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("MatchChain").field(&self.source).finish()
    }
}

#[cfg(test)]
mod tests {
    use super::{PatternComponent, PatternError, PatternSpec};

    /// `is_dynamic` flips `true` for each of the four glob characters and stays `false` for plain
    /// absolute paths.
    #[test]
    fn is_dynamic_flips_on_each_glob_character() {
        assert!(PatternSpec::is_dynamic("/srv/*/data"));
        assert!(PatternSpec::is_dynamic("/srv/?/data"));
        assert!(PatternSpec::is_dynamic("/srv/[a-z]/data"));
        assert!(PatternSpec::is_dynamic("/srv/{a,b}/data"));
    }

    #[test]
    fn is_dynamic_false_for_pure_literal_paths() {
        assert!(!PatternSpec::is_dynamic("/var/log/myapp"));
        assert!(!PatternSpec::is_dynamic("/"));
        assert!(!PatternSpec::is_dynamic(""));
    }

    /// The prefix is the segments before the first glob; the chain is each segment from there on, a
    /// glob where it holds a glob character and a name where it holds none.
    #[test]
    fn parse_mixed_pattern_decomposes_components() {
        let pattern = PatternSpec::parse("/srv/staging/*/data/*/log").expect("valid pattern");
        assert_eq!(pattern.prefix.as_str(), "/srv/staging");
        assert_eq!(pattern.chain.source(), "*/data/*/log");
        assert!(matches!(
            &*pattern.chain.components,
            [
                PatternComponent::Glob(_),
                PatternComponent::Literal(data),
                PatternComponent::Glob(_),
                PatternComponent::Literal(log),
            ] if data == "data" && log == "log",
        ));
    }

    /// Without a `/` before its first glob a pattern is not absolute, whatever precedes the glob.
    #[test]
    fn parse_rejects_non_absolute() {
        assert_eq!(PatternSpec::parse("var/log/*"), Err(PatternError::NonAbsolute));
        assert_eq!(PatternSpec::parse("*.log"), Err(PatternError::NonAbsolute));
    }

    #[test]
    fn parse_rejects_globstar() {
        assert_eq!(PatternSpec::parse("/var/log/**/x"), Err(PatternError::GlobstarUnsupported));
    }

    /// The prefix is read as a static path is: a `//` and a `.` before the first glob are dropped.
    #[test]
    fn parse_reads_the_prefix_as_a_static_path() {
        let pattern = PatternSpec::parse("//var/./log/*").expect("valid pattern");
        assert_eq!(pattern.prefix.as_str(), "/var/log");
        assert_eq!(pattern.chain.source(), "*");
    }

    #[test]
    fn parse_rejects_trailing_slash_as_empty_segment() {
        assert_eq!(PatternSpec::parse("/var/log/*/"), Err(PatternError::EmptySegment));
    }

    /// From the first glob on, a `.` is refused: no listed entry is named `.`.
    #[test]
    fn parse_rejects_dot_segment_in_the_chain() {
        assert_eq!(PatternSpec::parse("/var/log/*/./x"), Err(PatternError::NonCanonical));
    }

    #[test]
    fn parse_rejects_dotdot_segment() {
        assert_eq!(PatternSpec::parse("/var/../log/*"), Err(PatternError::NonCanonical));
    }

    /// A colon is a byte of a name, before the first glob and after it.
    #[test]
    fn a_colon_is_a_byte_of_a_name() {
        let pattern = PatternSpec::parse("/logs-10:30/*:log").expect("valid pattern");
        assert_eq!(pattern.prefix.as_str(), "/logs-10:30");
        assert!(pattern.chain.matches_at(1, "app:log"));
    }

    #[test]
    fn parse_rejects_invalid_glob_segment() {
        // Unbalanced `[` triggers globset's parse error.
        assert!(matches!(
            PatternSpec::parse("/var/log/[unbalanced"),
            Err(PatternError::InvalidGlob { .. }),
        ));
    }

    /// `/*` is the FS-root pattern: its prefix is `/`, and its chain one glob.
    #[test]
    fn parse_accepts_root_glob_pattern() {
        let pattern = PatternSpec::parse("/*").expect("valid pattern");
        assert_eq!(pattern.prefix.as_str(), "/");
        assert!(matches!(*pattern.chain.components, [PatternComponent::Glob(_)]));
    }

    /// A pattern is its prefix and its chain: two parses of one path are equal, and two paths that
    /// part in either are not.
    #[test]
    fn a_pattern_is_its_prefix_and_its_chain() {
        let parse = |source| PatternSpec::parse(source).expect("valid pattern");
        assert_eq!(parse("/srv/*/data"), parse("/srv/*/data"));
        assert_ne!(parse("/srv/*/data"), parse("/srv/*/log"));
        assert_ne!(parse("/srv/*/data"), parse("/var/*/data"));
    }

    /// A source with no glob character is a static path, the empty one among them.
    #[test]
    fn parse_returns_not_dynamic_err() {
        assert_eq!(PatternSpec::parse("/var/log/myapp"), Err(PatternError::NotDynamic));
        assert_eq!(PatternSpec::parse(""), Err(PatternError::NotDynamic));
    }

    /// A match ends as many levels below the anchor as the chain has components, pinned across the
    /// three shapes of a chain: names between globs, one glob at the root, consecutive globs.
    #[test]
    fn terminus_depth_measures_the_chain() {
        let depth =
            |source| PatternSpec::parse(source).expect("valid pattern").chain.terminus_depth();
        assert_eq!(depth("/srv/staging/*/data/*/log"), 4);
        assert_eq!(depth("/*"), 1);
        assert_eq!(depth("/data/*/*/log"), 3);
    }

    /// The `Literal` arm of `matches_at` is byte-equality, not glob matching. `\` is glob-special
    /// but no glob character, so `a\b` stays a `Literal` component; a glob-interpreting arm would
    /// escape it to match `ab`. Case and prefix mismatches pin plain equality.
    #[test]
    fn matches_at_literal_is_byte_equality_not_glob() {
        let chain = PatternSpec::parse(r"/srv/*/a\b").expect("valid pattern").chain;
        // Depth 2 is the literal `a\b` component.
        assert!(chain.matches_at(2, r"a\b"));
        assert!(!chain.matches_at(2, "ab"), r"`\` must stay a literal byte, never a glob escape");
        let plain = PatternSpec::parse("/srv/*/data").expect("valid pattern").chain;
        assert!(plain.matches_at(2, "data"));
        assert!(!plain.matches_at(2, "Data"));
        assert!(!plain.matches_at(2, "dat"));
        assert!(!plain.matches_at(2, "database"));
    }

    /// The `Glob` arm runs the compiled matcher against the bare segment — one pin per glob character
    /// (`*`, `?`, `[a-z]`, `{a,b}`; the brace alternation stays one component).
    #[test]
    fn matches_at_glob_matches_per_glob_character() {
        let chain = |source| PatternSpec::parse(source).expect("valid pattern").chain;

        let star = chain("/srv/app*");
        assert!(star.matches_at(1, "app1"));
        assert!(!star.matches_at(1, "web1"));

        let question = chain("/srv/app?");
        assert!(question.matches_at(1, "app1"));
        assert!(!question.matches_at(1, "app12"));

        let class = chain("/srv/vol[a-z]");
        assert!(class.matches_at(1, "vola"));
        assert!(!class.matches_at(1, "vol1"));

        let brace = chain("/srv/{app,web}");
        assert!(brace.matches_at(1, "app"));
        assert!(brace.matches_at(1, "web"));
        assert!(!brace.matches_at(1, "db"));
    }

    /// `matches_at` is total over depth: `0` (the anchor — not a chain position) and anything beyond
    /// the terminus return `false` rather than panicking on index arithmetic.
    #[test]
    fn matches_at_out_of_range_depths_are_false() {
        let chain = PatternSpec::parse("/srv/*/log").expect("valid pattern").chain;
        assert_eq!(chain.terminus_depth(), 2);
        assert!(!chain.matches_at(0, "srv"));
        assert!(!chain.matches_at(3, "log"));
        assert!(!chain.matches_at(u32::MAX, "log"));
    }

    /// `Display` produces human-readable, operator-friendly messages. The config validator routes
    /// parse errors through `IssueKind:: InvalidPattern`; the rendered detail surfaces these strings,
    /// so a regression in wording would silently degrade error UX.
    #[test]
    fn pattern_error_display_is_human_readable() {
        for (error, needle) in [
            (PatternError::GlobstarUnsupported, "recursive glob"),
            (PatternError::NonAbsolute, "absolute"),
            (PatternError::NonCanonical, "`.` segments after the first glob"),
            (PatternError::EmptySegment, "empty path segment"),
            (PatternError::NotDynamic, "pure-literal"),
        ] {
            let message = error.to_string();
            assert!(
                message.contains(needle),
                "expected `{needle}` in display of {error:?}, got `{message}`"
            );
        }
        let invalid = PatternError::InvalidGlob {
            source: "[bad".to_owned(),
            message: "unbalanced `[`".to_owned(),
        };
        let message = invalid.to_string();
        assert!(message.contains("[bad"), "got `{message}`");
        assert!(message.contains("unbalanced"), "got `{message}`");
    }
}
