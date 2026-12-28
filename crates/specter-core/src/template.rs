//! An argument of an `exec` as the file writes it, and its grammar: each `${specter.<name>}`,
//! `${env.<NAME>}` and `$$` of its text read into a part, every other `$` left as it is written,
//! and each refusal in words.

use compact_str::CompactString;
use smallvec::{SmallVec, smallvec};
use std::fmt;

/// Namespace prefix that opens the Specter placeholder grammar. Anything not matching this exact
/// byte sequence (including the trailing dot) falls through as a literal `$`.
const NAMESPACE_SPECTER: &str = "${specter.";

/// Namespace prefix for the operator-env placeholder grammar (`${env.NAME}` /
/// `${env.NAME:-default}`). Resolved against the actuator's `EnvSnapshot` at spawn time; the lexer's
/// job is to distinguish a well-formed env reference from arbitrary `$`-bearing shell syntax.
const NAMESPACE_ENV: &str = "${env.";

/// `:-` is the boundary between an `${env.NAME}` and an optional literal default. Mirrors POSIX shell
/// `${VAR:-default}` for operator familiarity. The default is a frozen literal — nested placeholders
/// are rejected at the lexer (no `${env.HOME:-${env.USER}}`); operators wanting composition wrap
/// with shell.
const ENV_DEFAULT_SEPARATOR: &str = ":-";

/// One argument of an `exec`: its text, and the parts of it that the resolver renders into zero or
/// more argv strings.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ArgTemplate {
    source: CompactString,
    /// A function of `source`: [`Self::parse`] is the one constructor.
    parts: SmallVec<[ArgPart; 2]>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ArgPart {
    Literal(CompactString),
    Placeholder(Placeholder),
    /// `${env.<NAME>}` or `${env.<NAME>:-default}`. The default is a frozen literal — nested
    /// placeholders are rejected at the lexer. Strict resolution: `default = None` AND env unset ⇒
    /// `EffectOutcome::Failed`.
    EnvVar {
        name: CompactString,
        default: Option<CompactString>,
    },
}

impl ArgPart {
    /// True iff this part is a multi-value [`Placeholder`]. Thin delegator over
    /// [`Placeholder::is_multivalue`] for ergonomic `iter().any(ArgPart::is_multivalue)` use at call
    /// sites that need to inspect mixed `Literal` / `Placeholder` parts. `EnvVar` is single-value
    /// by construction.
    #[must_use]
    pub const fn is_multivalue(&self) -> bool {
        match self {
            Self::Placeholder(p) => p.is_multivalue(),
            Self::Literal(_) | Self::EnvVar { .. } => false,
        }
    }

    /// True iff this part is a diff-derived [`Placeholder`]. See [`Placeholder::is_diff_derived`]
    /// for the precise predicate. `EnvVar` reads the actuator's captured environment snapshot, never
    /// the burst's `Diff`, so it never flips this predicate.
    #[must_use]
    pub const fn is_diff_derived(&self) -> bool {
        match self {
            Self::Placeholder(p) => p.is_diff_derived(),
            Self::Literal(_) | Self::EnvVar { .. } => false,
        }
    }
}

/// What a `${specter.<name>}` stands for.
///
/// Single-value variants (`Path`, `Relative`, `Anchor`, `Watch`, `Parent`, `Time`) render to one
/// argv slot; multi-value ones ([`Self::is_multivalue`]) drop the surrounding argv slot when their
/// source list is empty.
///
/// `Parent` semantics for the corner cases:
///
/// | Scope    | Anchor    | File       | `target_path`     | `Parent`          |
/// |----------|-----------|------------|-------------------|-------------------|
/// | PerFile  | `/anchor` | `foo.rs`   | `/anchor/foo.rs`  | `/anchor`         |
/// | PerFile  | `/anchor` | `src/lib`  | `/anchor/src/lib` | `/anchor/src`     |
/// | PerFile  | `/`       | `foo.rs`   | `/foo.rs`         | `/` (NOT empty)   |
/// | Subtree  | `/anchor` | (n/a)      | `/anchor`         | `/`               |
/// | Subtree  | `/`       | (n/a)      | `/`               | `""` (only case)  |
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum Placeholder {
    Path,
    Relative,
    Anchor,
    Watch,
    Parent,
    /// RFC 3339 UTC second-precision (`2026-05-10T12:34:56Z`). Sampled at spawn-time, not at engine
    /// emit time — operators reading `$SPECTER_TIME` see the wall-clock instant immediately before
    /// the kernel runs the user's command.
    Time,
    Created,
    Deleted,
    Modified,
    RenamedFrom,
    RenamedTo,
    /// One argv slot per pattern of the Effect's `exclude`.
    Excluded,
}

impl Placeholder {
    /// True for any placeholder that can expand to >1 argv slot: `Created`, `Deleted`, `Modified`,
    /// `RenamedFrom`, `RenamedTo`, `Excluded`. Drives the resolver's prefix-accumulator branching.
    #[must_use]
    pub const fn is_multivalue(self) -> bool {
        matches!(
            self,
            Self::Created
                | Self::Deleted
                | Self::Modified
                | Self::RenamedFrom
                | Self::RenamedTo
                | Self::Excluded
        )
    }

    /// True for the multi-value placeholders the burst's `Diff` fills. `Excluded` is multi-value
    /// but reads the Effect's `exclude`, NOT a `Diff`: it is kept out of this predicate so
    /// [`crate::SpawnSpec::needs_diff`] does not ratchet on it.
    ///
    /// Invariant: `is_diff_derived ⇒ is_multivalue`. The converse does not hold (`Excluded` breaks
    /// it).
    #[must_use]
    pub const fn is_diff_derived(self) -> bool {
        matches!(
            self,
            Self::Created | Self::Deleted | Self::Modified | Self::RenamedFrom | Self::RenamedTo
        )
    }
}

/// Failures the lexer can surface from inside a recognised namespace placeholder.
///
/// Outside the recognised namespaces (`${specter.<name>}`, `${env.<name>}`), the lexer never errors
/// — any other `$`-bearing byte sequence passes through verbatim, freeing operators to write
/// arbitrary shell / awk / perl `$` syntax in argv slots without a Specter typo tax.
#[derive(Debug, Clone, Eq, PartialEq)]
pub enum TemplateError {
    /// `${specter.<name>}` where `<name>` is not in the placeholder catalog. Catches mistypes
    /// (`${specter.ptah}`) and members of the catalog that aren't yet implemented.
    UnknownPlaceholder { name: String },
    /// A recognised namespace opener (`${specter.…}` or `${env.…}`) reached end-of-string without a
    /// closing `}`. `partial` is the substring from the opening `${` to end-of-input.
    UnterminatedPlaceholder { partial: String },
    /// `${specter.}` or `${env.}` — the namespace was opened but no name follows. The empty-name
    /// policy is shared across namespaces.
    EmptyPlaceholderName,
    /// `${specter.<name>}` where `<name>` contains a character outside `[a-z0-9_]`. The first
    /// offending character is reported.
    InvalidPlaceholderChar { name: String, character: char },
    /// `${env.<NAME>}` where `<NAME>` is not a well-formed env-var identifier
    /// (`[A-Za-z_][A-Za-z0-9_]*`). The first offending character is reported.
    InvalidEnvName { name: String, character: char },
    /// `${env.<NAME>:-<default>}` whose default contains a reserved single character (`$`, `{`) or
    /// any ASCII / Unicode control character (`is_control()`). Nested substitution inside defaults
    /// isn't supported — the default is a literal byte sequence up to the first closing `}`.
    /// Operators wanting composition wrap with shell. Control chars are rejected so an unintended
    /// newline or tab in a default doesn't silently make it into argv.
    InvalidEnvDefault { default: String, character: char },
    /// `${env.<NAME>:-<default>}` whose default contains the literal `:-` separator substring. The
    /// separator is reserved for the name/default split itself; allowing it inside defaults would
    /// invite ambiguity (`${env.X:-a:-b}` could read as name=X / default=`a:-b` or name=X /
    /// default=`a` / trailing), so the case is rejected outright. Operators wanting `:-` literal
    /// wrap with shell.
    EnvDefaultContainsSeparator { default: String },
}

impl fmt::Display for TemplateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownPlaceholder { name } => {
                write!(f, "unknown placeholder `${{specter.{name}}}`")
            }
            Self::UnterminatedPlaceholder { partial } => {
                write!(f, "unterminated placeholder `{partial}` (missing `}}`)")
            }
            Self::EmptyPlaceholderName => f.write_str(
                "empty placeholder name (expected `${specter.<name>}` or `${env.<name>}`)",
            ),
            Self::InvalidPlaceholderChar { name, character } => {
                write!(
                    f,
                    "invalid character `{character}` in placeholder name `{name}` \
                     (expected `[a-z0-9_]`)",
                )
            }
            Self::InvalidEnvName { name, character } => {
                write!(
                    f,
                    "invalid character `{character}` in `${{env.{name}}}` \
                     (expected `[A-Za-z_][A-Za-z0-9_]*`)",
                )
            }
            Self::InvalidEnvDefault { default, character } => {
                // Render both the offending char and the surrounding default via `escape_default`
                // so control chars (e.g., `\n`, `\t`, DEL) appear as readable escapes rather than
                // literal bytes that would wreck the log line. Printable chars like `$` / `{` pass
                // through unchanged.
                let escaped_character: String = character.escape_default().collect();
                let escaped_default: String = default.escape_default().collect();
                write!(
                    f,
                    "invalid character `{escaped_character}` in `${{env.<NAME>:-<default>}}` \
                     literal `{escaped_default}` (defaults are literal-only; `$`, `{{`, and \
                     control characters are reserved)",
                )
            }
            Self::EnvDefaultContainsSeparator { default } => {
                let escaped_default: String = default.escape_default().collect();
                write!(
                    f,
                    "default `{escaped_default}` contains reserved separator `:-` \
                     in `${{env.<NAME>:-<default>}}` (defaults containing `:-` are \
                     unrepresentable; wrap with shell for composition)",
                )
            }
        }
    }
}

impl std::error::Error for TemplateError {}

impl ArgTemplate {
    /// `source` read as an argument of an `exec`, or why it is none.
    ///
    /// Recognises three `$`-prefix patterns; everything else passes through as a literal:
    ///
    /// - `${specter.<name>}` — the Specter placeholder namespace. `<name>` must be a non-empty
    ///   `[a-z0-9_]` sequence and must match a catalog entry (`path`, `relative`, `anchor`, `watch`,
    ///   `parent`, `time`, `created`, `deleted`, `modified`, `renamed_from`, `renamed_to`,
    ///   `excluded`); anything else inside the namespace returns an error.
    /// - `${env.<NAME>}` or `${env.<NAME>:-<default>}` — operator-env reference resolved at spawn
    ///   time against the actuator's captured `EnvSnapshot`. `<NAME>` must be a
    ///   `[A-Za-z_][A-Za-z0-9_]*` identifier. Strict by default: missing env var with no default ⇒
    ///   the plan fails (`EffectOutcome::Failed`). Explicit lenient opt-in via `${env.HOME:-}` (empty
    ///   default) or `${env.HOME:-/tmp}`.
    /// - `$$` — a literal `$`: `$${specter.path}` is the text `${specter.path}`, and a shell's own
    ///   `$$`, its process's number, is written `$$$$`.
    ///
    /// Every other `$`-bearing sequence is a literal: `$HOME`, `$path`, `$5`, `${VAR}`, `${specter}`
    /// (no dot), `${SPECTER.path}` (uppercase), `${capture.foo}` (unrecognised namespace) all pass
    /// through verbatim. The strict typo guard fires only inside the recognised namespaces; the shell
    /// can expand the rest as it likes.
    pub fn parse(source: &str) -> Result<Self, TemplateError> {
        let mut parts: SmallVec<[ArgPart; 2]> = smallvec![];
        let mut buf = CompactString::new("");
        let bytes = source.as_bytes();
        let mut index = 0;
        while index < bytes.len() {
            // Fast-forward to the next `$`. Bytes are pure ASCII for `$` and `{`, so byte-level
            // scanning is correct without char boundary checks; non-ASCII content lives in `buf` as
            // bytes which re-assemble into valid UTF-8 because we never split a code point.
            if bytes[index] != b'$' {
                // Push as a single char to preserve UTF-8 boundaries.
                let character_start = index;
                let character_end = next_char_boundary(source, index);
                buf.push_str(&source[character_start..character_end]);
                index = character_end;
                continue;
            }

            // `$$` — escape to literal `$`.
            if matches!(bytes.get(index + 1), Some(&b'$')) {
                buf.push('$');
                index += 2;
                continue;
            }

            // Recognised namespace opener?
            if let Some((kind, body_start)) = try_open_namespace(source, index) {
                let Some(body_len) = source[body_start..].find('}') else {
                    return Err(TemplateError::UnterminatedPlaceholder {
                        partial: source[index..].to_owned(),
                    });
                };
                let body = &source[body_start..body_start + body_len];
                let part = dispatch_namespace(kind, body)?;
                flush_literal(&mut parts, &mut buf);
                parts.push(part);
                index = body_start + body_len + 1;
                continue;
            }

            // Lone `$` — literal pass-through.
            buf.push('$');
            index += 1;
        }

        if !buf.is_empty() || parts.is_empty() {
            parts.push(ArgPart::Literal(buf));
        }
        Ok(Self { source: source.into(), parts })
    }

    /// The argument as the file writes it.
    #[must_use]
    pub fn source(&self) -> &str {
        &self.source
    }

    #[must_use]
    pub fn parts(&self) -> &[ArgPart] {
        &self.parts
    }
}

/// Tag identifying which namespace [`ArgTemplate::parse`] just opened. The match is exhaustive across
/// the recognised set; unknown openers (e.g. `${capture.…}`, `${SCOPE.…}`) fall through to literal
/// pass-through before this enum is ever consulted.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum NamespaceKind {
    Specter,
    Env,
}

/// Look for a recognised namespace opener at byte offset `index`. Returns `(kind, body_start)` where
/// `body_start` is the byte index of the first character after the namespace dot (the start of
/// `<name>`).
fn try_open_namespace(source: &str, index: usize) -> Option<(NamespaceKind, usize)> {
    if source[index..].starts_with(NAMESPACE_SPECTER) {
        Some((NamespaceKind::Specter, index + NAMESPACE_SPECTER.len()))
    } else if source[index..].starts_with(NAMESPACE_ENV) {
        Some((NamespaceKind::Env, index + NAMESPACE_ENV.len()))
    } else {
        None
    }
}

/// Parse the body of an opened namespace (everything between the namespace dot and the closing `}`)
/// into an [`ArgPart`].
fn dispatch_namespace(kind: NamespaceKind, body: &str) -> Result<ArgPart, TemplateError> {
    match kind {
        NamespaceKind::Specter => parse_specter_name(body).map(ArgPart::Placeholder),
        NamespaceKind::Env => parse_env_body(body),
    }
}

/// Validate `name` against the Specter namespace grammar and resolve it to a catalog [`Placeholder`].
///
/// `[a-z0-9_]+` and a catalog entry. Any deviation surfaces a typed error so the validator can render
/// a useful operator-facing message.
fn parse_specter_name(name: &str) -> Result<Placeholder, TemplateError> {
    if name.is_empty() {
        return Err(TemplateError::EmptyPlaceholderName);
    }
    if let Some(character) = name.chars().find(|c| !matches!(c, 'a'..='z' | '0'..='9' | '_')) {
        return Err(TemplateError::InvalidPlaceholderChar { name: name.to_owned(), character });
    }
    find_placeholder(name)
        .ok_or_else(|| TemplateError::UnknownPlaceholder { name: name.to_owned() })
}

/// Parse an `${env.…}` body: split on `:-` to separate `<NAME>` from an optional literal default,
/// validate each side, and produce [`ArgPart::EnvVar`].
///
/// `:-` is recognised on its first occurrence and consumed as the name/default split. A default body
/// containing a second `:-` is rejected by [`validate_env_default`] as
/// [`TemplateError::EnvDefaultContainsSeparator`] — defaults are representable as a literal byte
/// sequence with `:-` reserved. `}` cannot appear inside a default because the closing brace
/// terminates the placeholder before this function ever sees it; a default that wants `}` is
/// unrepresentable.
fn parse_env_body(body: &str) -> Result<ArgPart, TemplateError> {
    let (name, default) = match body.find(ENV_DEFAULT_SEPARATOR) {
        Some(index) => (&body[..index], Some(&body[index + ENV_DEFAULT_SEPARATOR.len()..])),
        None => (body, None),
    };
    validate_env_name(name)?;
    default.map_or(Ok(()), validate_env_default)?;
    Ok(ArgPart::EnvVar { name: name.into(), default: default.map(CompactString::from) })
}

/// `[A-Za-z_][A-Za-z0-9_]*` — POSIX env-var identifier grammar.
fn validate_env_name(name: &str) -> Result<(), TemplateError> {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return Err(TemplateError::EmptyPlaceholderName);
    };
    if !matches!(first, 'A'..='Z' | 'a'..='z' | '_') {
        return Err(TemplateError::InvalidEnvName { name: name.to_owned(), character: first });
    }
    if let Some(character) = chars.find(|c| !matches!(c, 'A'..='Z' | 'a'..='z' | '0'..='9' | '_')) {
        return Err(TemplateError::InvalidEnvName { name: name.to_owned(), character });
    }
    Ok(())
}

/// Defaults are literal-only. Three reject classes:
///
/// 1. The literal `:-` separator substring. The first `:-` is already consumed by `parse_env_body`
///    as the name/default split. A second occurrence anywhere in the default body would invite the
///    ambiguity "is that part of the default or did the operator mean to split again?", so we reject
///    outright. `${env.X:-a:-b}` ⇒ [`TemplateError::EnvDefaultContainsSeparator`].
/// 2. `$` and `{`. Both hint at nested substitution / a stray opener — feedback to the operator that
///    defaults are literal-only.
/// 3. Any control character (`is_control()`). An unintended `\n` or `\t` would silently make it into
///    argv and (worse) into log lines if the default ever appears in a diagnostic; rendering as a
///    Rust-source escape (via Display's `escape_default`) keeps the operator-facing error readable.
///
/// The closing `}` cannot appear inside the default because the placeholder lexer terminates on the
/// first one — this branch never sees it.
fn validate_env_default(default: &str) -> Result<(), TemplateError> {
    if default.contains(ENV_DEFAULT_SEPARATOR) {
        return Err(TemplateError::EnvDefaultContainsSeparator { default: default.to_owned() });
    }
    if let Some(character) = default.chars().find(|c| matches!(c, '$' | '{') || c.is_control()) {
        return Err(TemplateError::InvalidEnvDefault { default: default.to_owned(), character });
    }
    Ok(())
}

/// Resolve a syntactically valid lowercase name to a [`Placeholder`]. `None` means the name is
/// well-formed but not in the catalog — surfaced as [`TemplateError::UnknownPlaceholder`] by the
/// caller.
const fn find_placeholder(name: &str) -> Option<Placeholder> {
    // `match` over `&str` lets the catalog stay one source of truth; the compiler folds it to a
    // hash-free dispatch.
    Some(match name.as_bytes() {
        b"path" => Placeholder::Path,
        b"relative" => Placeholder::Relative,
        b"anchor" => Placeholder::Anchor,
        b"watch" => Placeholder::Watch,
        b"parent" => Placeholder::Parent,
        b"time" => Placeholder::Time,
        b"created" => Placeholder::Created,
        b"deleted" => Placeholder::Deleted,
        b"modified" => Placeholder::Modified,
        b"renamed_from" => Placeholder::RenamedFrom,
        b"renamed_to" => Placeholder::RenamedTo,
        b"excluded" => Placeholder::Excluded,
        _ => return None,
    })
}

/// Flush the in-flight literal buffer as one [`ArgPart::Literal`] when non-empty. Adjacent literals
/// always coalesce because every literal byte goes into the same `buf` and we only flush at
/// placeholder boundaries / end-of-input.
fn flush_literal(parts: &mut SmallVec<[ArgPart; 2]>, buf: &mut CompactString) {
    if !buf.is_empty() {
        parts.push(ArgPart::Literal(std::mem::take(buf)));
    }
}

/// Return the byte index just past the UTF-8 character starting at `index`. `source.is_char_boundary`
/// is the canonical Rust API; we trust the input `source` is valid UTF-8 (it came from a `&str`) so
/// a forward scan over continuation bytes is sufficient.
const fn next_char_boundary(source: &str, index: usize) -> usize {
    let bytes = source.as_bytes();
    let mut boundary = index + 1;
    while boundary < bytes.len() && (bytes[boundary] & 0b1100_0000) == 0b1000_0000 {
        boundary += 1;
    }
    boundary
}

#[cfg(test)]
mod tests {
    use super::{ArgPart, ArgTemplate, Placeholder, TemplateError};
    use compact_str::CompactString;
    use proptest::prelude::*;

    fn literal(text: &str) -> ArgPart {
        ArgPart::Literal(text.into())
    }

    fn placeholder(placeholder: Placeholder) -> ArgPart {
        ArgPart::Placeholder(placeholder)
    }

    /// The parts `source` is read into.
    fn parts(source: &str) -> Vec<ArgPart> {
        ArgTemplate::parse(source).unwrap().parts().to_vec()
    }

    // === Catalog membership ===

    #[test]
    fn each_catalog_placeholder_alone() {
        for (input, expected) in [
            ("${specter.path}", Placeholder::Path),
            ("${specter.relative}", Placeholder::Relative),
            ("${specter.anchor}", Placeholder::Anchor),
            ("${specter.watch}", Placeholder::Watch),
            ("${specter.parent}", Placeholder::Parent),
            ("${specter.time}", Placeholder::Time),
            ("${specter.created}", Placeholder::Created),
            ("${specter.deleted}", Placeholder::Deleted),
            ("${specter.modified}", Placeholder::Modified),
            ("${specter.renamed_from}", Placeholder::RenamedFrom),
            ("${specter.renamed_to}", Placeholder::RenamedTo),
            ("${specter.excluded}", Placeholder::Excluded),
        ] {
            assert_eq!(parts(input), vec![placeholder(expected)], "input {input}");
        }
    }

    #[test]
    fn unknown_placeholder_inside_namespace() {
        let error = ArgTemplate::parse("${specter.unknown}").unwrap_err();
        assert_eq!(error, TemplateError::UnknownPlaceholder { name: "unknown".to_owned() });
    }

    // === Literal pass-through (the strict break) ===

    #[test]
    fn pure_literal_input() {
        assert_eq!(parts("hello"), vec![literal("hello")]);
    }

    #[test]
    fn empty_input_is_single_empty_literal() {
        assert_eq!(parts(""), vec![literal("")]);
    }

    #[test]
    fn bare_dollar_name_is_literal() {
        // Under the new grammar, `$<name>` is shell territory regardless of catalog membership. The
        // lexer never touches it.
        assert_eq!(parts("$path"), vec![literal("$path")]);
        assert_eq!(parts("$watch"), vec![literal("$watch")]);
        assert_eq!(parts("$created"), vec![literal("$created")]);
        assert_eq!(parts("$HOME"), vec![literal("$HOME")]);
        assert_eq!(parts("$Path"), vec![literal("$Path")]);
        assert_eq!(parts("$_x"), vec![literal("$_x")]);
        assert_eq!(parts("$5"), vec![literal("$5")]);
    }

    #[test]
    fn brace_var_outside_namespace_is_literal() {
        // `${VAR}`, `${HOME}` — shell-style braced expansion. The lexer doesn't open a namespace
        // here (the prefix is `${specter.`, requiring the lowercase `specter.` exactly), so the `$`
        // becomes a single literal char and `{HOME}` follows as plain bytes.
        assert_eq!(parts("${HOME}"), vec![literal("${HOME}")]);
        assert_eq!(parts("${VAR}"), vec![literal("${VAR}")]);
    }

    #[test]
    fn brace_namespace_no_dot_is_literal() {
        // `${specter}` (no dot) is NOT the namespace opener. The dot is load-bearing.
        assert_eq!(parts("${specter}"), vec![literal("${specter}")]);
    }

    #[test]
    fn uppercase_namespace_is_literal() {
        // `${SPECTER.path}` is uppercase; the namespace prefix is lowercase only. Falls through as
        // literal.
        assert_eq!(parts("${SPECTER.path}"), vec![literal("${SPECTER.path}")]);
    }

    #[test]
    fn space_after_dollar_is_literal() {
        // `$ {specter.path}` — must be `${` adjacent. The space breaks the prefix; lone `$` becomes
        // literal.
        assert_eq!(parts("$ {specter.path}"), vec![literal("$ {specter.path}")]);
    }

    // === Escape rules ===

    #[test]
    fn double_dollar_collapses_to_literal() {
        assert_eq!(parts("$$"), vec![literal("$")]);
        assert_eq!(parts("$$$$"), vec![literal("$$")]);
    }

    #[test]
    fn double_dollar_then_namespace_escapes_namespace() {
        // `$${specter.path}` — `$$` consumes the leading `$`, leaving a literal `$` followed by
        // `{specter.path}` plain bytes.
        assert_eq!(parts("$${specter.path}"), vec![literal("${specter.path}")]);
    }

    #[test]
    fn triple_dollar_then_namespace() {
        // `$$$` — `$$` collapses to literal `$`, then a lone `$` followed by `{specter.path}` opens
        // the namespace and resolves to a placeholder.
        assert_eq!(parts("$$${specter.path}"), vec![literal("$"), placeholder(Placeholder::Path)]);
    }

    // === Composition with literals and adjacent placeholders ===

    #[test]
    fn literal_prefix_then_placeholder() {
        assert_eq!(
            parts("--input=${specter.path}"),
            vec![literal("--input="), placeholder(Placeholder::Path)]
        );
    }

    #[test]
    fn placeholder_then_literal_suffix() {
        assert_eq!(
            parts("${specter.path}/foo"),
            vec![placeholder(Placeholder::Path), literal("/foo")]
        );
    }

    #[test]
    fn literal_around_placeholder_yields_three_parts() {
        // The adjacent-literal coalescing invariant: one literal before, one placeholder, one literal
        // after — exactly three parts.
        assert_eq!(
            parts("abc${specter.path}xyz"),
            vec![literal("abc"), placeholder(Placeholder::Path), literal("xyz")]
        );
    }

    #[test]
    fn adjacent_placeholders() {
        assert_eq!(
            parts("${specter.path}${specter.relative}"),
            vec![placeholder(Placeholder::Path), placeholder(Placeholder::Relative)]
        );
    }

    #[test]
    fn unicode_literal_preserved() {
        assert_eq!(
            parts("build-🚀-${specter.path}"),
            vec![literal("build-🚀-"), placeholder(Placeholder::Path)]
        );
    }

    #[test]
    fn bare_trailing_dollar_is_literal() {
        assert_eq!(parts("$"), vec![literal("$")]);
    }

    // === Errors inside the namespace ===

    #[test]
    fn unterminated_placeholder() {
        let error = ArgTemplate::parse("${specter.path").unwrap_err();
        assert_eq!(
            error,
            TemplateError::UnterminatedPlaceholder { partial: "${specter.path".to_owned() }
        );
    }

    #[test]
    fn empty_placeholder_name() {
        let error = ArgTemplate::parse("${specter.}").unwrap_err();
        assert_eq!(error, TemplateError::EmptyPlaceholderName);
    }

    #[test]
    fn invalid_placeholder_char_uppercase() {
        let error = ArgTemplate::parse("${specter.PATH}").unwrap_err();
        assert_eq!(
            error,
            TemplateError::InvalidPlaceholderChar { name: "PATH".to_owned(), character: 'P' }
        );
    }

    #[test]
    fn invalid_placeholder_char_dot() {
        // Dots inside the name are reserved — no nested namespace (`${specter.renamed.from}` is not
        // how `renamed_from` is spelled).
        let error = ArgTemplate::parse("${specter.renamed.from}").unwrap_err();
        assert_eq!(
            error,
            TemplateError::InvalidPlaceholderChar {
                name: "renamed.from".to_owned(),
                character: '.'
            }
        );
    }

    #[test]
    fn invalid_placeholder_char_dollar() {
        // Nested-dollar sentinel inside the name fails at the first `$`.
        let error = ArgTemplate::parse("${specter.${specter.foo}}").unwrap_err();
        assert_eq!(
            error,
            TemplateError::InvalidPlaceholderChar {
                name: "${specter.foo".to_owned(),
                character: '$'
            }
        );
    }

    // === Display rendering ===

    #[test]
    fn template_error_display_renders_specter_namespace() {
        assert_eq!(
            TemplateError::UnknownPlaceholder { name: "Foo".to_owned() }.to_string(),
            "unknown placeholder `${specter.Foo}`"
        );
        assert_eq!(
            TemplateError::EmptyPlaceholderName.to_string(),
            "empty placeholder name (expected `${specter.<name>}` or `${env.<name>}`)"
        );
        assert_eq!(
            TemplateError::InvalidEnvName { name: "1HOME".to_owned(), character: '1' }.to_string(),
            "invalid character `1` in `${env.1HOME}` (expected `[A-Za-z_][A-Za-z0-9_]*`)"
        );
    }

    // === `${env.<NAME>}` namespace ===

    fn env(name: &str, default: Option<&str>) -> ArgPart {
        ArgPart::EnvVar { name: name.into(), default: default.map(CompactString::from) }
    }

    #[test]
    fn env_var_simple_no_default() {
        assert_eq!(parts("${env.HOME}"), vec![env("HOME", None)]);
    }

    #[test]
    fn env_var_with_literal_default() {
        assert_eq!(parts("${env.HOME:-/tmp}"), vec![env("HOME", Some("/tmp"))]);
    }

    /// `${env.HOME:-}` — explicit lenient opt-in. The default is the empty string; resolver renders
    /// empty when HOME is unset rather than failing the plan.
    #[test]
    fn env_var_empty_default_is_explicit_lenient_opt_in() {
        assert_eq!(parts("${env.HOME:-}"), vec![env("HOME", Some(""))]);
    }

    #[test]
    fn env_var_underscore_name_allowed() {
        assert_eq!(parts("${env._PRIVATE_X}"), vec![env("_PRIVATE_X", None)]);
    }

    #[test]
    fn env_var_mixed_case_name_allowed() {
        // POSIX env-var grammar is case-sensitive and case-mixed; unlike `${specter.…}`
        // (lowercase-only), `${env.…}` accepts any well-formed identifier.
        assert_eq!(parts("${env.PathSeparator2}"), vec![env("PathSeparator2", None)]);
    }

    #[test]
    fn env_var_empty_name_is_empty_placeholder_name() {
        // `${env.}` shares the empty-name policy with `${specter.}`.
        let error = ArgTemplate::parse("${env.}").unwrap_err();
        assert_eq!(error, TemplateError::EmptyPlaceholderName);
    }

    /// `${env.}` with `:-default` — the name side is still empty, reported as the canonical
    /// empty-name error.
    #[test]
    fn env_var_empty_name_with_default_is_empty_placeholder_name() {
        let error = ArgTemplate::parse("${env.:-fallback}").unwrap_err();
        assert_eq!(error, TemplateError::EmptyPlaceholderName);
    }

    #[test]
    fn env_var_name_must_not_start_with_digit() {
        let error = ArgTemplate::parse("${env.1HOME}").unwrap_err();
        assert_eq!(
            error,
            TemplateError::InvalidEnvName { name: "1HOME".to_owned(), character: '1' }
        );
    }

    #[test]
    fn env_var_name_rejects_dash() {
        let error = ArgTemplate::parse("${env.MY-VAR}").unwrap_err();
        assert_eq!(
            error,
            TemplateError::InvalidEnvName { name: "MY-VAR".to_owned(), character: '-' }
        );
    }

    #[test]
    fn env_var_unterminated_is_unterminated_placeholder() {
        let error = ArgTemplate::parse("${env.HOME").unwrap_err();
        assert_eq!(
            error,
            TemplateError::UnterminatedPlaceholder { partial: "${env.HOME".to_owned() }
        );
    }

    #[test]
    fn env_var_default_rejects_nested_dollar() {
        // `${env.HOME:-${env.USER}}` — the default contains `$`, which we reject for unambiguity.
        // The closing `}` after `USER` terminates the outer placeholder, so the lexer sees `default =
        // "${env.USER"`.
        let error = ArgTemplate::parse("${env.HOME:-${env.USER}}").unwrap_err();
        assert_eq!(
            error,
            TemplateError::InvalidEnvDefault { default: "${env.USER".to_owned(), character: '$' }
        );
    }

    #[test]
    fn env_var_default_rejects_open_brace() {
        // Lone `{` is also reserved — even without a leading `$`, it's a signal that the operator
        // might be confused about the literal-only contract.
        let error = ArgTemplate::parse("${env.HOME:-{foo}").unwrap_err();
        assert_eq!(
            error,
            TemplateError::InvalidEnvDefault { default: "{foo".to_owned(), character: '{' }
        );
    }

    /// `${env.X:-a:-b}` — the first `:-` consumed as the name/default split leaves `default =
    /// "a:-b"`. A second `:-` inside the default body invites ambiguity ("was `b` meant as a trailing
    /// field?"), rejected outright by the strict grammar.
    #[test]
    fn env_var_default_rejects_separator_substring() {
        let error = ArgTemplate::parse("${env.X:-a:-b}").unwrap_err();
        assert_eq!(
            error,
            TemplateError::EnvDefaultContainsSeparator { default: "a:-b".to_owned() }
        );
    }

    /// Control characters in defaults would silently end up in argv and (worse) corrupt log lines
    /// if surfaced in diagnostics. The grammar rejects every `is_control()` char; newline and tab
    /// are the cases an operator is most likely to typo.
    #[test]
    fn env_var_default_rejects_control_chars() {
        for (input, expected_character) in [
            ("${env.X:-line\nbreak}", '\n'),
            ("${env.X:-col\tumn}", '\t'),
            ("${env.X:-\x00null}", '\0'),
        ] {
            let error = ArgTemplate::parse(input).unwrap_err();
            match error {
                TemplateError::InvalidEnvDefault { character, .. } => {
                    assert_eq!(
                        character, expected_character,
                        "input `{input}` should reject `{expected_character:?}`"
                    );
                }
                other => panic!("input `{input}`: expected InvalidEnvDefault, got {other:?}"),
            }
        }
    }

    /// Display rendering for control chars uses `escape_default` so the error message stays readable
    /// in a log stream. A literal newline in the message would otherwise wreck downstream
    /// line-oriented parsing.
    #[test]
    fn invalid_env_default_display_escapes_control_chars() {
        let message =
            TemplateError::InvalidEnvDefault { default: "x\ny".to_owned(), character: '\n' }
                .to_string();
        assert!(message.contains(r"\n"), "Display should escape `\\n` literally, got `{message}`");
        assert!(
            !message.contains('\n'),
            "Display message must not contain a raw newline, got `{message}`"
        );
    }

    #[test]
    fn env_var_default_allows_slash_dot_colon_etc() {
        // Common default-path/value shapes survive: `/tmp`, `.cache`, `0`, `127.0.0.1:8080`, and
        // unicode tokens.
        for (input, expected_default) in [
            ("${env.X:-/tmp}", "/tmp"),
            ("${env.X:-.cache}", ".cache"),
            ("${env.PORT:-0}", "0"),
            ("${env.ADDR:-127.0.0.1:8080}", "127.0.0.1:8080"),
            ("${env.LANG:-en_US.UTF-8}", "en_US.UTF-8"),
        ] {
            let parsed = ArgTemplate::parse(input).unwrap();
            let env_part = parsed.parts().iter().next().expect("at least one part");
            match env_part {
                ArgPart::EnvVar { default, .. } => {
                    assert_eq!(default.as_deref(), Some(expected_default), "input `{input}`");
                }
                other => panic!("input `{input}`: expected EnvVar, got {other:?}"),
            }
        }
    }

    /// Unknown namespaces (`${capture.foo}`, `${SCOPE.bar}`, anything the lexer doesn't recognise)
    /// pass through verbatim — the strict typo guard only fires inside known namespaces. Future
    /// additive namespaces land without breaking existing TOML.
    #[test]
    fn unknown_namespace_passes_through_as_literal() {
        for input in [
            "${capture.foo}",
            "${scope.bar}",
            "${ENV.HOME}", // uppercase namespace prefix → not recognised
            "${Specter.path}",
        ] {
            assert_eq!(
                parts(input),
                vec![literal(input)],
                "unknown namespace `{input}` must pass through"
            );
        }
    }

    #[test]
    fn mixed_specter_and_env_namespaces() {
        // Operator mixes both namespaces in one argv slot — each resolves independently into its
        // own ArgPart.
        assert_eq!(
            parts("${specter.path}-${env.USER:-anon}"),
            vec![placeholder(Placeholder::Path), literal("-"), env("USER", Some("anon")),]
        );
    }

    /// Two `${env.…}` placeholders adjacent — no separator, no confused parsing.
    #[test]
    fn adjacent_env_var_placeholders() {
        assert_eq!(parts("${env.A}${env.B}"), vec![env("A", None), env("B", None)]);
    }

    /// `$${env.HOME}` — the `$$` escape consumes the leading `$`, leaving a literal `$` followed by
    /// `{env.HOME}` as plain bytes. Matches the existing `$${specter.path}` escape contract.
    #[test]
    fn double_dollar_then_env_namespace_escapes_namespace() {
        assert_eq!(parts("$${env.HOME}"), vec![literal("${env.HOME}")]);
    }

    // === What a part stands for ===

    /// `ArgPart::EnvVar` never flips `is_diff_derived` — the resolver reads the actuator's captured
    /// snapshot, not the burst's diff — so an env-only argv needs no diff (`SpawnSpec::needs_diff`).
    #[test]
    fn env_var_arg_part_is_not_diff_derived() {
        let part = ArgPart::EnvVar { name: "HOME".into(), default: None };
        assert!(!part.is_diff_derived());
        assert!(!part.is_multivalue());
    }

    /// `Placeholder::is_multivalue` covers the five diff entries plus `Excluded`. Single-value
    /// variants stay outside the set.
    #[test]
    fn placeholder_is_multivalue_includes_excluded() {
        for placeholder in [
            Placeholder::Created,
            Placeholder::Deleted,
            Placeholder::Modified,
            Placeholder::RenamedFrom,
            Placeholder::RenamedTo,
            Placeholder::Excluded,
        ] {
            assert!(placeholder.is_multivalue(), "{placeholder:?}: must be multi-value");
        }
        for placeholder in [
            Placeholder::Path,
            Placeholder::Relative,
            Placeholder::Anchor,
            Placeholder::Watch,
            Placeholder::Parent,
            Placeholder::Time,
        ] {
            assert!(!placeholder.is_multivalue(), "{placeholder:?}: must not be multi-value");
        }
    }

    /// `Placeholder::is_diff_derived` covers only the five a `Diff` fills: `Excluded`, multi-value,
    /// reads the Effect's `exclude`, so a program that names it alone needs no diff.
    #[test]
    fn placeholder_is_diff_derived_excludes_excluded() {
        for placeholder in [
            Placeholder::Created,
            Placeholder::Deleted,
            Placeholder::Modified,
            Placeholder::RenamedFrom,
            Placeholder::RenamedTo,
        ] {
            assert!(placeholder.is_diff_derived(), "{placeholder:?}: must be diff-derived");
        }
        for placeholder in [
            Placeholder::Path,
            Placeholder::Relative,
            Placeholder::Anchor,
            Placeholder::Watch,
            Placeholder::Parent,
            Placeholder::Time,
            Placeholder::Excluded,
        ] {
            assert!(!placeholder.is_diff_derived(), "{placeholder:?}: must not be diff-derived");
        }
    }

    // === Property tests ===

    proptest! {
        /// Total: any UTF-8 input parses without panic, and what is read gives its text back.
        #[test]
        fn prop_parser_is_total(input in "[\\PC]{0,64}") {
            if let Ok(template) = ArgTemplate::parse(&input) {
                prop_assert_eq!(template.source(), input);
            }
        }

        /// Bare `$<name>` — regardless of casing, digits, underscores — passes through verbatim.
        /// The lexer never opens a placeholder without the `${specter.` prefix.
        #[test]
        fn prop_bare_dollar_name_literal(name in "[A-Za-z_][A-Za-z0-9_]{0,15}") {
            let input = format!("${name}");
            prop_assert_eq!(parts(&input), vec![literal(&input)]);
        }

        /// `${VAR}` braced shell-style expansion is literal regardless of content — only
        /// `${specter.…}` and `${env.…}` open a namespace.
        #[test]
        fn prop_brace_non_namespace_literal(name in "[A-Z_][A-Z0-9_]{0,15}") {
            let input = format!("${{{name}}}");
            prop_assert_eq!(parts(&input), vec![literal(&input)]);
        }

        /// Every well-formed `${env.<NAME>}` round-trips to an `ArgPart::EnvVar { name, default:
        /// None }`. Captures the grammar invariant: no parse path produces a Placeholder or Literal
        /// for these inputs.
        #[test]
        fn prop_env_var_no_default_round_trips(name in "[A-Za-z_][A-Za-z0-9_]{0,15}") {
            let input = format!("${{env.{name}}}");
            prop_assert_eq!(
                parts(&input),
                vec![ArgPart::EnvVar {
                    name: CompactString::from(name.as_str()),
                    default: None,
                }],
            );
        }
    }
}
