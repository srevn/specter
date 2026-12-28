//! The operator's environment as the actuator found it at its start, which each `${env.<NAME>}` is
//! read from.
//!
//! A snapshot, and not the live environment: two steps of one plan that name a variable are handed
//! one value, whatever moved it between them, and a read copies nothing, where `std::env::vars_os`
//! walks the whole block at each. It answers for Specter's placeholders alone: a command that reads
//! its environment itself is handed the daemon's live one ([`crate::os`]'s `build_command`).
//!
//! An entry that is not UTF-8 is dropped, and said at `warn`. No placeholder names such a key, for
//! an argument's grammar admits ASCII names alone (`[A-Za-z_][A-Za-z0-9_]*`,
//! [`specter_core::ArgTemplate::parse`]); and a variable dropped for its value reads as unset, which
//! that line tells an operator before a command fails for it.

use compact_str::CompactString;
use std::collections::BTreeMap;
use std::ffi::OsString;

/// Frozen snapshot of the operator environment at actuator startup.
///
/// Backed by [`BTreeMap<CompactString, CompactString>`] — alphabetical iteration is incidentally
/// useful for diagnostics; the hot path is [`Self::get`].
#[derive(Debug)]
pub(crate) struct EnvSnapshot {
    map: BTreeMap<CompactString, CompactString>,
}

impl EnvSnapshot {
    /// Capture the current process environment. Called once per actuator at startup. Non-UTF-8 keys
    /// or values are skipped.
    #[must_use]
    pub(crate) fn capture() -> Self {
        Self::from_vars_os(std::env::vars_os())
    }

    /// Build a snapshot from any iterator of `(OsString, OsString)` pairs — the same shape
    /// `std::env::vars_os` yields. Non-UTF-8 keys or values are dropped, with one `tracing::warn!`
    /// line per dropped entry naming the offending key (rendered lossily for the key-side drop; UTF-8
    /// key + non-UTF-8 value renders the key as-is).
    #[must_use]
    pub(crate) fn from_vars_os<I>(vars: I) -> Self
    where
        I: IntoIterator<Item = (OsString, OsString)>,
    {
        let mut map = BTreeMap::new();
        for (os_key, os_value) in vars {
            // Consume the key first; on success keep the owned `String` alive across the value check
            // so a value-side drop still names the key.
            let key = match os_key.into_string() {
                Ok(s) => s,
                Err(bad_key) => {
                    tracing::warn!(
                        key = %bad_key.to_string_lossy(),
                        "env entry dropped: key is not valid UTF-8",
                    );
                    continue;
                }
            };
            match os_value.into_string() {
                Ok(value) => {
                    map.insert(CompactString::from(key), CompactString::from(value));
                }
                Err(_) => {
                    tracing::warn!(
                        %key,
                        "env entry dropped: value is not valid UTF-8",
                    );
                }
            }
        }
        Self { map }
    }

    /// Look up an env var by name. Returns `None` if the key is absent.
    #[must_use]
    pub(crate) fn get(&self, name: &str) -> Option<&str> {
        self.map.get(name).map(CompactString::as_str)
    }
}

#[cfg(test)]
mod tests {
    use super::EnvSnapshot;

    /// Exercise the production [`EnvSnapshot::from_vars_os`] pipeline (which [`EnvSnapshot::capture`]
    /// delegates to) on synthetic `(OsString, OsString)` pairs. Pins three behaviors at once:
    ///
    /// - UTF-8 keys and values round-trip through the snapshot.
    /// - Non-UTF-8 keys are silently dropped (matches the module docstring: the lexer's grammar
    ///   guarantees ASCII placeholder names, so a non-UTF-8 key would never match a placeholder).
    /// - Non-UTF-8 values are silently dropped for the same reason — the rendered argv slot would
    ///   be replacement-char garbage regardless.
    ///
    /// Avoids `unsafe std::env::set_var` (Rust 2024 marks it unsafe due to inherent data races
    /// against concurrent `getenv`) by driving the pipeline with synthetic input instead of the
    /// ambient process env.
    #[test]
    fn from_vars_os_round_trips_utf8_and_filters_non_utf8() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt as _;

        let invalid_key = OsString::from_vec(vec![0xff, 0xfe]);
        let invalid_value = OsString::from_vec(vec![0xff, 0xfe]);
        let snapshot = EnvSnapshot::from_vars_os([
            (OsString::from("HOME"), OsString::from("/home/op")),
            (OsString::from("USER"), OsString::from("op")),
            // Non-UTF-8 key — filtered.
            (invalid_key, OsString::from("filtered-by-key")),
            // Non-UTF-8 value — filtered.
            (OsString::from("BAD_VALUE"), invalid_value),
        ]);
        assert_eq!(snapshot.get("HOME"), Some("/home/op"));
        assert_eq!(snapshot.get("USER"), Some("op"));
        assert_eq!(snapshot.get("BAD_VALUE"), None, "non-UTF-8 value filtered");
        assert_eq!(snapshot.map.len(), 2, "only the two UTF-8 entries survive");
    }
}
