//! The config end to end: each module loads a `Config` from TOML, inline or one of `fixtures/`, and
//! pins what it parses, refuses or diffs.

mod diff;
mod parse;
mod validation;

use specter_config::{ConfigError, ValidationIssue};
use std::path::{Path, PathBuf};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests").join("config").join("fixtures").join(name)
}

fn validation_errors(err: ConfigError) -> Vec<ValidationIssue> {
    match err {
        ConfigError::Validate { errors, .. } => errors,
        other => panic!("expected Validate, got {other:?}"),
    }
}
