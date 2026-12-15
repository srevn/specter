//! The config end to end: each module loads a `Config` from TOML, inline or one of `fixtures/`, and
//! pins what it parses or refuses.

mod parse;
mod validation;

use specter_config::{Config, ConfigError, ValidationIssue};
use specter_core::SubAttachRequest;
use std::fs;
use std::path::Path;
use std::str::FromStr;
use std::sync::Arc;

/// What `fixtures/<name>` loads to: its text, parsed as the daemon parses its config file's.
fn load(name: &str) -> Result<Config, ConfigError> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/config/fixtures").join(name);
    let text = fs::read_to_string(&path).expect("read the fixture");
    Config::from_toml(&text, Some(&path))
}

/// The request the one `[[watch]]` of `toml` lowers to.
fn lowered(toml: &str) -> Arc<SubAttachRequest> {
    let config = Config::from_str(toml).expect("a valid config");
    let requests: Vec<_> = config.watches().iter().collect();
    let [request] = requests[..] else { panic!("one block, enabled: {config:?}") };
    Arc::clone(request)
}

fn validation_errors(error: ConfigError) -> Vec<ValidationIssue> {
    match error {
        ConfigError::Validate { errors, .. } => errors,
        other => panic!("expected Validate, got {other:?}"),
    }
}
