//! The config end to end: each module loads a `Config` from TOML, inline or one of `fixtures/`, and
//! pins what it is read into, or what it is refused for.

mod parse;
mod refusals;

use specter_config::Config;
use specter_core::WatchRequest;
use std::fs;
use std::path::Path;
use std::str::FromStr;
use std::sync::Arc;

/// The config `fixtures/<name>` holds.
fn load(name: &str) -> Config {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/config/fixtures").join(name);
    fs::read_to_string(path).expect("read the fixture").parse().expect("a valid config")
}

/// The request the one `[[watch]]` of `toml` lowers to.
fn lowered(toml: &str) -> Arc<WatchRequest> {
    let config = Config::from_str(toml).expect("a valid config");
    let requests: Vec<_> = config.watches().iter().collect();
    let [request] = requests[..] else { panic!("one block, enabled: {config:?}") };
    Arc::clone(request)
}
