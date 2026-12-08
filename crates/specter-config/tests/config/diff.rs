//! Integration tests: hot-reload diff across config-pair scenarios.

use super::load;
use compact_str::CompactString;
use specter_config::{Config, diff};
use std::str::FromStr;

#[test]
fn three_watches_against_minimal_classifies_each_correctly() {
    // minimal.toml has watch `build` with actions = [{ exec = ["echo"] }]. three-watches.toml has
    // `build` (cmd ["make"]), `lint`, `fmt`. small → big: `build`'s command changed (parameters-only
    // ⇒ modified_parameters), `lint`+`fmt` are added.
    let small = load("minimal.toml").unwrap();
    let big = load("three-watches.toml").unwrap();

    let going_up = diff(&small, &big);
    assert_eq!(going_up.added.len(), 2);
    assert!(going_up.modified_identity.is_empty());
    assert_eq!(going_up.modified_parameters.len(), 1);
    assert_eq!(going_up.removed, [] as [CompactString; 0]);

    let going_down = diff(&big, &small);
    assert!(going_down.added.is_empty());
    assert!(going_down.modified_identity.is_empty());
    assert_eq!(going_down.modified_parameters.len(), 1);
    assert_eq!(going_down.removed.len(), 2);
}

#[test]
fn identical_fixture_yields_no_diff() {
    let old = load("three-watches.toml").unwrap();
    let new = load("three-watches.toml").unwrap();
    let diff = diff(&old, &new);
    assert!(diff.added.is_empty());
    assert_eq!(diff.removed, [] as [CompactString; 0]);
    assert!(diff.modified_identity.is_empty());
    assert!(diff.modified_parameters.is_empty());
}

#[test]
fn reorder_only_yields_no_diff() {
    let old = load("three-watches.toml").unwrap();
    let mut new_watches = old.watches.clone();
    new_watches.reverse();
    let new = Config { log: old.log.clone(), watches: new_watches };
    let diff = diff(&old, &new);
    assert!(diff.added.is_empty(), "added: {:?}", diff.added);
    assert!(diff.removed.is_empty(), "removed: {:?}", diff.removed);
    assert!(diff.modified_identity.is_empty(), "modified_identity: {:?}", diff.modified_identity);
    assert!(
        diff.modified_parameters.is_empty(),
        "modified_parameters: {:?}",
        diff.modified_parameters
    );
}

#[test]
fn changing_only_command_marks_modified_parameters() {
    let toml_a = "[[watch]]\nname = \"a\"\npath = \"/\"\nactions = [{ exec = [\"echo\"] }]";
    let toml_b = "[[watch]]\nname = \"a\"\npath = \"/\"\nactions = [{ exec = [\"fmt\"] }]";
    let old = Config::from_str(toml_a).unwrap();
    let new = Config::from_str(toml_b).unwrap();
    let diff = diff(&old, &new);
    assert!(diff.modified_identity.is_empty());
    assert_eq!(diff.modified_parameters.len(), 1);
    assert_eq!(diff.modified_parameters[0].name, "a");
}
