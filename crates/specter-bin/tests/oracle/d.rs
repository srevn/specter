//! D: outside the burst machine.

use specter_bin::testkit::world::{Op, Scenario, Watch};

/// A glob's first match, from its appearance to its first command.
#[test]
fn d01_a_globs_first_match() {
    Scenario::new()
        .with(Op::mkdir("w"))
        .watch(Watch::pattern("w/*"))
        .at(1000, Op::mkdir("w/m"))
        .run()
        .pins(
            "
            4 w/* idle
            1152 w/* idle
            2154 w/*@w/m #1 held {} diff -
            2456 w/*@w/m idle
            end w/*: idle; view = disk; reference = disk
            end w/*@w/m: idle; view = disk; reference = disk
            ",
        );
}

/// A watch waiting for `w/x/y`; `x` is made as a file at 1000.
#[test]
fn a_pending_path_whose_directory_is_made_as_a_file() {
    Scenario::new()
        .with(Op::mkdir("w"))
        .watch(Watch::at("w/x/y"))
        .at(1000, Op::write("w/x", 1))
        .until(3000)
        .run()
        .pins(
            "
            end: pending, walking; view unset; reference unset
            ",
        );
}
