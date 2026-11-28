use super::{Op, Scenario, Watch};

/// One append to a watched file, under the default mask.
fn append() -> Scenario {
    Scenario::new()
        .with(Op::mkdir("w"))
        .with(Op::write("w/log", 1))
        .watch(Watch::at("w"))
        .at(1000, Op::append("w/log", 1))
        .until(4000)
}

#[test]
fn the_clock_does_not_count_the_depth_of_the_root() {
    let shallow = tempfile::tempdir().expect("a scratch directory");
    let deep = shallow.path().join("a/b/c/d/e");
    std::fs::create_dir_all(&deep).expect("a deeper scratch directory");
    let near = append().under(shallow.path()).run();
    let far = append().under(&deep).run();
    assert_eq!(near.to_string(), far.to_string());
    assert_eq!(near.trace(), far.trace());
}

#[test]
fn a_change_after_the_drain_is_stepped_an_instant_later() {
    append().run().pins(
        "
        4 idle
        2002 #1 held {log=2} diff m:[log]
        2304 idle
        end: idle; view = disk; reference = disk
        ",
    );
    Scenario::new()
        .with(Op::mkdir("w"))
        .with(Op::write("w/log", 1))
        .watch(Watch::at("w"))
        .after_drain(1000, Op::append("w/log", 1))
        .until(4000)
        .run()
        .pins(
            "
            4 idle
            2003 #1 held {log=2} diff m:[log]
            2305 idle
            end: idle; view = disk; reference = disk
            ",
        );
}
