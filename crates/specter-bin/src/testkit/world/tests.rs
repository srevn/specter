use super::{At, Command, Op, Scenario, Watch};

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

/// The trace's completions are the pin: an answer shows an Effect's outcome only through what the
/// engine makes of it.
#[test]
fn a_command_failing_for_one_file_fails_that_files_effect_alone() {
    let answer = Scenario::new()
        .with(Op::mkdir("w"))
        .watch(Watch::at("w").per_file())
        .at(1000, Op::write("w/a", 1))
        .at(1000, Op::write("w/b", 1))
        .command(1, Command::default().failed_for("a"))
        .until(4000)
        .run();
    let exits: Vec<&str> = answer
        .trace()
        .iter()
        .filter_map(|line| Some(line.split_once(" exits ")?.1.split_once(':')?.0))
        .collect();
    assert_eq!(exits, ["Failed for a", "Ok for b"]);
}

/// The trace is the pin: a run exits with its last command, so a change placed at its exit is made
/// once both of a per-file run's commands have ended.
#[test]
fn a_run_exits_with_its_last_command() {
    let answer = Scenario::new()
        .with(Op::mkdir("w"))
        .watch(Watch::at("w").per_file())
        .at(1000, Op::write("w/a", 1))
        .at(1000, Op::write("w/b", 1))
        .at(At::exit(1, 1), Op::write("w/c", 1))
        .until(4000)
        .run();
    let trace = answer.trace();
    assert!(trace.iter().any(|line| line.starts_with("2604 w #1 exits Ok for b")));
    assert!(trace.iter().any(|line| line.starts_with("2605 change Write")));
}

/// A run fired while its Sub's last command runs waits for it. The gate gives the first run up at
/// fire + 8000 while its command runs on, its cancel reaching nothing here, and `b` fires the second.
#[test]
fn a_run_fired_while_its_subs_last_command_runs_waits_for_it() {
    Scenario::new()
        .with(Op::mkdir("w"))
        .watch(Watch::at("w").settle(500).max_settle(2000))
        .at(1000, Op::write("w/a", 1))
        .command(1, Command::lasting(9000))
        .at(9600, Op::write("w/b", 1))
        .until(12_000)
        .run()
        .pins(
            "
            4 idle
            1504 #1 held {a=1} diff c:[a]
            9506 idle
            10104 #2 held {a=1 b=1} diff c:[a,b]
            10806 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// The trace is the pin: the reseed an overflow starts reads what the notes it lost said.
#[test]
fn an_overflow_loses_the_notes_of_its_instant() {
    let answer = append().overflow(1000).run();
    let trace = answer.trace();
    assert!(trace.iter().any(|line| line.starts_with("1000 lost to an overflow: ")));
    assert!(!trace.iter().any(|line| line.starts_with("1000 event ")));
}
