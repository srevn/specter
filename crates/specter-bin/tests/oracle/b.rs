//! B: while the command runs.

use super::{DEFAULT, on, w};
use specter_bin::testkit::world::{At, Command, Op, Scenario, Watch};

/// Another program appends while a six-second command runs.
#[test]
fn b01_a_change_while_the_command_runs() {
    (0..15)
        .fold(w(DEFAULT), |s, i| s.at(At::fire(1, 1000 + 200 * i), Op::append("w/big.bin", 1)))
        .with(Op::write("w/big.bin", 0))
        .at(1000, Op::write("w/trigger.txt", 1))
        .command(1, Command::lasting(6000))
        .run()
        .pins(
            "
            4 idle
            3004 #1 held {big.bin=0 trigger.txt=1} diff c:[trigger.txt]
            9006 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

#[test]
fn b02_the_command_writes_its_own_tree() {
    w(DEFAULT)
        .at(1000, Op::write("w/trig", 1))
        .at(At::fire(1, 50), Op::mkdir("w/cmdout"))
        .at(At::fire(1, 60), Op::write("w/cmdout/log.txt", 1))
        .run()
        .pins(
            "
            4 idle
            3004 #1 held {trig=1} diff c:[trig]
            3306 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// `trig` at 1000 under a deadline of 2 s: the gate cancels the run at fire + 8000, and the command
/// dies 5 ms after.
pub(super) fn hung() -> Scenario {
    on(Watch::at("w").max_settle(2000))
        .with(Op::write("w/a", 1))
        .at(1000, Op::write("w/trig", 1))
        .command(1, Command::lasting(8005).failed())
        .until(17_000)
}

/// The command never reports; a change that nets to nothing follows.
#[test]
fn b06_the_command_never_reports() {
    hung().at(13_000, Op::write("w/tmp", 1)).at(13_100, Op::remove("w/tmp")).run().pins(
        "
        4 idle
        3002 #1 forced held {a=1 trig=1} diff c:[trig]
        11004 idle
        14102 #2 held {a=1 trig=1} diff ∅
        14404 idle
        end: idle; view = disk; reference = disk
        ",
    );
}
