//! A watch's anchor: not there yet, unreadable, lost, replaced or made again.

use super::{Answer, Daemon, Sandbox, Watch};
use specter_bin::testkit::world::Op;

/// `w/build` watched, replaced — a new directory made, the old one removed, the new one moved to
/// its name, so that no file system hands the old one's number to the name — then a file made in
/// it; under an outer watch at `w` or alone. Every watch settles in 500 ms.
fn rebuilt(watches: impl IntoIterator<Item = Watch>) -> Answer {
    let daemon = watches
        .into_iter()
        .fold(Sandbox::new().with(&Op::mkdir("w")).with(&Op::mkdir("w/build")), |sandbox, watch| {
            sandbox.watch(watch.settle(500))
        })
        .start();
    daemon.settles();
    daemon.make(&Op::write("w/build/first", 0));
    daemon.settles();
    daemon.make(&Op::mkdir("w/build.new"));
    daemon.make(&Op::remove_all("w/build"));
    daemon.make(&Op::rename("w/build.new", "w/build"));
    daemon.settles();
    daemon.make(&Op::write("w/build/second", 0));
    daemon.settles();
    daemon.stop()
}

/// `a_watched_directory_rebuilt_under_an_outer_watch`'s control: the rebuilt directory under its
/// own watch alone.
#[test]
fn a_watched_directory_rebuilt() {
    rebuilt([Watch::at("w/build").named("inner")]).pins(
        "
        #1 held {first=0}
        #2 held {}
        #3 held {second=0}
        end: idle; fired 3
        ",
    );
}

#[test]
fn a_watched_directory_rebuilt_under_an_outer_watch() {
    rebuilt([Watch::at("w/build").named("inner"), Watch::at("w").named("outer")]).pins(
        "
        inner #1 held {first=0}
        inner #2 held {}
        inner #3 held {second=0}
        outer #1 held {build/first=0}
        outer #2 held {}
        outer #3 held {build/second=0}
        end inner: idle; fired 3
        end outer: idle; fired 3
        ",
    );
}

/// A watch at `x/build/out`, the anchor alone in its parent; `first` made in it, then `build`
/// removed, then the path made again by `remake`, then `second` made in it. The watch settles in
/// 500 ms.
fn made_again(remake: impl FnOnce(&Daemon)) -> Answer {
    let daemon = Sandbox::new()
        .with(&Op::mkdir("x"))
        .with(&Op::mkdir("x/build"))
        .with(&Op::mkdir("x/build/out"))
        .watch(Watch::at("x/build/out").named("out").settle(500))
        .start();
    daemon.settles();
    daemon.make(&Op::write("x/build/out/first", 0));
    daemon.settles();
    daemon.make(&Op::remove_all("x/build"));
    daemon.settles();
    remake(&daemon);
    daemon.settles();
    daemon.make(&Op::write("x/build/out/second", 0));
    daemon.settles();
    daemon.stop()
}

/// `a_watched_path_made_again_under_its_parent_claim`'s control: the path made again at once, under
/// the parent claim the anchor's loss kept — made beside it and moved to its name, so that no
/// descent's look can fall between the parent and the anchor.
#[test]
fn a_watched_path_made_again_at_once_under_its_parent_claim() {
    made_again(|daemon| {
        daemon.make(&Op::mkdir("x/build.new"));
        daemon.make(&Op::mkdir("x/build.new/out"));
        daemon.make(&Op::rename("x/build.new", "x/build"));
    })
    .pins(
        "
        #1 held {first=0}
        #2 held {}
        #3 held {second=0}
        end: idle; fired 3
        ",
    );
}

/// The parent made again, and the anchor once that has settled.
#[test]
fn a_watched_path_made_again_under_its_parent_claim() {
    made_again(|daemon| {
        daemon.make(&Op::mkdir("x/build"));
        daemon.settles();
        daemon.make(&Op::mkdir("x/build/out"));
    })
    .pins(
        "
        #1 held {first=0}
        #2 held {}
        #3 held {second=0}
        end: idle; fired 3
        ",
    );
}
