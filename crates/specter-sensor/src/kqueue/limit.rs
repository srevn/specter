//! The open-file limit a kqueue watcher spends a descriptor a watch from: raised to the most the
//! kernel lets the process hold, and shared with the rest of the daemon.

use crate::Descriptors;
use crate::kqueue::ffi;
use libc::{RLIM_INFINITY, c_int, rlim_t, rlimit};
use std::io;

/// Raise the process's soft open-file limit to the most the kernel lets it hold, and say what the
/// watcher's slots may hold beside `reserve`, the descriptors the rest of the daemon may hold at
/// once. The kernel's cap a process (`kern.maxfilesperproc`) is its own bound on how much of the
/// system's table (`kern.maxfiles`) one process takes: half of it, by macOS's defaults.
pub(crate) fn raise_open_file_limit(reserve: usize) -> io::Result<Descriptors> {
    let found = ffi::open_file_limit()?;
    let most = ffi::max_files_per_process()?;
    let (raised, descriptors) = plan(found, most, reserve);
    if let Some(soft) = raised {
        ffi::set_open_file_limit(&rlimit { rlim_cur: soft, ..found })?;
    }
    Ok(descriptors)
}

/// What a watcher makes of `found`, the process's open-file limit, beside `reserve`: the soft limit
/// it raises it to, where its hard limit and `most`, the kernel's cap, both allow more — the kernel
/// opens nothing past the cap whatever the soft limit reads, and macOS takes a soft limit set past
/// it and reads it back unchanged — and the descriptors the watcher spends. A negative cap bounds
/// nothing.
fn plan(found: rlimit, most: c_int, reserve: usize) -> (Option<rlim_t>, Descriptors) {
    // The cap is checked non-negative as an integer, then widened: `rlim_t` is unsigned on macOS
    // and signed on FreeBSD, where a conversion from the C int itself would keep a negative cap.
    let most = u32::try_from(most).map_or(RLIM_INFINITY, rlim_t::from);
    let ceiling = found.rlim_max.min(most);
    let raised = (ceiling > found.rlim_cur).then_some(ceiling);
    let held = |soft: rlim_t| usize::try_from(soft.min(most)).unwrap_or(usize::MAX);
    let left = held(raised.unwrap_or(found.rlim_cur));
    (raised, Descriptors { found: held(found.rlim_cur), left, share: left.saturating_sub(reserve) })
}

#[cfg(test)]
mod tests {
    use super::plan;
    use crate::Descriptors;
    use libc::{RLIM_INFINITY, c_int, rlimit};

    /// The soft limit is raised to the hard one, and no further than the kernel's cap; a soft limit
    /// past that cap holds the cap, and a negative cap bounds nothing. The watcher keeps what the
    /// reserve leaves, and none where the limit is under it.
    #[test]
    fn a_soft_limit_is_raised_to_the_most_the_process_may_hold() {
        const MOST: c_int = 245_760;
        let limit = |rlim_cur, rlim_max| rlimit { rlim_cur, rlim_max };
        let descriptors = |found, left, share| Descriptors { found, left, share };
        assert_eq!(
            plan(limit(256, RLIM_INFINITY), MOST, 35),
            (Some(245_760), descriptors(256, 245_760, 245_725)),
            "launchd's limit: the kernel's cap",
        );
        assert_eq!(
            plan(limit(256, 1024), MOST, 35),
            (Some(1024), descriptors(256, 1024, 989)),
            "a hard limit under the cap",
        );
        assert_eq!(
            plan(limit(16_384, 16_384), MOST, 35),
            (None, descriptors(16_384, 16_384, 16_349)),
            "a soft limit at the hard one",
        );
        assert_eq!(
            plan(limit(RLIM_INFINITY, RLIM_INFINITY), MOST, 35),
            (None, descriptors(245_760, 245_760, 245_725)),
            "an unlimited soft limit holds the cap",
        );
        assert_eq!(
            plan(limit(16, 16), MOST, 35),
            (None, descriptors(16, 16, 0)),
            "a limit under the reserve",
        );
        assert_eq!(
            plan(limit(256, 1024), -1, 35),
            (Some(1024), descriptors(256, 1024, 989)),
            "a negative cap: the hard limit alone bounds",
        );
    }
}
