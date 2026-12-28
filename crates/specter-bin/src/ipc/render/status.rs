//! `specter status -o human` renderer — a key/value line for each fact of the daemon's
//! [`StatusResponse`]: `the_daemon_is_told_whole` holds a screen of them. `refused` is there where
//! the last reload refused the config file.
//!
//! The title and labels paint [`style::LABEL`], the rule and the `·` separators [`style::DELIMITER`];
//! values stay unstyled.

use crate::ipc::protocol::{
    DisabledSource, StatusResponse, WireConfigWatch, WireLastRefusal, WireLastReload,
};
use crate::ipc::render::style::{self, Rule, Styler};
use crate::ipc::render::{
    counted, disabled, label_cell, sample_lines, unwatchable_kind, value_line,
};
use specter_core::ConfigRefusal;
use std::fmt::{self, Display, Write as _};

/// Render the status response as one operator-readable block.
pub(crate) fn render(out: &mut String, response: &StatusResponse, styler: Styler) {
    out.reserve(512);
    let _ = writeln!(out, "{}", styler.paint(style::LABEL, "specter status"));
    let _ = writeln!(out, "{}", styler.paint(style::DELIMITER, Rule(61)));
    value_line(out, styler, "uptime", uptime(response.uptime_secs));
    value_line(out, styler, "started", &response.start_wall);
    let reloads = reloads(response.reload_count, response.last_reload.as_ref());
    value_line(out, styler, "reloads", reloads);
    // The `·` separators paint as siblings — counts and trailing text stay unstyled, so the line
    // reads identically when plain.
    let separator = styler.paint(style::DELIMITER, "·");
    let (toml, runtime) = (disabled(DisabledSource::Toml), disabled(DisabledSource::Runtime));
    let _ = writeln!(
        out,
        "{}{} attached {separator} {} {toml} {separator} {} {runtime}",
        label_cell(styler, "watches"),
        response.attached_count,
        response.watch_disabled_toml,
        response.watch_disabled_runtime,
    );
    value_line(out, styler, "active", response.watch_active);
    let discovery = counted(response.discovery_attached, "template", "templates");
    value_line(out, styler, "discovery", discovery);
    // The kernel's watches go under `kernel`, as templates under `discovery`: `watches` counts the
    // operator's.
    let kernel = kernel_watches(response.kernel_watch_held, response.kernel_watch_share);
    value_line(out, styler, "kernel", kernel);
    let watch = config_watch(&response.config_watch);
    value_line(out, styler, "config", format_args!("{} ({watch})", response.config_path));
    if let Some(WireLastRefusal { at, refusals }) = &response.config_refused {
        value_line(out, styler, "refused", format_args!("{at} (the running config stays)"));
        sample_lines(out, refusals.first.iter().map(refusal), refusals.unnamed());
    }
    value_line(out, styler, "socket", &response.socket_path);
}

/// `secs` as `H:MM:SS`, behind their days where they make one: `1d 02:03:04`.
fn uptime(secs: u64) -> impl Display {
    fmt::from_fn(move |f| {
        let (mins, hours, days) = (secs / 60, secs / 3_600, secs / 86_400);
        match days {
            0 => write!(f, "{hours}:{:02}:{:02}", mins % 60, secs % 60),
            _ => write!(f, "{days}d {:02}:{:02}:{:02}", hours % 24, mins % 60, secs % 60),
        }
    })
}

/// How many reloads took the config file, and the last that did.
fn reloads(count: u64, last: Option<&WireLastReload>) -> impl Display {
    fmt::from_fn(move |f| match last {
        Some(WireLastReload { at, via }) => write!(f, "{count} (last {at} via {via})"),
        None => write!(f, "{count}"),
    })
}

/// How many kernel watches the watcher holds, and of what share where it keeps to one.
fn kernel_watches(held: usize, share: Option<usize>) -> impl Display {
    let held = counted(held, "watch", "watches");
    fmt::from_fn(move |f| match share {
        Some(share) => write!(f, "{held} of a share of {share}"),
        None => held.fmt(f),
    })
}

/// Whether a change of the config file reloads it: how the daemon's own watch on it stands, in
/// `show`'s words where it waits or is parked, or why there is none.
fn config_watch(watch: &WireConfigWatch) -> impl Display {
    fmt::from_fn(move |f| match watch {
        WireConfigWatch::Watched => f.write_str("watched"),
        WireConfigWatch::Pending { awaits, under, unwatchable } => {
            write!(f, "waiting for {awaits} under {under}")?;
            match unwatchable {
                Some(kind) => write!(f, ": {} holds the name", unwatchable_kind(*kind)),
                None => Ok(()),
            }
        }
        WireConfigWatch::Parked { resumes_at: None } => f.write_str("parked"),
        WireConfigWatch::Parked { resumes_at: Some(parent) } => {
            write!(f, "parked: resumes at a change in {parent}")
        }
        WireConfigWatch::Off => f.write_str("not watched: --no-config-watch"),
        WireConfigWatch::Unresolved { why } => write!(f, "not watched: {why}"),
    })
}

/// A mistake of the config file, behind the line it is written on where the file was read.
fn refusal(ConfigRefusal { line, why }: &ConfigRefusal) -> impl Display {
    fmt::from_fn(move |f| {
        if let Some(line) = line {
            write!(f, "line {line}: ")?;
        }
        f.write_str(why)
    })
}

#[cfg(test)]
mod tests {
    use super::{reloads, render, uptime};
    use crate::ipc::protocol::{StatusResponse, WireConfigWatch, WireLastRefusal, WireLastReload};
    use crate::ipc::render::style::Styler;
    use crate::ipc::wire::WireTime;
    use crate::testkit::strip_ansi;
    use specter_core::{ConfigRefusal, LossyPath, ReloadTrigger, Sample, UnwatchableKind};
    use std::path::Path;
    use std::time::{Duration, UNIX_EPOCH};

    fn fresh_status() -> StatusResponse {
        StatusResponse {
            uptime_secs: 0,
            start_wall: WireTime::from(UNIX_EPOCH),
            reload_count: 0,
            last_reload: None,
            attached_count: 0,
            watch_disabled_toml: 0,
            watch_disabled_runtime: 0,
            watch_active: 0,
            discovery_attached: 0,
            kernel_watch_held: 0,
            kernel_watch_share: None,
            config_path: LossyPath::from(Path::new("/etc/specter.toml")),
            config_watch: WireConfigWatch::Watched,
            config_refused: None,
            socket_path: LossyPath::from(Path::new("/tmp/specter-test.sock")),
        }
    }

    /// The daemon is told whole, a line a fact. Painted, and stripped of its paint, the screen is
    /// the plain one.
    #[test]
    fn the_daemon_is_told_whole() {
        let at = |mins| WireTime::from(UNIX_EPOCH + Duration::from_mins(mins));
        let response = StatusResponse {
            uptime_secs: 133,
            start_wall: at(1),
            reload_count: 3,
            last_reload: Some(WireLastReload { at: at(2), via: ReloadTrigger::Sighup }),
            attached_count: 12,
            watch_disabled_toml: 1,
            watch_disabled_runtime: 2,
            watch_active: 4,
            discovery_attached: 1,
            kernel_watch_held: 205,
            ..fresh_status()
        };
        let screen = "\
specter status
─────────────────────────────────────────────────────────────
uptime              0:02:13
started             1970-01-01T00:01:00Z
reloads             3 (last 1970-01-01T00:02:00Z via sighup)
watches             12 attached · 1 disabled (toml) · 2 disabled (runtime)
active              4
discovery           1 template
kernel              205 watches
config              /etc/specter.toml (watched)
socket              /tmp/specter-test.sock
";
        let mut plain = String::new();
        render(&mut plain, &response, Styler::Plain);
        assert_eq!(plain, screen);
        let mut painted = String::new();
        render(&mut painted, &response, Styler::Active);
        assert_ne!(painted, screen, "a terminal's screen is painted");
        assert_eq!(strip_ansi(&painted), screen);
    }

    /// The `kernel` line says how many watches the watcher holds, and of what share where it keeps
    /// one.
    #[test]
    fn render_says_the_kernel_watches_held_of_their_share() {
        let line = |held, share| {
            let response = StatusResponse {
                kernel_watch_held: held,
                kernel_watch_share: share,
                ..fresh_status()
            };
            let mut out = String::new();
            render(&mut out, &response, Styler::Plain);
            out.lines().find(|l| l.starts_with("kernel")).map(str::to_owned)
        };
        assert_eq!(
            line(205, Some(16_349)).as_deref(),
            Some("kernel              205 watches of a share of 16349"),
        );
        assert_eq!(line(1, None).as_deref(), Some("kernel              1 watch"));
    }

    /// The `config` line says the file and whether a change of it reloads: its own watch's state,
    /// in `show`'s words where it waits or is parked, or why there is none. A name read off the disk
    /// has its control characters escaped.
    #[test]
    fn render_says_whether_a_change_of_the_config_file_reloads() {
        let line = |config_watch| {
            let response = StatusResponse { config_watch, ..fresh_status() };
            let mut out = String::new();
            render(&mut out, &response, Styler::Plain);
            out.lines().find(|l| l.starts_with("config")).map(str::to_owned)
        };
        let etc = || LossyPath::from(Path::new("/etc"));
        let pending = |unwatchable| WireConfigWatch::Pending {
            awaits: "specter.toml".into(),
            under: etc(),
            unwatchable,
        };
        for (config_watch, said) in [
            (WireConfigWatch::Watched, "watched"),
            (pending(None), "waiting for specter.toml under /etc"),
            (
                pending(Some(UnwatchableKind::Symlink)),
                "waiting for specter.toml under /etc: a symlink holds the name",
            ),
            (
                WireConfigWatch::Pending {
                    awaits: "a\nb".into(),
                    under: LossyPath::from(Path::new("/etc/\x1b[31m")),
                    unwatchable: None,
                },
                r"waiting for a\x0ab under /etc/\x1b[31m",
            ),
            (WireConfigWatch::Parked { resumes_at: None }, "parked"),
            (
                WireConfigWatch::Parked { resumes_at: Some(etc()) },
                "parked: resumes at a change in /etc",
            ),
            (WireConfigWatch::Off, "not watched: --no-config-watch"),
            (
                WireConfigWatch::Unresolved {
                    why: "resolves to /srv/\u{fffd}, which is not UTF-8".to_owned(),
                },
                "not watched: resolves to /srv/\u{fffd}, which is not UTF-8",
            ),
        ] {
            assert_eq!(
                line(config_watch),
                Some(format!("config              /etc/specter.toml ({said})"))
            );
        }
    }

    /// Between `config` and `socket` stands what the last reload refused the file for, and nothing
    /// where it refused none: its time, then each mistake named, at its line where the file was read,
    /// its control characters escaped; then how many more there are.
    #[test]
    fn render_says_what_the_last_reload_refused_the_file_for() {
        let lines = |config_refused| {
            let mut out = String::new();
            render(&mut out, &StatusResponse { config_refused, ..fresh_status() }, Styler::Plain);
            let block: Vec<&str> = out
                .lines()
                .skip_while(|line| !line.starts_with("config"))
                .skip(1)
                .take_while(|line| !line.starts_with("socket"))
                .collect();
            block.join("\n")
        };
        let refused = |count, first: &[(Option<usize>, &str)]| {
            let refusal = |&(line, why): &(_, &str)| ConfigRefusal { line, why: why.to_owned() };
            let refusals = Sample { count, first: first.iter().map(refusal).collect() };
            Some(WireLastRefusal { at: WireTime::from(UNIX_EPOCH), refusals })
        };
        assert_eq!(lines(None), "");
        assert_eq!(
            lines(refused(
                5,
                &[
                    (Some(3), "path `x` must be absolute"),
                    (Some(4), "unknown key `a\nb\u{1b}[31mc`: a `[[watch]]` takes `name`"),
                    (Some(16), "name `a` is taken at line 2"),
                ],
            )),
            "refused             1970-01-01T00:00:00Z (the running config stays)\n\
             \x20                   line 3: path `x` must be absolute\n\
             \x20                   line 4: unknown key `a\\x0ab\\x1b[31mc`: a `[[watch]]` takes \
             `name`\n\
             \x20                   line 16: name `a` is taken at line 2\n\
             \x20                   and 2 more",
        );
        assert_eq!(
            lines(refused(1, &[(None, "No such file or directory (os error 2)")])),
            "refused             1970-01-01T00:00:00Z (the running config stays)\n\
             \x20                   No such file or directory (os error 2)",
        );
    }

    #[test]
    fn an_uptime_says_its_days_from_the_first_on() {
        for (secs, said) in [
            (0, "0:00:00"),
            (61, "0:01:01"),
            (3_661, "1:01:01"),
            (86_400, "1d 00:00:00"),
            (86_400 + 3_661, "1d 01:01:01"),
        ] {
            assert_eq!(uptime(secs).to_string(), said);
        }
    }

    #[test]
    fn the_reloads_are_counted_and_the_last_of_them_said() {
        assert_eq!(reloads(0, None).to_string(), "0");
        let last = WireLastReload {
            at: WireTime::from(UNIX_EPOCH + Duration::from_mins(2)),
            via: ReloadTrigger::Sighup,
        };
        assert_eq!(reloads(3, Some(&last)).to_string(), "3 (last 1970-01-01T00:02:00Z via sighup)");
    }
}
