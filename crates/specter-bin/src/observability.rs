//! The daemon's log: the subscriber every line reaches, the handle a reload takes, and the guard
//! that stops a log file's writer. [`line`](mod@line) renders a line's bytes and [`file`](mod@file)
//! writes them to a log file; on stderr a line is written as it is logged, with no thread and no
//! queue.

mod file;
mod line;

use crate::ipc::render::style::{self, Stream, Styler};
use file::LogWriter;
use specter_config::{ColorWhen, LogConfig, LogDestination, LogLevel};
use std::cell::Cell;
use std::io::{self, Write as _};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::SystemTime;
use tracing::level_filters::LevelFilter;
use tracing::{Dispatch, Event, Metadata, Subscriber, span};

/// The log's controls a reload takes: its level, and its file's reopen.
#[derive(Debug)]
pub(crate) struct ObservabilityHandle {
    level: Arc<AtomicLevel>,
    /// Where the log is a file, its writer.
    writer: Option<LogWriter>,
}

impl ObservabilityHandle {
    /// Set the finest line the log takes.
    pub(crate) fn set_level(&self, level: LogLevel) {
        self.level.store(level);
        // tracing keeps each callsite's interest as the level before gave it, until asked again.
        tracing::callsite::rebuild_interest_cache();
    }

    /// Have a log file's writer open the file again at its path, so a rotation can move it
    /// ([`LogWriter::reopen`]). Where the log is stderr, nothing.
    pub(crate) fn reopen_file(&self) {
        if let Some(writer) = &self.writer {
            writer.reopen();
        }
    }
}

/// Stops a log file's writer when dropped ([`LogWriter::stop`]).
#[derive(Debug)]
#[must_use = "the log's writer stops when this drops: hold it until the last line is logged"]
pub(crate) struct ObservabilityGuard {
    /// Where the log is a file, its writer.
    writer: Option<LogWriter>,
}

impl Drop for ObservabilityGuard {
    fn drop(&mut self) {
        if let Some(writer) = &self.writer {
            writer.stop();
        }
    }
}

/// Build the log `cfg` names and install it for every thread: once a process.
pub(crate) fn init(cfg: &LogConfig) -> io::Result<(ObservabilityHandle, ObservabilityGuard)> {
    let (subscriber, handle, guard) = build(cfg)?;
    tracing::dispatcher::set_global_default(subscriber).map_err(io::Error::other)?;
    Ok((handle, guard))
}

/// The log `cfg` names, not installed: its subscriber, the handle a reload takes, and the guard that
/// stops a log file's writer. A log file is opened here, so a path that cannot be opened fails the
/// start with an error that names it.
pub(crate) fn build(
    cfg: &LogConfig,
) -> io::Result<(Dispatch, ObservabilityHandle, ObservabilityGuard)> {
    match cfg.destination {
        LogDestination::Stderr => {
            let (subscriber, level) = subscriber(
                cfg.level,
                io::stderr(),
                style::resolve(ColorWhen::Auto, Stream::Stderr),
            );
            Ok((
                subscriber,
                ObservabilityHandle { level, writer: None },
                ObservabilityGuard { writer: None },
            ))
        }
        LogDestination::File => {
            let path = cfg.path.as_ref().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "LogDestination::File requires a path; caller must validate",
                )
            })?;
            let (writer, queue) = file::spawn_writer(path)?;
            let (subscriber, level) = subscriber(cfg.level, queue, Styler::Plain);
            Ok((
                subscriber,
                ObservabilityHandle { level, writer: Some(writer.clone()) },
                ObservabilityGuard { writer: Some(writer) },
            ))
        }
    }
}

/// The log's subscriber over `writer`, its lines painted by `sty`, and the level a reload stores
/// through.
fn subscriber<W>(level: LogLevel, writer: W, sty: Styler) -> (Dispatch, Arc<AtomicLevel>)
where
    W: Send + Sync + 'static,
    for<'w> &'w W: io::Write,
{
    let level = Arc::new(AtomicLevel::new(level));
    (Dispatch::new(Log { level: Arc::clone(&level), writer, sty }), level)
}

/// The finest line a log takes: its subscriber loads it, and a reload stores it through the handle.
#[derive(Debug)]
struct AtomicLevel(AtomicUsize);

impl AtomicLevel {
    /// Each level's filter, at the place [`Self::index`] gives the level.
    const FILTERS: [LevelFilter; 5] = [
        LevelFilter::ERROR,
        LevelFilter::WARN,
        LevelFilter::INFO,
        LevelFilter::DEBUG,
        LevelFilter::TRACE,
    ];

    /// `level`'s place in [`Self::FILTERS`], named level by level rather than read off the order
    /// `specter_config` declares its levels in.
    const fn index(level: LogLevel) -> usize {
        match level {
            LogLevel::Error => 0,
            LogLevel::Warn => 1,
            LogLevel::Info => 2,
            LogLevel::Debug => 3,
            LogLevel::Trace => 4,
        }
    }

    const fn new(level: LogLevel) -> Self {
        Self(AtomicUsize::new(Self::index(level)))
    }

    fn store(&self, level: LogLevel) {
        // Relaxed: the rebuild that follows a store loads the level on the thread that stored it. A
        // callsite another thread registers meanwhile may cache either level whatever the ordering,
        // for tracing computes a callsite's interest and stores it in two steps.
        self.0.store(Self::index(level), Ordering::Relaxed);
    }

    fn load(&self) -> LevelFilter {
        Self::FILTERS[self.0.load(Ordering::Relaxed)]
    }
}

/// The log: each event at or above its level is one line, rendered by [`line::render`] and handed
/// to `writer` with one `write_all`. It keeps no span: no source creates one.
struct Log<W> {
    level: Arc<AtomicLevel>,
    writer: W,
    sty: Styler,
}

thread_local! {
    /// The line a thread is writing, its allocation kept from one event to the next. An event said
    /// once the thread's locals are destroyed, by a later local's destructor, panics here, as it
    /// does in `thread::current`.
    static LINE: Cell<String> = const { Cell::new(String::new()) };
}

impl<W> Subscriber for Log<W>
where
    W: 'static,
    for<'w> &'w W: io::Write,
{
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        *metadata.level() <= self.level.load()
    }

    fn event(&self, event: &Event<'_>) {
        // Taken, not borrowed: a value whose formatting logs finds an empty line of its own, and
        // its line is written before this one.
        let mut line = LINE.take();
        line::render(&mut line, SystemTime::now(), &thread::current(), event, self.sty);
        // A log that cannot write has nowhere to say so.
        let _ = (&self.writer).write_all(line.as_bytes());
        line.clear();
        LINE.set(line);
    }

    // No span is kept: each is the one id, and nothing reads it.
    fn new_span(&self, _: &span::Attributes<'_>) -> span::Id {
        span::Id::from_u64(1)
    }
    fn record(&self, _: &span::Id, _: &span::Record<'_>) {}
    fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}
    fn enter(&self, _: &span::Id) {}
    fn exit(&self, _: &span::Id) {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossbeam::channel::{self, Sender};
    use jiff::Timestamp;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};
    use tempfile::TempDir;
    use tracing::Level;

    /// The target of every line the tests say: the module they say their events in.
    const TARGET: &str = "specter_bin::observability::tests";

    /// An event at each level, its message alone.
    fn levels() {
        tracing::error!("an error's message");
        tracing::warn!("a warning's message");
        tracing::info!("an info's message");
        tracing::debug!("a debug's message");
        tracing::trace!("a trace's message");
    }

    /// An event of each kind the daemon's events record, once each: the [`levels`]; a message shaped
    /// as a diagnostic's; a path holding an ESC, as a `%` field and as a `?` field; two integers
    /// and a bool, a `&str` and arguments, each bare; an `Option` of a display that holds one and
    /// one that holds none; a message holding each character the log escapes, a newline, a tab and
    /// two multi-byte characters; and an event with no message.
    fn corpus() {
        levels();
        tracing::info!("sub_fired  watch=w  count=1");
        let path = Path::new("/srv/a b/\x1b[31mred");
        tracing::info!(path = %path.display(), "a display field");
        tracing::info!(?path, "a debug field");
        tracing::info!(
            count = u64::MAX,
            signed = -42_i64,
            present = true,
            "bare integers and a bool"
        );
        tracing::info!(source = "cli", "a bare str");
        tracing::info!(mask = format_args!("{:#x}", 0x100), "bare arguments");
        for file in [Some("a.rs"), None] {
            tracing::info!(file = file.map(tracing::field::display), step = 3, "an option");
        }
        tracing::info!(
            "esc \x1b[31m bel \x07 bs \x08 ff \x0c del \x7f c1 \u{85}\u{9b} \
             nl \n tab \t é 日本"
        );
        tracing::info!(only = 1);
    }

    /// A log's writer that sends each line it is handed whole, as a log file's queue takes it.
    struct LineSender(Sender<Vec<u8>>);

    impl io::Write for &LineSender {
        fn write(&mut self, line: &[u8]) -> io::Result<usize> {
            let _ = self.0.send(line.to_vec());
            Ok(line.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// The lines `say`'s events wrote on a thread named `thread`, to a log of every level painted
    /// by `sty`: each the one write its event made, its time taken out by [`untimed`].
    fn lines(thread: &str, sty: Styler, say: fn()) -> Vec<String> {
        let (said, heard) = channel::unbounded();
        let (log, _) = subscriber(LogLevel::Trace, LineSender(said), sty);
        thread::Builder::new()
            .name(thread.to_owned())
            // A scoped default is its thread's alone: the thread that says the events sets it.
            .spawn(move || tracing::dispatcher::with_default(&log, say))
            .expect("the thread starts")
            .join()
            .expect("the thread says its events");
        heard
            .try_iter()
            .map(|line| untimed(&String::from_utf8(line).expect("a line is UTF-8")))
            .collect()
    }

    /// `line` with its time taken out, once the time is checked for its shape: RFC 3339 to the
    /// microsecond, the 27 characters `{:.6}` writes a `Timestamp` as, ending in the line's first
    /// `Z`.
    fn untimed(line: &str) -> String {
        let end = line.find('Z').expect("a line holds its time") + 1;
        let (before, time) = line[..end].split_at(end - 27);
        let at: Timestamp = time.parse().expect("the time is RFC 3339");
        assert_eq!(format!("{at:.6}"), time, "the time to the microsecond: {line:?}");
        [before, &line[end..]].concat()
    }

    /// A log file's lines carry no colour, whatever stderr is.
    #[test]
    fn a_log_files_lines_carry_no_colour() {
        let tmp = TempDir::new().expect("tempdir");
        let path = tmp.path().join("specter.log");
        let cfg = LogConfig {
            level: LogLevel::Info,
            destination: LogDestination::File,
            path: Some(path.clone()),
        };
        let (log, _, _guard) = build(&cfg).expect("the log file opens");
        tracing::dispatcher::with_default(&log, || tracing::warn!(count = 1, "a warning"));
        // Read again until the writer, on a thread of its own, has written the line.
        let deadline = Instant::now() + Duration::from_secs(10);
        let text = loop {
            let text = fs::read_to_string(&path).expect("the log file");
            if text.contains("a warning") || Instant::now() > deadline {
                break text;
            }
            thread::sleep(Duration::from_millis(10));
        };
        assert!(text.contains(" WARN "), "the line is written: {text:?}");
        assert!(!text.contains('\x1b'), "a log file's line carries no colour: {text:?}");
    }

    #[test]
    fn open_failure_error_includes_path() {
        // ENOENT on the parent directory should surface a message that names the offending log path,
        // not just "No such file or directory" — operators need to see which file failed.
        let cfg = LogConfig {
            level: LogLevel::Info,
            destination: LogDestination::File,
            path: Some(PathBuf::from("/nonexistent-parent-x9z/specter.log")),
        };
        let err = build(&cfg).expect_err("nonexistent parent should fail");
        let msg = err.to_string();
        assert!(
            msg.contains("/nonexistent-parent-x9z/specter.log"),
            "error message must contain the path; got: {msg}",
        );
    }

    #[test]
    fn each_level_is_the_finest_line_the_log_takes() {
        let (log, handle, _) = build(&LogConfig::default()).expect("stderr's log builds");
        // With one subscriber built, tracing rebuilds each callsite's interest through the default
        // of the thread that sets the level (tracing-core `callsite.rs` `Rebuilder::JustOne`), so
        // each level is set where it is read.
        tracing::dispatcher::with_default(&log, || {
            let takes = || {
                [
                    tracing::enabled!(Level::ERROR),
                    tracing::enabled!(Level::WARN),
                    tracing::enabled!(Level::INFO),
                    tracing::enabled!(Level::DEBUG),
                    tracing::enabled!(Level::TRACE),
                ]
            };
            assert_eq!(takes(), [true, true, true, false, false], "the level built, info");
            for (level, taken) in [
                (LogLevel::Error, [true, false, false, false, false]),
                (LogLevel::Warn, [true, true, false, false, false]),
                (LogLevel::Info, [true, true, true, false, false]),
                (LogLevel::Debug, [true, true, true, true, false]),
                (LogLevel::Trace, [true, true, true, true, true]),
            ] {
                handle.set_level(level);
                assert_eq!(takes(), taken, "{level:?}");
            }
        });
    }

    /// Each line the [`corpus`] says on a thread named `main` is its time, RFC 3339 to the
    /// microsecond, then its level, its thread, its target and its fields, its message first: each
    /// part after one space, the level right-aligned five wide, and a character of the message a
    /// terminal acts on written as its escape.
    #[test]
    fn a_line_is_its_time_level_thread_target_and_fields() {
        let said = lines("main", Styler::Plain, corpus);
        let expected: Vec<String> = [
            (" ERROR", " an error's message"),
            ("  WARN", " a warning's message"),
            ("  INFO", " an info's message"),
            (" DEBUG", " a debug's message"),
            (" TRACE", " a trace's message"),
            ("  INFO", " sub_fired  watch=w  count=1"),
            ("  INFO", " a display field path=/srv/a b/\x1b[31mred"),
            ("  INFO", " a debug field path=\"/srv/a b/\\u{1b}[31mred\""),
            (
                "  INFO",
                " bare integers and a bool count=18446744073709551615 signed=-42 present=true",
            ),
            ("  INFO", " a bare str source=\"cli\""),
            ("  INFO", " bare arguments mask=0x100"),
            ("  INFO", " an option file=a.rs step=3"),
            ("  INFO", " an option step=3"),
            (
                "  INFO",
                " esc \\x1b[31m bel \\x07 bs \\x08 ff \\x0c del \\x7f c1 \\u{85}\\u{9b} \
                 nl \n tab \t é 日本",
            ),
            ("  INFO", " only=1"),
        ]
        .map(|(level, fields)| format!("{level} main {TARGET}:{fields}\n"))
        .into();
        assert_eq!(said, expected);
    }

    /// Painted, a line's time, its target and the target's `:` are dim, its level word wears the
    /// level's hue with the pad inside the paint, and a field's key is italic and its `=` dim.
    #[test]
    fn a_painted_line_hues_its_level_and_dims_its_time_and_target() {
        let said = lines("main", Styler::Active, || {
            levels();
            tracing::info!(count = 1, "a field");
        });
        let expected: Vec<String> = [
            ("\x1b[31mERROR\x1b[0m", " an error's message"),
            ("\x1b[33m WARN\x1b[0m", " a warning's message"),
            ("\x1b[32m INFO\x1b[0m", " an info's message"),
            ("\x1b[34mDEBUG\x1b[0m", " a debug's message"),
            ("\x1b[35mTRACE\x1b[0m", " a trace's message"),
            ("\x1b[32m INFO\x1b[0m", " a field \x1b[3mcount\x1b[0m\x1b[2m=\x1b[0m1"),
        ]
        .map(|(level, fields)| {
            format!("\x1b[2m\x1b[0m {level} main \x1b[2m{TARGET}\x1b[0m\x1b[2m:\x1b[0m{fields}\n")
        })
        .into();
        assert_eq!(said, expected);
    }

    /// A `main` line once a thread with a longer name, `act-pool`, has logged: its thread column is
    /// its thread's name alone, whatever names were logged before it.
    #[test]
    fn a_main_line_once_act_pool_has_logged() {
        lines("act-pool", Styler::Plain, || tracing::info!("the pool's line"));
        let said = lines("main", Styler::Plain, || tracing::info!("an info's message"));
        assert_eq!(said, [format!("  INFO main {TARGET}: an info's message\n")]);
    }
}
