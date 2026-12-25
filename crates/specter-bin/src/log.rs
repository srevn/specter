//! The daemon's log: the subscriber every line reaches, the handle a reload reaches it through, and
//! the guard that stops a log file's writer. [`line`](mod@line) renders a line's bytes and
//! [`file`](mod@file) writes them to a log file; on stderr a line is written as it is logged, with
//! no thread and no queue.

mod file;
mod line;

use crate::ipc::render::style::{self, Stream, Styler};
use file::LogWriter;
use specter_config::{ColorWhen, LogArgs, LogConfig, LogLevel};
use std::cell::Cell;
use std::io::{self, Write as _};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::SystemTime;
use tracing::level_filters::LevelFilter;
use tracing::{Dispatch, Event, Metadata, Subscriber, span};

/// The running log, as the daemon's start and its reloads reach it.
#[derive(Debug)]
pub(crate) struct LogHandle {
    /// What the command line says of the log, which stands over every file's `[log]`.
    args: LogArgs,
    level: Arc<AtomicLevel>,
    /// Where the log is a file, its writer.
    writer: Option<LogWriter>,
}

impl LogHandle {
    /// The finest line the log takes.
    pub(crate) fn level(&self) -> LevelFilter {
        self.level.load()
    }

    /// The file the log goes to; none where it goes to stderr.
    pub(crate) fn path(&self) -> Option<&Path> {
        self.writer.as_ref().map(LogWriter::path)
    }

    /// Take the `[log]` of a file the daemon takes, the command line's words over it.
    ///
    /// Its level is the log's from here, and so governs what is said of the rest of the file. Its
    /// path waits for a restart: each take that would have the log go elsewhere than it goes says so.
    pub(crate) fn take(&self, config: &LogConfig) {
        let (level, path) = self.args.unwrap_or(config);
        if self.level.store(level) {
            // tracing keeps each callsite's interest as the level before gave it, until asked again.
            tracing::callsite::rebuild_interest_cache();
            tracing::info!(new_level = %self.level(), "log level updated");
        }
        if path != self.path() {
            tracing::error!(
                new_path = path.map(|path| tracing::field::display(path.display())),
                "log path change is not hot-reloadable; restart specter to apply",
            );
        }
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
pub(crate) struct LogGuard {
    /// Where the log is a file, its writer.
    writer: Option<LogWriter>,
}

impl Drop for LogGuard {
    fn drop(&mut self) {
        if let Some(writer) = &self.writer {
            writer.stop();
        }
    }
}

/// [`build`] the log and install it for every thread: once a process.
pub(crate) fn init(args: LogArgs, config: &LogConfig) -> io::Result<(LogHandle, LogGuard)> {
    let (subscriber, handle, guard) = build(args, config)?;
    tracing::dispatcher::set_global_default(subscriber).map_err(io::Error::other)?;
    Ok((handle, guard))
}

/// The log of a daemon whose command line says `args` and whose file says `config`, not installed:
/// its subscriber, the handle the driver takes, and the guard that stops a log file's writer. A log
/// file is opened here, so a path that cannot be opened fails the start with an error that names it.
pub(crate) fn build(
    args: LogArgs, config: &LogConfig,
) -> io::Result<(Dispatch, LogHandle, LogGuard)> {
    let (level, path) = args.unwrap_or(config);
    let level = Arc::new(AtomicLevel::new(level));
    let (subscriber, writer) = match path {
        None => {
            let styler = style::resolve(ColorWhen::Auto, Stream::Stderr);
            let log = Log { level: Arc::clone(&level), writer: io::stderr(), styler };
            (Dispatch::new(log), None)
        }
        Some(path) => {
            let (writer, queue) = file::spawn_writer(path)?;
            let log = Log { level: Arc::clone(&level), writer: queue, styler: Styler::Plain };
            (Dispatch::new(log), Some(writer))
        }
    };
    let handle = LogHandle { args, level, writer: writer.clone() };
    Ok((subscriber, handle, LogGuard { writer }))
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

    /// Store `level`: whether it is another than the last.
    fn store(&self, level: LogLevel) -> bool {
        // Relaxed: the rebuild that follows a store loads the level on the thread that stored it. A
        // callsite another thread registers meanwhile may cache either level whatever the ordering,
        // for tracing computes a callsite's interest and stores it in two steps.
        let index = Self::index(level);
        self.0.swap(index, Ordering::Relaxed) != index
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
    styler: Styler,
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
        line::render(&mut line, SystemTime::now(), &thread::current(), event, self.styler);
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
    use crate::testkit::MockLog;
    use crossbeam::channel::{self, Sender};
    use jiff::Timestamp;
    use std::fs;
    use std::time::{Duration, Instant};
    use tempfile::TempDir;
    use tracing::Level;

    /// The target of every line the tests say: the module they say their events in.
    const TARGET: &str = "specter_bin::log::tests";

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
        tracing::info!("watch_fired  watch=w  count=1");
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
    /// by `styler`: each the one write its event made, its time taken out by [`untimed`].
    fn lines(thread: &str, styler: Styler, say: fn()) -> Vec<String> {
        let (said, heard) = channel::unbounded();
        let level = Arc::new(AtomicLevel::new(LogLevel::Trace));
        let log = Dispatch::new(Log { level, writer: LineSender(said), styler });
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

    /// A log file's lines carry no colour, whatever stderr is; and the guard holds the file's writer,
    /// which the exit waits for.
    #[test]
    fn a_log_files_lines_carry_no_colour() {
        let temp_dir = TempDir::new().expect("tempdir");
        let path = temp_dir.path().join("specter.log");
        let config = LogConfig { path: Some(path.clone()), ..LogConfig::default() };
        let (log, _, guard) = build(LogArgs::default(), &config).expect("the log file opens");
        assert!(guard.writer.is_some(), "the exit waits for the file's writer");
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
        let config = LogConfig {
            path: Some("/nonexistent-parent-x9z/specter.log".into()),
            ..LogConfig::default()
        };
        let error = build(LogArgs::default(), &config).expect_err("nonexistent parent should fail");
        let message = error.to_string();
        assert!(
            message.contains("/nonexistent-parent-x9z/specter.log"),
            "error message must contain the path; got: {message}",
        );
    }

    #[test]
    fn each_level_is_the_finest_line_the_log_takes() {
        let (log, handle, _) =
            build(LogArgs::default(), &LogConfig::default()).expect("stderr's log builds");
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
                handle.take(&LogConfig { level, ..LogConfig::default() });
                assert_eq!(takes(), taken, "{level:?}");
            }
        });
    }

    /// What `handle` says as it takes `config`.
    fn take(handle: &LogHandle, config: &LogConfig) -> Vec<(Level, String)> {
        let log = MockLog::default();
        tracing::subscriber::with_default(log.clone(), || handle.take(config));
        log.take_lines()
    }

    /// A take moves the level where the file asks for another, and says so. The path it never moves:
    /// it says so at each take whose file has the log go elsewhere, to a file or to stderr, and no
    /// more once a file names the one it goes to.
    #[test]
    fn a_take_moves_the_level_and_says_a_path_it_cannot_move() {
        let temp_dir = TempDir::new().expect("tempdir");
        let running = Some(temp_dir.path().join("specter.log"));
        let config = LogConfig { level: LogLevel::Info, path: running.clone() };
        let (_, handle, _guard) = build(LogArgs::default(), &config).expect("the log file opens");
        let moved = || vec![(Level::INFO, "log level updated".to_owned())];
        let stays = || {
            let line = "log path change is not hot-reloadable; restart specter to apply";
            vec![(Level::ERROR, line.to_owned())]
        };
        let elsewhere = Some("/elsewhere/specter.log".into());
        for (level, path, said) in [
            (LogLevel::Info, &running, vec![]),
            (LogLevel::Debug, &running, moved()),
            (LogLevel::Debug, &elsewhere, stays()),
            (LogLevel::Debug, &elsewhere, stays()),
            (LogLevel::Debug, &None, stays()),
            (LogLevel::Debug, &running, vec![]),
        ] {
            let config = LogConfig { level, path: path.clone() };
            assert_eq!(take(&handle, &config), said, "{config:?}");
        }
        assert_eq!((handle.level(), handle.path()), (LevelFilter::DEBUG, running.as_deref()));
    }

    /// The command line's words stand over every file's: whatever a take is handed, the log neither
    /// moves nor says that it cannot.
    #[test]
    fn a_take_moves_nothing_the_command_line_says() {
        let temp_dir = TempDir::new().expect("tempdir");
        let path = temp_dir.path().join("specter.log");
        let args = LogArgs { level: Some(LogLevel::Warn), path: Some(path.clone()) };
        let config =
            LogConfig { level: LogLevel::Debug, path: Some("/elsewhere/specter.log".into()) };
        let (_, handle, _guard) = build(args, &config).expect("the log file opens");
        assert_eq!(take(&handle, &config), []);
        assert_eq!(take(&handle, &LogConfig::default()), []);
        assert_eq!((handle.level(), handle.path()), (LevelFilter::WARN, Some(&*path)));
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
            ("  INFO", " watch_fired  watch=w  count=1"),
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
