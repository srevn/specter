//! A log file and the thread that writes it.
//!
//! A log file is its writer thread's alone, for its whole life. Three ends of one bounded queue reach
//! it, and it takes their orders in the order they were given: the subscriber's, which hands it each
//! line and never waits; the handle's, which asks a reopen; the guard's, which asks the stop.

use crossbeam::channel::{self, Receiver, Sender};
use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Write as _};
use std::iter;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

/// How many lines a log file's queue holds, about 1–2 MB at most: at info level the daemon writes a
/// few lines a run, so only a stalled disk fills it, and a debug or trace burst on a healthy disk
/// is written long before.
const QUEUED_LINES: usize = 8_192;

/// How long the exit waits for a log file's writer to write what is queued: a hung disk, a stalled
/// network mount, holds the exit no longer, and what is still queued then is lost.
const EXIT_WAIT: Duration = Duration::from_secs(1);

/// Open the log file at `path` and start its writer on a thread of its own: the writer's end, which
/// the handle and the guard order through, and the queue the subscriber hands its lines to. A path
/// that cannot be opened fails here, with an error that names it, and so does a thread that cannot
/// be started, with one that says so.
pub(super) fn spawn_writer(path: &Path) -> io::Result<(LogWriter, LogQueue)> {
    let file = open_log(path)?;
    let path: Arc<Path> = path.into();
    let (writer, orders) = channel::bounded(QUEUED_LINES);
    let dropped = Arc::new(AtomicU64::new(0));
    thread::Builder::new()
        .name("log-writer".into())
        .spawn({
            let (path, dropped) = (Arc::clone(&path), Arc::clone(&dropped));
            move || write_lines(&orders, &path, file, &dropped)
        })
        .map_err(|error| io::Error::new(error.kind(), format!("cannot start a thread: {error}")))?;
    Ok((LogWriter { path, writer: writer.clone() }, LogQueue { writer, dropped }))
}

/// What a log file's writer does next, in the order it was asked.
enum Order {
    /// Write one event's line.
    Line(Box<[u8]>),
    /// Open the path again, every line before written to the file the writer had.
    Reopen,
    /// Write every line before, flush, answer and end.
    Stop(Sender<()>),
}

/// A log file's writer as the handle and the guard reach it: the path it writes at, the reopen and
/// the stop.
#[derive(Clone, Debug)]
pub(super) struct LogWriter {
    path: Arc<Path>,
    writer: Sender<Order>,
}

impl LogWriter {
    /// The path the log file is opened at, by the start and by each reopen.
    pub(super) fn path(&self) -> &Path {
        &self.path
    }

    /// Have the writer open the log file again at its path, so a rotation can move it: a line logged
    /// before this lands in the file the writer had, a line logged after it in the file at the path.
    pub(super) fn reopen(&self) {
        // With the queue full this waits for a slot: a reopen the writer never took would write on
        // into a file the rotator then deletes. A stopped writer takes no order, and no line could
        // say so.
        let _ = self.writer.send(Order::Reopen);
    }

    /// Stop the writer once it has written the lines queued before, waiting at most [`EXIT_WAIT`].
    pub(super) fn stop(&self) {
        // One deadline for both waits: a slot in a full queue, then the writer's answer.
        let deadline = Instant::now() + EXIT_WAIT;
        let (answer, answered) = channel::bounded(1);
        if self.writer.send_deadline(Order::Stop(answer), deadline).is_ok() {
            let _ = answered.recv_deadline(deadline);
        }
    }
}

/// A log file's writer as the log takes it: each line queued for the writer thread, or dropped and
/// counted where the queue is full. The log, [`Log`](super::Log), hands each event's line over with
/// one `write_all`, so an order is a line.
pub(super) struct LogQueue {
    writer: Sender<Order>,
    /// The lines the full queue refused since the writer last said how many.
    dropped: Arc<AtomicU64>,
}

impl io::Write for &LogQueue {
    fn write(&mut self, line: &[u8]) -> io::Result<usize> {
        // Taken either way: the count is a dropped line's record, and `Log::event` has nowhere to
        // say a write's error.
        if self.writer.try_send(Order::Line(line.into())).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
        Ok(line.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A log file's writer, on a thread of its own: each order in its turn, the file flushed after each
/// batch, and then the lines the full queue dropped meanwhile said at warn, through the subscriber
/// like any line. A batch is what the queue held when the writer woke, so a storm that keeps it full
/// is said a queue's worth at a time.
///
/// A write that fails loses its line, and the line is not counted: on a full disk the count's own
/// line would fail and count again. What [`BufWriter`] holds goes out with its next flush. A reopen
/// that cannot open warns and writes on to the file the writer has. `Stop` is answered once its flush
/// is done, which is what [`LogWriter::stop`] waits for.
fn write_lines(orders: &Receiver<Order>, path: &Path, file: File, dropped: &AtomicU64) {
    let mut file = BufWriter::new(file);
    while let Ok(first) = orders.recv() {
        for order in iter::once(first).chain(orders.try_iter().take(orders.len())) {
            match order {
                Order::Line(line) => {
                    let _ = file.write_all(&line);
                }
                Order::Reopen => {
                    let _ = file.flush();
                    match open_log(path) {
                        Ok(next) => file = BufWriter::new(next),
                        Err(error) => tracing::warn!(
                            %error,
                            "log file reopen failed; keeping existing fd"
                        ),
                    }
                }
                Order::Stop(answer) => {
                    let _ = file.flush();
                    let _ = answer.send(());
                    return;
                }
            }
        }
        let _ = file.flush();
        let lost = dropped.swap(0, Ordering::Relaxed);
        if lost > 0 {
            tracing::warn!(dropped = lost, "log file fell behind");
        }
    }
}

/// Open the log file at `path` for appending; the error names the path, which the open's does not.
fn open_log(path: &Path) -> io::Result<File> {
    OpenOptions::new().create(true).append(true).open(path).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("failed to open log file `{}`: {error}", path.display()),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::render::style::Styler;
    use crate::log::{AtomicLevel, Log, LogGuard};
    use specter_config::LogLevel;
    use std::fs;
    use tempfile::TempDir;
    use tracing::Dispatch;

    /// Stop `writer` once it has written what was queued, waiting longer than its own stop would: a
    /// starved runner can outlast [`EXIT_WAIT`].
    fn stop(LogWriter { writer, .. }: &LogWriter) {
        let (answer, answered) = channel::bounded(1);
        writer.send(Order::Stop(answer)).expect("the writer takes its stop");
        answered.recv_timeout(Duration::from_secs(10)).expect("the writer answers its stop");
    }

    #[test]
    fn a_reopen_writes_the_lines_after_it_to_the_file_at_the_path() {
        let temp_dir = TempDir::new().expect("tempdir");
        let (path, rotated) =
            (temp_dir.path().join("specter.log"), temp_dir.path().join("specter.log.1"));
        let (writer, queue) = spawn_writer(&path).expect("the log file opens");
        (&queue).write_all(b"before the reopen\n").expect("a line is taken");
        fs::rename(&path, &rotated).expect("the rotator moves the file");
        writer.reopen();
        (&queue).write_all(b"after it\n").expect("a line is taken");
        stop(&writer);
        assert_eq!(fs::read_to_string(&rotated).expect("the rotated file"), "before the reopen\n");
        assert_eq!(fs::read_to_string(&path).expect("the file at the path"), "after it\n");
    }

    #[test]
    fn a_reopen_that_cannot_open_writes_on_to_the_file_it_had() {
        let temp_dir = TempDir::new().expect("tempdir");
        let (path, moved) =
            (temp_dir.path().join("specter.log"), temp_dir.path().join("specter.log.1"));
        let (writer, queue) = spawn_writer(&path).expect("the log file opens");
        fs::rename(&path, &moved).expect("the rotator moves the file");
        fs::create_dir(&path).expect("a directory takes its path");
        writer.reopen();
        (&queue).write_all(b"after the reopen\n").expect("a line is taken");
        stop(&writer);
        assert_eq!(fs::read_to_string(&moved).expect("the moved file"), "after the reopen\n");
    }

    #[test]
    fn a_full_queue_drops_a_line_and_the_writer_says_how_many() {
        let temp_dir = TempDir::new().expect("tempdir");
        let path = temp_dir.path().join("specter.log");
        let (writer, orders) = channel::bounded(1);
        let dropped = Arc::new(AtomicU64::new(0));
        let queue = LogQueue { writer, dropped: Arc::clone(&dropped) };
        for line in [&b"kept\n"[..], b"dropped\n"] {
            (&queue).write_all(line).expect("a line is taken either way");
        }
        assert_eq!(dropped.load(Ordering::Relaxed), 1, "the line the full queue refused");

        // The writer's body on this thread, where a log of the test's own hears it; the queue's one
        // sender gone, it ends once the queue is empty.
        drop(queue);
        let (said, heard) = channel::unbounded();
        let capture = Dispatch::new(Log {
            level: Arc::new(AtomicLevel::new(LogLevel::Info)),
            writer: LogQueue { writer: said, dropped: Arc::default() },
            styler: Styler::Plain,
        });
        tracing::dispatcher::with_default(&capture, || {
            write_lines(&orders, &path, open_log(&path).expect("the log file opens"), &dropped);
        });
        assert_eq!(fs::read_to_string(&path).expect("the log file"), "kept\n");
        assert_eq!(dropped.load(Ordering::Relaxed), 0, "the count is reset once said");
        let Ok(Order::Line(line)) = heard.try_recv() else { panic!("the writer says nothing") };
        let line = String::from_utf8_lossy(&line);
        assert!(line.ends_with(": log file fell behind dropped=1\n"), "{line:?}");
    }

    #[test]
    fn a_dropped_guard_waits_for_its_writer_up_to_exit_wait() {
        // Writers that never answer: one with room for the stop, one whose queue is full.
        let (room, _room_orders) = channel::bounded(1);
        let (full, _full_orders) = channel::bounded(1);
        full.send(Order::Reopen).expect("one order fills the queue");
        let (returned, returns) = channel::unbounded();
        let deadline = Instant::now() + 2 * EXIT_WAIT;
        for writer in [room, full] {
            let guard =
                LogGuard { writer: Some(LogWriter { path: Path::new("/").into(), writer }) };
            let returned = returned.clone();
            thread::spawn(move || {
                let stopping = Instant::now();
                drop(guard);
                let _ = returned.send(stopping.elapsed());
            });
        }
        for _ in 0..2 {
            let waited = returns.recv_deadline(deadline).expect("the drop returns");
            assert!(waited >= EXIT_WAIT, "the drop waits for its writer's answer: {waited:?}");
        }
    }
}
