//! The worker prober end to end, on a real file system: each module submits probes to a
//! `WorkerProber` and reads its answers off the channel the engine would.

mod basic;
mod cancel;
mod concurrency;
mod emfile;
mod recursive;
mod seam;
mod shutdown;
