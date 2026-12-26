//! Operator-IPC verb dispatch: each request parsed, and answered by its verb, which hands its
//! response back to the one loop that queues it.

use super::conns::StreamFilter;
use super::hub::ReadOutcome;
use super::project;
use crate::driver::EngineDriver;
use crate::driver::reload::ReloadRefusal;
use crate::ipc::framing::parse_strict;
use crate::ipc::protocol::{ReloadTrigger, ResponsePayload, WireErrorCode, WireRequest};
use compact_str::CompactString;
use mio::Token;
use specter_core::{DiagnosticTag, WatchId};
use specter_engine::{Input, WatchAccount};
use specter_sensor::{FsWatcher, Prober};
use std::time::{Duration, Instant};

/// Why a request was refused, as its client is told.
struct RequestRefusal {
    code: WireErrorCode,
    error: String,
}

impl RequestRefusal {
    /// What each verb that moves the engine is refused with once a stop has begun.
    fn shutting_down() -> Self {
        Self {
            code: WireErrorCode::ShuttingDown,
            error: "daemon shutting down; mutating verbs refused".into(),
        }
    }
}

impl From<ReloadRefusal> for RequestRefusal {
    fn from(refusal: ReloadRefusal) -> Self {
        match refusal {
            ReloadRefusal::ShuttingDown => Self::shutting_down(),
            ReloadRefusal::Config(error) => {
                Self { code: WireErrorCode::ReloadRefused, error: error.to_string() }
            }
        }
    }
}

impl From<RequestRefusal> for ResponsePayload {
    fn from(RequestRefusal { code, error }: RequestRefusal) -> Self {
        Self::Err { code, error }
    }
}

impl<W: FsWatcher, P: Prober> EngineDriver<W, P> {
    /// Drain the per-conn readiness this tick into IPC verb dispatches.
    ///
    /// Walks every per-conn Token in `read_tokens`, asks the [`super::Hub`] to pull bytes off the
    /// kernel buffer into LF-delimited line chunks, and dispatches each line through
    /// [`Self::on_request`]. The two termination semantics are distinguished by the [`ReadOutcome`]
    /// return:
    ///
    /// - [`ReadOutcome::PeerGone`] (EOF or unrecoverable read error) ⇒ unconditional
    ///   [`super::Hub::terminate_conn`]. Any pending write-queue bytes are wasted because the peer's
    ///   read end has closed.
    /// - [`ReadOutcome::Continue`] ⇒ pair with [`super::Hub::try_terminate_if_idle`]. The read drain
    ///   may have armed `close_after_flush` (oversize line, or over-cap read accumulator); the
    ///   handler loop may have enqueued response bytes; the queue state at this point is the conn's
    ///   settled state for the tick. If armed AND empty, the conn terminates inline. If armed AND
    ///   non-empty, [`super::Hub::drain_writable`] handles the terminate on the flush edge.
    ///
    /// A read-side `Err` from the Hub is the "no conn for token" shape — a tick-body bug that
    /// nonetheless terminates the (presumably already-gone) conn defensively.
    ///
    /// Write-side termination (peer-gone observed during a `drain_writable` call, or a
    /// `close_after_flush` that flushed cleanly) lives on the tick's WRITABLE pass — that pass
    /// terminates directly via [`super::Hub::terminate_conn`] because it doesn't need any IPC handler
    /// state.
    pub(in crate::driver) fn drain_ipc_lines(&mut self, read_tokens: &[Token], now: Instant) {
        for &token in read_tokens {
            // Per-conn line buffer — re-allocated each loop iteration because the line bytes are
            // consumed by serde during dispatch (no benefit to reuse). `Vec<Vec<u8>>` keeps the
            // line-framing explicit; `Vec<u8>` would force a re-scan for LFs at every dispatch.
            let mut lines: Vec<Vec<u8>> = Vec::new();
            let outcome = match self.ipc.read_conn_into_lines(token, &mut lines) {
                Ok(o) => o,
                Err(error) => {
                    tracing::debug!(?token, ?error, "ipc read pipeline failed; closing conn");
                    self.ipc.terminate_conn(token);
                    continue;
                }
            };
            for line in lines {
                let response =
                    self.on_request(token, &line, now).unwrap_or_else(ResponsePayload::from);
                // Queued before anything more is said: a client this request subscribed is sent its
                // ack first.
                let _ = self.ipc.enqueue_response(token, &response);
            }
            match outcome {
                ReadOutcome::Continue => {
                    // Handler loop above may have pushed response bytes into the queue; the close-arm
                    // may have been set by the read drain's oversize-line guard.
                    // try_terminate_if_idle resolves the four combinations into the right action.
                    self.ipc.try_terminate_if_idle(token);
                }
                ReadOutcome::PeerGone => {
                    self.ipc.terminate_conn(token);
                }
            }
        }
    }

    /// Do what the client of `token` asks in `line`, and hand its response back.
    ///
    /// The parse is strict ([`parse_strict`]): a misspelt key (`{"op":"subscribe","names":"build"}`)
    /// is refused as a line that is no JSON is.
    ///
    /// Once a stop has begun `disable`, `enable` and `absorb` are refused here, and a reload by the
    /// reload itself, whatever asked for it ([`Self::reload`]): the engine is winding down with the
    /// actuator. The verbs that read, and a subscribe, which moves nothing of the engine's, are
    /// answered still, so a client can follow the stop.
    fn on_request(
        &mut self, token: Token, line: &[u8], now: Instant,
    ) -> Result<ResponsePayload, RequestRefusal> {
        let line = line.strip_suffix(b"\n").expect("framing invariant: line carries trailing LF");
        let request = parse_strict(line).map_err(|error| RequestRefusal {
            code: WireErrorCode::Malformed,
            error: format!("json parse: {error}"),
        })?;
        if self.first_termination.is_some()
            && matches!(
                request,
                WireRequest::Disable { .. }
                    | WireRequest::Enable { .. }
                    | WireRequest::Absorb { .. }
            )
        {
            return Err(RequestRefusal::shutting_down());
        }
        match request {
            WireRequest::Status => Ok(ResponsePayload::Status(project::status(
                &self.engine,
                &self.driver_state,
                &self.loader,
                self.reactor.watcher().count(),
                now,
            ))),
            WireRequest::List => Ok(ResponsePayload::List(project::list(
                &self.engine,
                &self.driver_state,
                &self.loader,
            ))),
            WireRequest::Show { name } => Ok(ResponsePayload::Show(project::show(
                &self.engine,
                &self.driver_state,
                &self.loader,
                &name,
                now,
            ))),
            WireRequest::Subscribe { name, tags } => {
                self.on_subscribe(token, name.as_deref(), tags)
            }
            WireRequest::Reload => self.on_reload(now),
            WireRequest::Disable { name } => self.on_disable(name, now),
            WireRequest::Enable { name } => self.on_enable(&name, now),
            WireRequest::Absorb { name, duration_ms } => self.on_absorb(&name, duration_ms, now),
        }
    }

    /// The watch `name` names, or that no watch of the operator's holds it ([`project::watch`]).
    fn find_watch(&self, name: &str) -> Result<WatchAccount<'_>, RequestRefusal> {
        project::watch(&self.engine, name).ok_or_else(|| RequestRefusal {
            code: WireErrorCode::UnknownWatch,
            error: format!("no watch named {name}"),
        })
    }

    /// The number of the declared watch `name` names, a dynamic one among them, for a verb that moves
    /// it. A match is not declared: its refusal names the dynamic watch it is of.
    fn admit_watch(&self, name: &str) -> Result<WatchId, RequestRefusal> {
        let watch = self.find_watch(name)?;
        let Some(template) = watch.template() else {
            return Ok(watch.id());
        };
        Err(RequestRefusal {
            code: WireErrorCode::MintedWatchNoOp,
            error: format!(
                "{name} is a match of the dynamic watch {}; address the watch by its own name",
                template.name(),
            ),
        })
    }

    /// Subscribe the client of `token` to the lines about the watch `name`, or to every line where
    /// it names none, under `tags` ([`StreamFilter`]). Its ack carries the watch's number.
    fn on_subscribe(
        &mut self, token: Token, name: Option<&str>, tags: Vec<DiagnosticTag>,
    ) -> Result<ResponsePayload, RequestRefusal> {
        let watch = name.map(|name| self.find_watch(name).map(WatchAccount::id)).transpose()?;
        self.ipc
            .conn_mut(token)
            .expect("a connection stands while its lines are answered")
            .subscribe(StreamFilter { watch, tags })
            .map_err(|_| RequestRefusal {
                code: WireErrorCode::AlreadySubscribed,
                error: "conn already in subscribe mode".into(),
            })?;
        Ok(ResponsePayload::SubscribeAck { id: watch })
    }

    /// Reload the config file, for an operator ([`Self::reload`]).
    fn on_reload(&mut self, now: Instant) -> Result<ResponsePayload, RequestRefusal> {
        self.reload(ReloadTrigger::Ipc, now)?;
        Ok(ResponsePayload::Ok)
    }

    /// Have the loader hold the watch `name` off, and step the engine to the watches it wants, which
    /// lack it.
    ///
    /// Whether the loader holds the name off already is asked before [`Self::admit_watch`]: the
    /// engine holds no watch by such a name, so the admission would answer that none has it.
    fn on_disable(
        &mut self, name: CompactString, now: Instant,
    ) -> Result<ResponsePayload, RequestRefusal> {
        if self.loader.disabled_runtime().contains(name.as_str()) {
            return Err(RequestRefusal {
                code: WireErrorCode::NotDisabled,
                error: "already disabled at runtime".into(),
            });
        }
        self.admit_watch(&name)?;
        self.loader.disable(name);
        self.step_watches(now);
        Ok(ResponsePayload::Ok)
    }

    /// Have the loader hold the watch `name` off no longer, and step the engine to the watches it
    /// wants, which hold it again. What comes of that (a watch waiting for its path) is the stream's
    /// to say, and not the response's.
    ///
    /// The override goes though the file holds the block off as well (`enabled = false`): the watches
    /// wanted are then as they were, and nothing is stepped.
    fn on_enable(&mut self, name: &str, now: Instant) -> Result<ResponsePayload, RequestRefusal> {
        if !self.loader.enable(name) {
            return Err(RequestRefusal {
                code: WireErrorCode::NotDisabled,
                error: "not disabled at runtime".into(),
            });
        }
        if self.loader.current_config().disabled().contains(name) {
            return Err(RequestRefusal {
                code: WireErrorCode::TomlDisabled,
                error: "runtime override cleared, but the watch is not active in the current TOML \
                        (enabled = false); edit config and reload to re-attach"
                    .into(),
            });
        }
        self.step_watches(now);
        Ok(ResponsePayload::Ok)
    }

    /// Arm a window on each tree the watch `name` runs on, its own or that of each match a dynamic
    /// watch holds: the next change that would run it there, one already settling among them, is
    /// taken in and does not run it. The window stands for `duration_millis`, however long, or for
    /// one `settle` and one change where that is none.
    ///
    /// A dynamic watch that holds no match arms nothing and is answered as one that does: refused,
    /// it would stop an `absorb && rsync` where the rsync is what makes the matches.
    fn on_absorb(
        &mut self, name: &str, duration_millis: Option<u64>, now: Instant,
    ) -> Result<ResponsePayload, RequestRefusal> {
        let watch = self.admit_watch(name)?;
        let duration = duration_millis.map(Duration::from_millis);
        self.step(Input::ArmAbsorb { watch, duration }, now);
        Ok(ResponsePayload::Ok)
    }
}
