//! Operator-IPC verb dispatch: each request parsed, and answered by its verb, which hands its
//! response back to the one loop that queues it.
//!
//! A verb that takes a name begins by finding what has it: `disable`, `enable` and `absorb` a block
//! of the config file, on or off ([`EngineDriver::find_block`]); a subscribe a watch the engine holds
//! ([`EngineDriver::find_watch`]); and `show` either, a block that is off first. A name that finds
//! none is refused there, in the same words whichever verb asked.

use super::conns::StreamFilter;
use super::project;
use crate::driver::EngineDriver;
use crate::driver::reload::ReloadRefusal;
use crate::ipc::framing::parse_strict;
use crate::ipc::protocol::{
    DisabledSource, ErrorCode, RequestRefusal, ResponsePayload, WireRequest,
};
use specter_config::WatchBlock;
use specter_core::{DiagnosticTag, ReloadTrigger};
use specter_engine::{Input, Moment, WatchAccount};
use specter_sensor::{FsWatcher, Prober};
use std::time::Duration;

impl RequestRefusal {
    /// What each verb that moves the engine is refused with once a stop has begun.
    fn shutting_down() -> Self {
        Self {
            code: ErrorCode::ShuttingDown,
            error: "daemon shutting down; mutating verbs refused".into(),
        }
    }
}

impl From<ReloadRefusal<'_>> for RequestRefusal {
    fn from(refusal: ReloadRefusal<'_>) -> Self {
        match refusal {
            ReloadRefusal::ShuttingDown => Self::shutting_down(),
            ReloadRefusal::Config(file) => {
                Self { code: ErrorCode::ReloadRefused, error: file.to_string() }
            }
        }
    }
}

impl<W: FsWatcher, P: Prober> EngineDriver<W, P> {
    /// Serve the clients for this tick: answer the next request of each, where one is due, write
    /// what the tick queued for each, its steps' lines and the responses ([`super::Hub::flush`]),
    /// and take one more in ([`super::Hub::accept`]).
    ///
    /// What a client is told knows of every change made before it connected: it is taken in as a
    /// tick's last act, and answered by a later one, which begins by draining the watcher
    /// ([`Self::tick`]).
    pub(in crate::driver) fn serve_clients(&mut self, now: Moment) {
        for (client, request) in self.hub.take_requests() {
            let response =
                self.on_request(client, &request, now).unwrap_or_else(ResponsePayload::Err);
            // Queued before anything more is said: a client this request subscribed is sent its ack
            // first.
            self.hub.conn_mut(client).respond(&response);
        }
        self.hub.flush();
        // Last, once the ended have gone: a client that closes and dials again finds its old place
        // free. What it asks is the next tick's.
        self.hub.accept(now.instant);
    }

    /// Do what `client` asks in `request`, and hand its response back.
    ///
    /// The parse is strict ([`parse_strict`]): a misspelt key (`{"op":"subscribe","names":"build"}`)
    /// is refused as a line that is no JSON is.
    ///
    /// Once a stop has begun `disable`, `enable` and `absorb` are refused here, and a reload by the
    /// reload itself, whatever asked for it ([`Self::reload`]): the engine is winding down with the
    /// actuator. The verbs that read, and a subscribe, which moves nothing of the engine's, are
    /// answered still, so a client can follow the stop.
    fn on_request(
        &mut self, client: usize, request: &[u8], now: Moment,
    ) -> Result<ResponsePayload, RequestRefusal> {
        let request = parse_strict(request).map_err(|error| RequestRefusal {
            code: ErrorCode::Malformed,
            error: format!("json parse: {error}"),
        })?;
        if self.is_stopping()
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
            WireRequest::Status => Ok(ResponsePayload::Status(Box::new(project::status(
                &self.engine,
                &self.loader,
                self.start_wall,
                self.hub.socket_path(),
                self.watcher.lend().count(),
                now,
            )))),
            WireRequest::List => {
                Ok(ResponsePayload::List(project::list(&self.engine, &self.loader)))
            }
            WireRequest::Show { name } => self.on_show(&name, now),
            WireRequest::Subscribe { name, tags } => {
                self.on_subscribe(client, name.as_deref(), tags)
            }
            WireRequest::Reload => self.on_reload(now),
            WireRequest::Disable { name } => self.on_disable(&name, now),
            WireRequest::Enable { name } => self.on_enable(&name, now),
            WireRequest::Absorb { name, duration_ms } => self.on_absorb(&name, duration_ms, now),
        }
    }

    /// The operator's watch `name` names, a match among them ([`project::watch`]); or why there is
    /// none: its block is off, and by whose word, or nothing has the name.
    fn find_watch(&self, name: &str) -> Result<WatchAccount<'_>, RequestRefusal> {
        project::watch(&self.engine, name).ok_or_else(|| {
            let block = self.loader.current_config().blocks().get(name);
            let (code, error) = match block.and_then(|block| self.loader.disabled_source(block)) {
                Some(DisabledSource::Runtime) => {
                    (ErrorCode::Disabled, format!("{name} is off, by specter disable"))
                }
                Some(DisabledSource::Toml) => {
                    (ErrorCode::Disabled, format!("{name} is off in the file (enabled = false)"))
                }
                None => (ErrorCode::UnknownWatch, format!("no watch named {name}")),
            };
            RequestRefusal { code, error }
        })
    }

    /// The block `name` names, on or off, for a verb that moves what it declares; or why there is
    /// none: a match has the name, which its dynamic watch's block declares, or nothing does.
    fn find_block(&self, name: &str) -> Result<&WatchBlock, RequestRefusal> {
        self.loader.current_config().blocks().get(name).ok_or_else(|| match self.find_watch(name) {
            Ok(watch) => RequestRefusal {
                code: ErrorCode::IsAMatch,
                error: format!(
                    "{name} is a match of the dynamic watch {}; address the watch by its own name",
                    watch.name().block(),
                ),
            },
            Err(refusal) => refusal,
        })
    }

    /// Tell of the watch `name` names and of its block, or, where that is off, by whose word, and
    /// of it all the same: an operator asks by it what the config has under a name, so a block that
    /// is off is an answer here and no refusal.
    fn on_show(&self, name: &str, now: Moment) -> Result<ResponsePayload, RequestRefusal> {
        let show = if let Some(block) = self.loader.current_config().blocks().get(name)
            && let Some(source) = self.loader.disabled_source(block)
        {
            project::show_disabled(&block.request, source)
        } else {
            project::show_attached(self.find_watch(name)?, now.instant)
        };
        Ok(ResponsePayload::Show(show))
    }

    /// Subscribe `client` to the lines about the watch `name`, one the engine holds now, or to every
    /// line where it names none, under `tags` ([`StreamFilter`]).
    fn on_subscribe(
        &mut self, client: usize, name: Option<&str>, tags: Vec<DiagnosticTag>,
    ) -> Result<ResponsePayload, RequestRefusal> {
        let watch = name.map(|name| self.find_watch(name)).transpose()?;
        let filter = StreamFilter { watch: watch.map(|watch| watch.name().clone()), tags };
        self.hub.conn_mut(client).subscribe(filter).map_err(|_| RequestRefusal {
            code: ErrorCode::AlreadySubscribed,
            error: "conn already in subscribe mode".into(),
        })?;
        Ok(ResponsePayload::Ok)
    }

    /// Reload the config file, for an operator ([`Self::reload`]).
    fn on_reload(&mut self, now: Moment) -> Result<ResponsePayload, RequestRefusal> {
        self.reload(ReloadTrigger::Ipc, now)?;
        Ok(ResponsePayload::Ok)
    }

    /// Hold the block `name` off until `enable`, and step the engine to the watches then wanted.
    /// One that is off already is held off by this word too: one the file holds off then stays off
    /// once the file enables it.
    fn on_disable(&mut self, name: &str, now: Moment) -> Result<ResponsePayload, RequestRefusal> {
        let name = self.find_block(name)?.request.name.clone();
        self.loader.disable(name);
        self.step_watches(now);
        Ok(ResponsePayload::Ok)
    }

    /// Take back `disable`'s word on the block `name`, and step the engine to the watches then
    /// wanted. What comes of that (a watch waiting for its path) is the stream's to say, and not
    /// the response's.
    ///
    /// The answer is what the name then is: where the file holds the block off, the word is taken
    /// back all the same, and the refusal says that the file's stands.
    fn on_enable(&mut self, name: &str, now: Moment) -> Result<ResponsePayload, RequestRefusal> {
        self.find_block(name)?;
        self.loader.enable(name);
        self.step_watches(now);
        self.find_watch(name)?;
        Ok(ResponsePayload::Ok)
    }

    /// Arm a window on each tree the watch `name` runs on, its own or that of each match a dynamic
    /// watch holds: the next change that would run it there, one already settling among them, is
    /// taken in and does not run it. The window stands for `duration_millis`, however long, or for
    /// one `settle` and one change where that is none.
    ///
    /// A watch that is off, or a dynamic one that holds no match, arms nothing and is answered as
    /// one that does: refused, it would stop an `absorb && rsync` where nothing is there to run on
    /// the copy, or where the rsync is what makes the matches.
    fn on_absorb(
        &mut self, name: &str, duration_millis: Option<u64>, now: Moment,
    ) -> Result<ResponsePayload, RequestRefusal> {
        let watch = self.find_block(name)?.request.name.clone();
        let duration = duration_millis.map(Duration::from_millis);
        self.step(Input::ArmAbsorb { watch, duration }, now);
        Ok(ResponsePayload::Ok)
    }
}
