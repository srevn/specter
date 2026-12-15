//! The log a test reads: [`MockLog`].

use std::fmt::Debug;
use std::sync::{Arc, Mutex};
use tracing::field::{Field, Visit};
use tracing::{Event, Level, Metadata, Subscriber, span};

/// A log that keeps each line it takes, as its level and its message, for a test to read.
#[derive(Clone, Default)]
pub(crate) struct MockLog(Arc<Mutex<Vec<(Level, String)>>>);

impl MockLog {
    /// The lines taken since the last take, in the order the log took them.
    pub(crate) fn take_lines(&self) -> Vec<(Level, String)> {
        std::mem::take(&mut self.0.lock().expect("one test thread"))
    }
}

/// An event's message, as the log's formatter writes it.
struct Message(String);

impl Visit for Message {
    fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
        if field.name() == "message" {
            self.0 = format!("{value:?}");
        }
    }
}

impl Subscriber for MockLog {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        true
    }

    fn event(&self, event: &Event<'_>) {
        let mut message = Message(String::new());
        event.record(&mut message);
        self.0.lock().expect("one test thread").push((*event.metadata().level(), message.0));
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
