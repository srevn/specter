//! The error a sink at the engine's input answers.

/// What a sink at the engine's input answers once the engine's side of it is gone: no later send on
/// it succeeds.
#[derive(Debug)]
pub struct SendError;

impl std::fmt::Display for SendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("engine input consumer disconnected")
    }
}

impl std::error::Error for SendError {}
