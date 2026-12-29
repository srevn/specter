//! The socket between an operator and the daemon: where it is, and the daemon's bind of it
//! ([`resolve`], [`socket`]); the requests, the answers and the lines that cross it ([`protocol`],
//! [`wire`], [`framing`]); the verbs, which ask over it ([`client`]); and what they print, a line
//! in the words the daemon's log has for it too ([`render`]).
//!
//! The driver serves its clients ([`crate::driver`]), and uses this module; nothing here uses the
//! driver.

pub(crate) mod client;
pub(crate) mod framing;
pub(crate) mod protocol;
pub(crate) mod render;
pub(crate) mod resolve;
pub(crate) mod socket;
pub(crate) mod wire;
