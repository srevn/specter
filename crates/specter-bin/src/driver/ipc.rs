//! The daemon's end of the socket ([`crate::ipc`]): the clients it serves and what each connection
//! holds ([`hub`], [`conns`]), what each asks and is answered ([`dispatch`]), and what an answer
//! tells of the engine and the loader ([`project`]).

pub(super) mod conns;
pub(super) mod dispatch;
pub(super) mod hub;
pub(super) mod project;

pub(crate) use hub::Hub;
