//! The daemon whole: each test spawns the built `specter` against a sandbox of its own and drives it
//! through its socket (`ipc`) or its config file (`reload`).

mod ipc;
mod reload;
