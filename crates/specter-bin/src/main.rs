//! `specter` binary entry point — clap parse + delegate to [`specter_bin::run`].
//!
//! The rest is the library's: an integration test can link no binary, and the oracle takes its
//! stepped world from there.

use clap::Parser;
use specter_config::Cli;
use std::process::ExitCode;

fn main() -> ExitCode {
    let cli = Cli::parse();
    specter_bin::run(cli)
}
