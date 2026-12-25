//! Command-line interface to Actual Trash.
#![forbid(unsafe_code)]

mod args;
mod commands;
mod io;
mod keyring;
mod keys;
#[cfg(test)]
mod properties;

use std::{error::Error, process::ExitCode};

// cargo bolero instruments the CLI executable as well as its test harness.
#[cfg(fuzzing)]
use bolero as _;
use clap::Parser;

type Result<T> = std::result::Result<T, Box<dyn Error>>;

fn main() -> ExitCode {
    let cli = args::Cli::parse();
    match commands::run(cli.data_dir, cli.command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            io::diagnostic(format_args!("actual-trash: {err}"));
            ExitCode::FAILURE
        }
    }
}
