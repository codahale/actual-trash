//! Command-line adapter for the offline Messages API and durable Keys client.
#![forbid(unsafe_code)]

mod args;
mod commands;
mod config;
mod files;
mod hardware;
mod messages;
#[cfg(test)]
mod properties;
#[cfg(any(test, feature = "fuzzing"))]
#[doc(hidden)]
pub mod scenarios;

use actual_trash_client::{Error as MessageError, thin::Error as StoreError};
use clap::Parser;
use std::{
    io,
    process::ExitCode,
    time::{SystemTime, UNIX_EPOCH},
};

type Result<T> = std::result::Result<T, Error>;

#[derive(Debug)]
struct Error(u8, String);

impl Error {
    fn local(message: impl Into<String>) -> Self {
        Self(1, message.into())
    }
    fn usage(message: impl Into<String>) -> Self {
        Self(2, message.into())
    }
    fn reject(message: impl Into<String>) -> Self {
        Self(3, message.into())
    }
    fn online(message: impl Into<String>) -> Self {
        Self(4, message.into())
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::local(e.to_string())
    }
}

impl From<StoreError> for Error {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::Configuration | StoreError::InvalidNickname => Self::usage(e.to_string()),
            StoreError::Transport(_) | StoreError::Http(_) => Self::online(e.to_string()),
            StoreError::InvalidEvent
            | StoreError::InvalidProof
            | StoreError::InvalidResponse
            | StoreError::InvalidBackup
            | StoreError::Restricted
            | StoreError::Revoked
            | StoreError::UnknownOwner
            | StoreError::NoPendingPublication
            | StoreError::ContactConflict
            | StoreError::UncheckedContact(_)
            | StoreError::MissingReceiver
            | StoreError::KeyMismatch
            | StoreError::SigningKeyConflict
            | StoreError::OperatorKey => Self::reject(e.to_string()),
            _ => Self::local(e.to_string()),
        }
    }
}

impl From<MessageError> for Error {
    fn from(e: MessageError) -> Self {
        match e {
            MessageError::Message(actual_trash_messages::Error::Io(e)) => Self::from(e),
            MessageError::Message(actual_trash_messages::Error::Signing(reason)) => {
                Self::local(reason)
            }
            MessageError::Revoked(id) => {
                Self::reject(format!("authenticated signer {id} is revoked"))
            }
            _ => Self::reject(e.to_string()),
        }
    }
}

fn now() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|time| time.as_secs())
}

/// Parse process arguments and run a single client operation.
pub fn run() -> ExitCode {
    let args = args::Cli::parse();
    match commands::execute(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(Error(code, message)) => {
            eprintln!("actual-trash: {message}");
            ExitCode::from(code)
        }
    }
}
