// SPDX-License-Identifier: MIT OR Apache-2.0

//! Errors shared by live audit operations.

use core::error;
use core::fmt;
use core::time::Duration;
use std::io;

use mikrotik_client::Error as ClientError;
use mikrotik_crawler::error::Error as CollectionError;
use mikrotik_qemu_runner::Error as RunnerError;

/// Result of an audit operation.
pub type Result<T> = core::result::Result<T, Error>;

/// Failure to run an audit or verify an owned fixture.
#[derive(Debug)]
pub enum Error {
    /// A lower-level `RouterOS` client operation failed.
    Client(ClientError),

    /// A required `RouterOS` command exceeded its deadline.
    CommandTimeout {
        /// Exact `RouterOS` API command path.
        command: String,
        /// Configured command deadline.
        duration: Duration,
    },

    /// A required `RouterOS` endpoint returned no rows.
    RequiredEndpointEmpty {
        /// Exact `RouterOS` API command path.
        command: String,
    },

    /// An asserted native state transition or ownership postcondition did not match.
    StateMismatch {
        /// Exact `RouterOS` command whose postcondition failed.
        command: String,
        /// Value-free explanation of the failed contract.
        message: String,
    },

    /// A filesystem or process I/O operation failed.
    Io(io::Error),

    /// A guest or its scenario failed.
    Runner(Box<RunnerError>),
    /// Snapshot collection failed before reaching an endpoint.
    Snapshot(Box<CollectionError>),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Client(error) => write!(f, "{error}"),
            Self::CommandTimeout { command, duration } => write!(f, "RouterOS command {command} exceeded {duration:?}"),
            Self::RequiredEndpointEmpty { command } => {
                write!(f, "required RouterOS command {command} returned no rows")
            }
            Self::StateMismatch { command, message } => write!(f, "{command}: {message}"),
            Self::Io(error) => write!(f, "{error}"),
            Self::Runner(error) => write!(f, "{error}"),
            Self::Snapshot(error) => write!(f, "{error}"),
        }
    }
}

impl error::Error for Error {
    fn source(&self) -> Option<&(dyn error::Error + 'static)> {
        match self {
            Self::Client(error) => Some(error),
            Self::Io(error) => Some(error),
            Self::Runner(error) => Some(error.as_ref()),
            Self::Snapshot(error) => Some(error.as_ref()),
            Self::CommandTimeout { .. } | Self::RequiredEndpointEmpty { .. } | Self::StateMismatch { .. } => None,
        }
    }
}

impl From<ClientError> for Error {
    fn from(error: ClientError) -> Self {
        Self::Client(error)
    }
}

impl From<RunnerError> for Error {
    fn from(error: RunnerError) -> Self {
        Self::Runner(Box::new(error))
    }
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Preserve endpoint details without exposing the collector's error type in the audit API.
pub(crate) fn snapshot_error(error: CollectionError) -> Error {
    match error {
        CollectionError::Client(error) => Error::Client(error),
        CollectionError::CommandTimeout { command, duration } => Error::CommandTimeout { command, duration },
        CollectionError::RequiredEndpointEmpty { command } => Error::RequiredEndpointEmpty { command },
        CollectionError::Io(error) => Error::Io(error),
        other => Error::Snapshot(Box::new(other)),
    }
}

#[cfg(test)]
mod tests {
    use core::error::Error as _;

    use super::*;

    #[test]
    fn runner_failures_preserve_their_structured_source() {
        let error = Error::from(RunnerError::Config("missing guest".into()));
        assert!(
            matches!(error.source().unwrap().downcast_ref::<RunnerError>(), Some(RunnerError::Config(message)) if message == "missing guest")
        );
    }

    #[test]
    fn collection_deadlines_retain_the_command_and_duration() {
        let error = snapshot_error(CollectionError::CommandTimeout {
            command: "/system/resource/print".into(),
            duration: Duration::from_secs(5),
        });
        assert!(matches!(error, Error::CommandTimeout { command, duration }
            if command == "/system/resource/print" && duration == Duration::from_secs(5)));
    }
}
