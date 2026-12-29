// SPDX-License-Identifier: MIT OR Apache-2.0

//! Error and result types for QEMU runner operations.

use core::error;
use core::fmt;
use std::io;
use std::path::PathBuf;

use mikrotik_client::Error as ClientError;

/// Result type used by `mikrotik-qemu-runner`.
pub type Result<T> = core::result::Result<T, Error>;

/// Errors returned by `mikrotik-qemu-runner`.
#[derive(Debug)]
pub enum Error {
    /// A filesystem or process I/O operation failed.
    Io {
        /// Operation that failed.
        operation: &'static str,
        /// Relevant path, when the operation involved one.
        path: Option<PathBuf>,
        /// Underlying I/O error.
        source: io::Error,
    },

    /// A scenario or router configuration was invalid.
    Config(String),

    /// A scenario command succeeded but its response failed the declared postcondition.
    Assertion {
        /// Router whose response failed.
        router: String,
        /// Exact API command.
        command: String,
        /// Field names and counts only; response and expected values are redacted.
        message: String,
    },

    /// Independent fixture, sampling, or cleanup operations failed together.
    FixtureFailures {
        /// Owned router whose fixture failed.
        router: String,
        /// Structured failures, retaining every command and error category.
        failures: Vec<Self>,
    },

    /// A required host tool was unavailable or failed.
    Tool(String),

    /// `RouterOS` client operation failed.
    Client(ClientError),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io {
                operation,
                path,
                source,
            } => {
                if let Some(path) = path {
                    write!(f, "failed to {operation} {}: {source}", path.display())
                } else {
                    write!(f, "failed to {operation}: {source}")
                }
            }
            Self::Config(message) => write!(f, "QEMU runner configuration error: {message}"),
            Self::Assertion {
                router,
                command,
                message,
            } => write!(f, "router {router} assertion for {command}: {message}"),
            Self::FixtureFailures { router, failures } => {
                write!(f, "router {router} fixture failures")?;
                for failure in failures {
                    write!(f, "; {failure}")?;
                }
                Ok(())
            }
            Self::Tool(message) => write!(f, "QEMU runner host tool error: {message}"),
            Self::Client(error) => write!(f, "QEMU runner RouterOS client error: {error}"),
        }
    }
}

impl error::Error for Error {
    fn source(&self) -> Option<&(dyn error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Client(error) => Some(error),
            Self::FixtureFailures { failures, .. } => failures.first().map(|failure| failure as &dyn error::Error),
            Self::Config(_) | Self::Tool(_) | Self::Assertion { .. } => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(source: io::Error) -> Self {
        Self::Io {
            operation: "perform I/O operation",
            path: None,
            source,
        }
    }
}

impl From<ClientError> for Error {
    fn from(error: ClientError) -> Self {
        Self::Client(error)
    }
}

impl From<xshell::Error> for Error {
    fn from(error: xshell::Error) -> Self {
        Self::Tool(error.to_string())
    }
}

impl Error {
    /// Attach an operation and path to a filesystem error.
    pub(crate) fn io(operation: &'static str, path: impl Into<PathBuf>, source: io::Error) -> Self {
        Self::Io {
            operation,
            path: Some(path.into()),
            source,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error as _;
    use std::io::ErrorKind;

    use super::*;

    #[test]
    fn io_errors_include_optional_path_and_expose_sources() {
        let plain = Error::from(io::Error::new(ErrorKind::BrokenPipe, "closed"));
        assert_eq!(plain.to_string(), "failed to perform I/O operation: closed");
        assert!(plain.source().is_some());

        let contextual = Error::io(
            "read manifest",
            "scenario.toml",
            io::Error::new(ErrorKind::NotFound, "missing"),
        );
        assert_eq!(contextual.to_string(), "failed to read manifest scenario.toml: missing");
        assert!(contextual.source().is_some());
    }

    #[test]
    fn configuration_tool_and_client_errors_format_and_classify_sources() {
        let config = Error::Config("invalid".to_owned());
        assert_eq!(config.to_string(), "QEMU runner configuration error: invalid");
        assert!(config.source().is_none());

        let tool = Error::Tool("missing qemu".to_owned());
        assert_eq!(tool.to_string(), "QEMU runner host tool error: missing qemu");
        assert!(tool.source().is_none());

        let client = Error::from(ClientError::Tls(io::Error::other("handshake")));
        assert_eq!(
            client.to_string(),
            "QEMU runner RouterOS client error: RouterOS TLS error: handshake"
        );
        assert!(client.source().is_some());
    }

    #[test]
    fn fixture_failures_preserve_each_command_and_source() {
        let error = Error::FixtureFailures {
            router: "owned".to_owned(),
            failures: vec![
                Error::Client(ClientError::Timeout {
                    operation: "/interface/listen",
                    duration: core::time::Duration::from_secs(20),
                }),
                Error::Assertion {
                    router: "owned".to_owned(),
                    command: "/interface/bridge/remove".to_owned(),
                    message: "cleanup failed".to_owned(),
                },
            ],
        };
        assert!(error.to_string().contains("/interface/listen"));
        assert!(error.to_string().contains("/interface/bridge/remove"));
        assert!(error.source().is_some());
        if let Error::FixtureFailures { failures, .. } = error {
            assert!(matches!(failures[0], Error::Client(ClientError::Timeout { .. })));
            assert!(matches!(failures[1], Error::Assertion { .. }));
        } else {
            panic!("fixture failure category was lost");
        }
    }

    #[test]
    fn xshell_errors_convert_to_host_tool_errors() {
        let shell = xshell::Shell::new().unwrap();
        let error = shell.read_file("definitely-missing-file").unwrap_err();
        assert!(matches!(Error::from(error), Error::Tool(_)));
    }
}
