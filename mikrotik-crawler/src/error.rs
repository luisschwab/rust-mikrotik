// SPDX-License-Identifier: MIT OR Apache-2.0

//! Crawler error and retry classification types.

use core::error;
use core::fmt;
use core::time::Duration;
use std::io;
use std::io::ErrorKind;

use mikrotik_client::Error as ClientError;
use mikrotik_types::target::TargetError;
use mikrotik_types::topology::InferredDeviceFailure;
use serde::Deserialize;
use serde::Serialize;

/// Errors returned by crawler operations.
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

    /// A filesystem or process I/O operation failed.
    Io(io::Error),

    /// A target address from the input or a neighbor row could not be used.
    InvalidTarget {
        /// Address that failed validation.
        address: String,
        /// Human-readable validation error.
        message: String,
    },

    /// A target could not be constructed.
    Target(TargetError),
}

/// Retry-relevant category for a crawler failure.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum FailureKind {
    /// `RouterOS` rejected the configured credentials.
    InvalidCredentials,
    /// The authenticated user lacks permission to execute a command.
    PermissionDenied,
    /// The TLS peer omitted its certificate or failed identity verification.
    TlsCertificate,
    /// The TLS handshake failed for another reason.
    TlsHandshake,
    /// The API TCP port refused the connection.
    ApiRefused,
    /// The target network cannot be reached.
    NetworkUnreachable,
    /// A connect or command operation timed out.
    Timeout,
    /// The peer reset the connection.
    ConnectionReset,
    /// Any other failure.
    #[default]
    Other,
}

impl FailureKind {
    /// Only transient connectivity failures qualify for automatic retry.
    #[must_use]
    pub const fn is_retryable(self) -> bool {
        matches!(
            self,
            Self::ApiRefused | Self::NetworkUnreachable | Self::Timeout | Self::ConnectionReset
        )
    }
}

/// Classified target failure. The message is for display only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetFailure {
    /// Older reports contained only an error message.
    #[serde(default)]
    pub kind: FailureKind,
    /// Exact API command when the failure occurred during command execution.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    /// Human-readable diagnostic, preserved under the original report key.
    #[serde(rename = "error")]
    pub message: String,
}

impl TargetFailure {
    /// Record a category and its independently formatted diagnostic.
    pub fn new(kind: FailureKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            command: None,
            message: message.into(),
        }
    }

    /// Share topology classification between continuous and one-shot crawls.
    #[must_use]
    pub const fn inferred(&self) -> InferredDeviceFailure {
        match self.kind {
            FailureKind::InvalidCredentials => InferredDeviceFailure::WrongCredentials,
            FailureKind::ApiRefused => InferredDeviceFailure::ApiRefused,
            FailureKind::PermissionDenied
            | FailureKind::TlsCertificate
            | FailureKind::TlsHandshake
            | FailureKind::NetworkUnreachable
            | FailureKind::Timeout
            | FailureKind::ConnectionReset
            | FailureKind::Other => InferredDeviceFailure::Unreachable,
        }
    }
}

impl From<&Error> for TargetFailure {
    fn from(error: &Error) -> Self {
        let command = match error {
            Error::Client(client) => client.command(),
            Error::CommandTimeout { command, .. } | Error::RequiredEndpointEmpty { command } => Some(command.as_str()),
            _ => None,
        };
        Self {
            kind: error.failure_kind(),
            command: command.map(str::to_owned),
            message: error.to_string(),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if f.alternate() {
            match self.failure_kind() {
                FailureKind::InvalidCredentials => return f.write_str("Invalid Credentials"),
                FailureKind::ApiRefused => return f.write_str("API Refused Connection"),
                FailureKind::NetworkUnreachable => return f.write_str("Network Unreachable"),
                FailureKind::Timeout => {
                    return match self.timeout_duration() {
                        Some(duration) => write!(f, "Timed Out After {} seconds", duration.as_secs()),
                        None => f.write_str("Timed Out"),
                    };
                }
                FailureKind::ConnectionReset => return f.write_str("Connection Reset"),
                FailureKind::PermissionDenied => return f.write_str("Permission Denied"),
                FailureKind::TlsCertificate => return f.write_str("TLS Certificate Verification Failed"),
                FailureKind::TlsHandshake => return f.write_str("TLS Handshake Failed"),
                FailureKind::Other => {}
            };
        }

        match self {
            Self::Client(error) => write!(f, "{error}"),
            Self::CommandTimeout { command, duration } => {
                write!(f, "RouterOS command {command} exceeded {duration:?}")
            }
            Self::RequiredEndpointEmpty { command } => {
                write!(f, "required RouterOS command {command} returned no rows")
            }
            Self::Io(error) => write!(f, "{error}"),
            Self::InvalidTarget { address, message } => {
                write!(f, "invalid target address {address:?}: {message}")
            }
            Self::Target(error) => write!(f, "target error: {error}"),
        }
    }
}

impl error::Error for Error {
    fn source(&self) -> Option<&(dyn error::Error + 'static)> {
        match self {
            Self::Client(error) => Some(error),
            Self::Io(error) => Some(error),
            Self::CommandTimeout { .. } | Self::RequiredEndpointEmpty { .. } | Self::InvalidTarget { .. } => None,
            Self::Target(error) => Some(error),
        }
    }
}

impl From<ClientError> for Error {
    fn from(error: ClientError) -> Self {
        Self::Client(error)
    }
}

impl From<TargetError> for Error {
    fn from(error: TargetError) -> Self {
        Self::Target(error)
    }
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl Error {
    /// Return the retry-relevant failure category.
    #[must_use]
    pub fn failure_kind(&self) -> FailureKind {
        match self {
            Self::Client(error) if error.is_authentication_failure() => FailureKind::InvalidCredentials,
            Self::Client(ClientError::PermissionDenied { .. }) => FailureKind::PermissionDenied,
            Self::Client(error) if error.is_certificate_failure() => FailureKind::TlsCertificate,
            Self::Client(ClientError::Tls(_)) => FailureKind::TlsHandshake,
            Self::Client(ClientError::ConnectionClosed { .. }) => FailureKind::ConnectionReset,
            Self::CommandTimeout { .. } | Self::Client(ClientError::Timeout { .. }) => FailureKind::Timeout,
            _ => match self.io_error().map(io::Error::kind) {
                Some(ErrorKind::ConnectionRefused) => FailureKind::ApiRefused,
                Some(ErrorKind::HostUnreachable | ErrorKind::NetworkUnreachable | ErrorKind::NetworkDown) => {
                    FailureKind::NetworkUnreachable
                }
                Some(ErrorKind::TimedOut | ErrorKind::WouldBlock) => FailureKind::Timeout,
                Some(
                    ErrorKind::ConnectionReset
                    | ErrorKind::ConnectionAborted
                    | ErrorKind::BrokenPipe
                    | ErrorKind::NotConnected
                    | ErrorKind::UnexpectedEof,
                ) => FailureKind::ConnectionReset,
                _ => FailureKind::Other,
            },
        }
    }

    /// Return the configured deadline for a structured timeout failure.
    fn timeout_duration(&self) -> Option<Duration> {
        match self {
            Self::CommandTimeout { duration, .. } => Some(*duration),
            Self::Client(error) => error.timeout_duration(),
            Self::RequiredEndpointEmpty { .. } | Self::Io(_) | Self::InvalidTarget { .. } | Self::Target(_) => None,
        }
    }

    /// Return the wrapped I/O error, if any.
    fn io_error(&self) -> Option<&io::Error> {
        match self {
            Self::Client(error) => error.transport_error(),
            Self::Io(error) => Some(error),
            Self::CommandTimeout { .. }
            | Self::RequiredEndpointEmpty { .. }
            | Self::InvalidTarget { .. }
            | Self::Target(_) => None,
        }
    }
}

/// Result type used by this crate.
pub type Result<T> = core::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use std::error::Error as _;

    use super::*;

    #[test]
    fn alternate_display_formats_structured_timeout_reason() {
        let error = Error::CommandTimeout {
            command: "/system/resource/print".to_owned(),
            duration: Duration::from_secs(5),
        };

        assert_eq!(format!("{error:#}"), "Timed Out After 5 seconds");
    }

    #[test]
    fn alternate_display_formats_compact_connection_reason() {
        let error = Error::Io(io::Error::from(ErrorKind::ConnectionRefused));

        assert_eq!(format!("{error:#}"), "API Refused Connection");
    }

    #[test]
    fn command_timeout_display_includes_the_exact_command() {
        let error = Error::CommandTimeout {
            command: "/ip/firewall/filter/print".to_owned(),
            duration: Duration::from_secs(15),
        };

        assert_eq!(
            format!("{error}"),
            "RouterOS command /ip/firewall/filter/print exceeded 15s"
        );
    }

    #[test]
    fn retry_classification_covers_every_failure_kind() {
        for (kind, expected, alternate) in [
            (
                ErrorKind::ConnectionRefused,
                FailureKind::ApiRefused,
                "API Refused Connection",
            ),
            (
                ErrorKind::NetworkUnreachable,
                FailureKind::NetworkUnreachable,
                "Network Unreachable",
            ),
            (ErrorKind::TimedOut, FailureKind::Timeout, "Timed Out"),
            (
                ErrorKind::ConnectionReset,
                FailureKind::ConnectionReset,
                "Connection Reset",
            ),
            (ErrorKind::BrokenPipe, FailureKind::ConnectionReset, "Connection Reset"),
        ] {
            let error = Error::Io(io::Error::from(kind));
            assert_eq!(error.failure_kind(), expected);
            assert_eq!(format!("{error:#}"), alternate);
        }
    }

    #[test]
    fn client_timeout_and_transport_errors_are_classified() {
        let timeout = Error::from(ClientError::Timeout {
            operation: "connect",
            duration: Duration::from_secs(4),
        });
        assert_eq!(timeout.failure_kind(), FailureKind::Timeout);
        assert_eq!(format!("{timeout:#}"), "Timed Out After 4 seconds");

        for (kind, expected) in [
            (ErrorKind::ConnectionRefused, FailureKind::ApiRefused),
            (ErrorKind::NetworkUnreachable, FailureKind::NetworkUnreachable),
            (ErrorKind::ConnectionReset, FailureKind::ConnectionReset),
        ] {
            let error = Error::from(ClientError::Transport {
                command: None,
                source: io::Error::from(kind),
            });
            assert_eq!(error.failure_kind(), expected);
        }
    }

    #[test]
    fn ordinary_display_and_sources_cover_non_client_variants() {
        let empty = Error::RequiredEndpointEmpty {
            command: "/system/identity/print".to_owned(),
        };
        assert_eq!(
            empty.to_string(),
            "required RouterOS command /system/identity/print returned no rows"
        );
        assert_eq!(format!("{empty:#}"), empty.to_string());
        assert!(empty.source().is_none());

        let invalid = Error::InvalidTarget {
            address: "invalid".to_owned(),
            message: "not an address".to_owned(),
        };
        assert_eq!(
            invalid.to_string(),
            "invalid target address \"invalid\": not an address"
        );
        assert_eq!(format!("{invalid:#}"), invalid.to_string());

        let target = Error::from(TargetError::InvalidAddress);
        assert_eq!(
            target.to_string(),
            "target error: device address must be an IP address or IP:port"
        );
        assert!(target.source().is_some());

        let io_error = Error::from(io::Error::from(ErrorKind::BrokenPipe));
        assert!(io_error.source().is_some());
        let client = Error::from(ClientError::Tls(io::Error::other("handshake")));
        assert!(client.source().is_some());
    }

    #[test]
    fn invalid_target_is_classified_as_other() {
        let error = Error::InvalidTarget {
            address: "invalid".to_owned(),
            message: "bad".to_owned(),
        };
        assert_eq!(error.failure_kind(), FailureKind::Other);
    }
}
