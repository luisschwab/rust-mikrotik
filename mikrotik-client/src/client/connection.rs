// SPDX-License-Identifier: MIT OR Apache-2.0

//! Connection attempts and bounded retry backoff.

use core::time::Duration;
use std::io::ErrorKind;
use std::sync::Arc;

use tokio::sync::Mutex;
use tokio::time::Instant;
use tokio::time::sleep;
use tokio::time::timeout;
use tracing::debug;

use super::Client;
use crate::builder::ClientBuilder;
use crate::error::Error;
use crate::error::Result;
use crate::transport::Session;

/// Default maximum time spent retrying transient connection failures.
pub(super) const CONNECT_RETRY_TIMEOUT: Duration = Duration::from_secs(120);
/// Maximum time allowed for one TCP/login attempt before retry backoff.
const CONNECT_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(10);
/// First delay used after a transient connection failure.
pub(super) const CONNECT_RETRY_INITIAL_DELAY: Duration = Duration::from_millis(250);
/// Maximum delay used by exponential connection backoff.
pub(super) const CONNECT_RETRY_MAX_DELAY: Duration = Duration::from_secs(5);

impl Client {
    /// Connect to a `RouterOS` device and complete the login handshake.
    ///
    /// # Errors
    ///
    /// Returns an error if TCP/TLS connection setup or `RouterOS` authentication
    /// fails. Transient transport errors are retried with exponential backoff
    /// before the final error is returned.
    pub async fn connect(config: ClientBuilder) -> Result<Self> {
        let started = Instant::now();
        let budget = config.connect_retry_timeout_or(CONNECT_RETRY_TIMEOUT);
        let attempt_timeout = config.connect_attempt_timeout_or(CONNECT_ATTEMPT_TIMEOUT);
        let retry_max_delay = config.connect_retry_max_delay_or(CONNECT_RETRY_MAX_DELAY);
        let mut delay = CONNECT_RETRY_INITIAL_DELAY.min(retry_max_delay);

        let session = loop {
            let attempt_started = Instant::now();
            let remaining = budget.saturating_sub(started.elapsed());
            match connect_attempt(&config, attempt_timeout.min(remaining)).await {
                Ok(session) => break session,
                Err(error) if is_transient_connect_error(&error) && started.elapsed() < budget => {
                    let attempt_elapsed = attempt_started.elapsed();
                    let sleep_for = delay.min(budget.saturating_sub(started.elapsed()));
                    if let Some(label) = &config.log_label {
                        debug!(
                            "{}: RouterOS API at socket={} not ready after {} seconds: {error}. Retrying in {:?}...",
                            label,
                            config.socket_address(),
                            attempt_elapsed.as_secs(),
                            sleep_for
                        );
                    } else {
                        debug!(
                            "RouterOS API at socket={} is not ready after {} seconds: {error}. Retrying in {:?}...",
                            config.socket_address(),
                            attempt_elapsed.as_secs(),
                            sleep_for
                        );
                    }
                    sleep(sleep_for).await;
                    // A caller may use the final refusal to opt into plaintext. Never
                    // substitute a previous refusal for a later handshake timeout.
                    if started.elapsed() >= budget {
                        return Err(error);
                    }
                    delay = next_connect_delay(delay, retry_max_delay);
                }
                Err(error) => return Err(error),
            }
        };

        Ok(Self::from_session(config, session))
    }

    /// Attempt TCP, TLS and login once, without retrying or sleeping.
    ///
    /// Use this when the caller manages retries. The configured attempt timeout still applies.
    ///
    /// # Errors
    ///
    /// Returns the connection, authentication or timeout error from this attempt.
    pub async fn connect_once(config: ClientBuilder) -> Result<Self> {
        let limit = config.connect_attempt_timeout_or(CONNECT_ATTEMPT_TIMEOUT);
        let session = connect_attempt(&config, limit).await?;
        Ok(Self::from_session(config, session))
    }

    /// Wrap an authenticated session regardless of the retry policy.
    fn from_session(config: ClientBuilder, session: Session) -> Self {
        Self {
            config,
            session: Arc::new(Mutex::new(session)),
        }
    }

    /// Return this client's connection configuration.
    pub fn config(&self) -> &ClientBuilder {
        &self.config
    }
}

/// Run one connection attempt within the remaining TCP/login budget.
pub(super) async fn connect_attempt(config: &ClientBuilder, limit: Duration) -> Result<Session> {
    let expired = || Error::Timeout {
        operation: "RouterOS connection attempt",
        duration: limit,
    };
    // Tokio polls a ready future even when the timeout is zero.
    if limit.is_zero() {
        return Err(expired());
    }
    timeout(limit, Session::connect(config)).await.map_err(|_| expired())?
}

/// Return whether a connect error is likely caused by an API service that is not ready yet.
pub(super) fn is_transient_connect_error(error: &Error) -> bool {
    match error {
        Error::Transport { source, .. } => matches!(
            source.kind(),
            ErrorKind::ConnectionRefused
                | ErrorKind::ConnectionReset
                | ErrorKind::ConnectionAborted
                | ErrorKind::NotConnected
                | ErrorKind::TimedOut
                | ErrorKind::WouldBlock
        ),
        Error::ConnectionClosed { .. } | Error::Timeout { .. } => true,
        Error::Connection { .. }
        | Error::Login(_)
        | Error::Tls(_)
        | Error::PermissionDenied { .. }
        | Error::UnsupportedCommand { .. }
        | Error::Trap { .. }
        | Error::Fatal { .. }
        | Error::Decode(_) => false,
    }
}

/// Return the next exponential connect retry delay.
pub(super) fn next_connect_delay(delay: Duration, max_delay: Duration) -> Duration {
    delay.saturating_mul(2).min(max_delay)
}
