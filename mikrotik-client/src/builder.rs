// SPDX-License-Identifier: MIT OR Apache-2.0

//! Connection configuration for binary `RouterOS` API sessions.

use core::time::Duration;

use mikrotik_types::target::Credentials;
use serde::Deserialize;
use serde::Serialize;

use crate::Result;
use crate::TlsPolicy;
use crate::TrustedCas;
use crate::tls::invalid_ca;

/// Default plaintext `RouterOS` API port.
pub const API_PORT: u16 = 8728;

/// Default TLS `RouterOS` API port.
pub const API_SSL_PORT: u16 = 8729;

/// `RouterOS` management service protocol.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Protocol {
    /// Plaintext `RouterOS` API service.
    Api,
    /// TLS `RouterOS` API service.
    #[default]
    ApiSsl,
}

impl Protocol {
    /// Return the default TCP port for this protocol.
    pub const fn default_port(self) -> u16 {
        match self {
            Self::Api => API_PORT,
            Self::ApiSsl => API_SSL_PORT,
        }
    }
}

/// Connection configuration for one `RouterOS` device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientBuilder {
    /// Device host name or IP address without a port.
    pub(crate) host: String,
    /// Device service port.
    pub(crate) port: u16,
    /// `RouterOS` management service protocol.
    pub(crate) protocol: Protocol,
    /// Verification policy applied to API-SSL sessions.
    pub(crate) tls_policy: TlsPolicy,
    /// Credentials used during the `RouterOS` login handshake.
    pub(crate) credentials: Credentials,
    /// Optional human-readable label used in client log events.
    pub(crate) log_label: Option<String>,
    /// Optional maximum time spent retrying transient connection failures.
    pub(crate) connect_retry_timeout: Option<Duration>,
    /// Optional maximum time spent in one TCP/login attempt.
    pub(crate) connect_attempt_timeout: Option<Duration>,
    /// Optional maximum delay between transient connection retries.
    pub(crate) connect_retry_max_delay: Option<Duration>,
}

impl ClientBuilder {
    /// Replace the credentials used for login.
    #[must_use]
    pub fn with_credentials(mut self, credentials: Credentials) -> Self {
        self.credentials = credentials;
        self
    }

    /// Optional label for connection logs.
    #[must_use]
    pub fn log_label(&self) -> Option<&str> {
        self.log_label.as_deref()
    }

    /// Configured connect retry timeout override.
    #[must_use]
    pub const fn connect_retry_timeout(&self) -> Option<Duration> {
        self.connect_retry_timeout
    }

    /// Configured connect attempt timeout override.
    #[must_use]
    pub const fn connect_attempt_timeout(&self) -> Option<Duration> {
        self.connect_attempt_timeout
    }

    /// Configured connect retry max delay override.
    #[must_use]
    pub const fn connect_retry_max_delay(&self) -> Option<Duration> {
        self.connect_retry_max_delay
    }

    /// Build client configuration using the protocol's default port.
    pub fn new(host: impl Into<String>, protocol: Protocol, credentials: Credentials) -> Self {
        Self {
            host: host.into(),
            port: protocol.default_port(),
            protocol,
            tls_policy: TlsPolicy::Verify,
            credentials,
            log_label: None,
            connect_retry_timeout: None,
            connect_attempt_timeout: None,
            connect_retry_max_delay: None,
        }
    }

    /// Target hostname or IP address.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Selected service port.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// Selected binary API transport.
    #[must_use]
    pub const fn protocol(&self) -> Protocol {
        self.protocol
    }

    /// Target login credentials.
    #[must_use]
    pub const fn credentials(&self) -> &Credentials {
        &self.credentials
    }

    /// Certificate verification policy for API-SSL.
    #[must_use]
    pub const fn tls_policy(&self) -> &TlsPolicy {
        &self.tls_policy
    }

    /// Replace the entire certificate policy, including any custom CAs. Plaintext API connections ignore this setting.
    #[must_use]
    pub fn with_tls_policy(mut self, policy: TlsPolicy) -> Self {
        self.tls_policy = policy;
        self
    }

    /// Add one or more PEM-encoded CA certificates to the current trust store.
    ///
    /// Enables verification even if [`TlsPolicy::Insecure`] was previously selected.
    /// Repeated calls accumulate trust anchors. [`TlsPolicy::VerifyOnly`] stays private to the supplied CAs.
    /// The server name is still checked.
    ///
    /// ```no_run
    /// # use mikrotik_client::{ClientBuilder, Protocol, types::target::Credentials};
    /// # fn example(credentials: Credentials) -> mikrotik_client::Result<()> {
    /// let ca = std::fs::read("router-ca.pem")?;
    /// let config = ClientBuilder::new("router.example.test", Protocol::ApiSsl, credentials)
    ///     .with_trusted_ca_pem(&ca)?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`Error::Tls`](crate::Error::Tls) for plaintext API, an empty bundle, or an invalid certificate.
    pub fn with_trusted_ca_pem(self, pem: &[u8]) -> Result<Self> {
        self.with_trust_anchors(TrustedCas::from_pem(pem)?)
    }

    /// Add a single DER-encoded CA certificate to the current trust store.
    ///
    /// Enables verification and accumulates anchors like [`Self::with_trusted_ca_pem`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Tls`](crate::Error::Tls) for plaintext API or an invalid certificate.
    pub fn with_trusted_ca_der(self, der: &[u8]) -> Result<Self> {
        self.with_trust_anchors(TrustedCas::from_der(der)?)
    }

    /// Adding explicit trust anchors always enables certificate verification.
    fn with_trust_anchors(mut self, roots: TrustedCas) -> Result<Self> {
        if self.protocol != Protocol::ApiSsl {
            return Err(invalid_ca("trusted CAs require API-SSL"));
        }
        self.tls_policy = match self.tls_policy {
            TlsPolicy::VerifyOnly(existing) => TlsPolicy::VerifyOnly(existing.merge(roots)),
            TlsPolicy::VerifyWith(existing) => TlsPolicy::VerifyWith(existing.merge(roots)),
            TlsPolicy::Verify | TlsPolicy::Insecure => TlsPolicy::VerifyWith(roots),
        };
        Ok(self)
    }

    /// Override the service port.
    #[must_use]
    pub fn with_port(mut self, port: u16) -> Self {
        self.port = port;
        self
    }

    /// Add a human-readable label to client log events.
    #[must_use]
    pub fn with_log_label(mut self, label: impl Into<String>) -> Self {
        self.log_label = Some(label.into());
        self
    }

    /// Override the maximum time spent retrying transient connection failures.
    #[must_use]
    pub fn with_connect_retry_timeout(mut self, timeout: Duration) -> Self {
        self.connect_retry_timeout = Some(timeout);
        self
    }

    /// Override the maximum time spent in one TCP/login attempt.
    #[must_use]
    pub fn with_connect_attempt_timeout(mut self, timeout: Duration) -> Self {
        self.connect_attempt_timeout = Some(timeout);
        self
    }

    /// Override the maximum delay between transient connection retries.
    #[must_use]
    pub fn with_connect_retry_max_delay(mut self, delay: Duration) -> Self {
        self.connect_retry_max_delay = Some(delay);
        self
    }

    /// Return the maximum time spent retrying transient connection failures.
    pub(crate) fn connect_retry_timeout_or(&self, default: Duration) -> Duration {
        self.connect_retry_timeout.unwrap_or(default)
    }

    /// Return the maximum time spent in one TCP/login attempt.
    pub(crate) fn connect_attempt_timeout_or(&self, default: Duration) -> Duration {
        self.connect_attempt_timeout.unwrap_or(default)
    }

    /// Return the maximum delay between transient connection retries.
    pub(crate) fn connect_retry_max_delay_or(&self, default: Duration) -> Duration {
        self.connect_retry_max_delay.unwrap_or(default)
    }

    /// Return the socket address string passed to the lower-level client.
    pub fn socket_address(&self) -> String {
        if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn credentials() -> Credentials {
        Credentials {
            username: "admin".to_owned(),
            password: Some("password".to_owned()),
        }
    }

    #[test]
    fn protocol_default_ports_match_routeros_services() {
        let config = ClientBuilder::new("router.example", Protocol::default(), credentials());
        assert_eq!(config.protocol(), Protocol::ApiSsl);
        assert_eq!(config.tls_policy(), &TlsPolicy::Verify);
        assert!(serde_json::from_str::<Protocol>(r#""ssh""#).is_err());
        assert_eq!(Protocol::Api.default_port(), API_PORT);
        assert_eq!(Protocol::ApiSsl.default_port(), API_SSL_PORT);
    }

    #[test]
    fn builder_builds_socket_address() {
        let config = ClientBuilder::new("192.0.2.1", Protocol::Api, credentials());
        assert_eq!(config.socket_address(), "192.0.2.1:8728");

        let config = ClientBuilder::new("2001:db8::1", Protocol::ApiSsl, credentials());
        assert_eq!(config.socket_address(), "[2001:db8::1]:8729");

        let config = ClientBuilder::new("router.local", Protocol::Api, credentials()).with_port(18728);
        assert_eq!(config.socket_address(), "router.local:18728");
    }

    #[test]
    fn builder_accepts_optional_log_label_and_connect_timeouts() {
        let config = ClientBuilder::new("192.0.2.1", Protocol::Api, credentials())
            .with_log_label("R1")
            .with_connect_retry_timeout(Duration::from_secs(300))
            .with_connect_attempt_timeout(Duration::from_secs(3))
            .with_connect_retry_max_delay(Duration::from_secs(2));

        assert_eq!(config.log_label.as_deref(), Some("R1"));
        assert_eq!(
            config.connect_retry_timeout_or(Duration::from_secs(120)),
            Duration::from_secs(300)
        );
        assert_eq!(
            config.connect_attempt_timeout_or(Duration::from_secs(5)),
            Duration::from_secs(3)
        );
        assert_eq!(
            config.connect_retry_max_delay_or(Duration::from_secs(5)),
            Duration::from_secs(2)
        );
    }
}
