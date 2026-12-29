// SPDX-License-Identifier: MIT OR Apache-2.0

//! `RouterOS` API connection policy for snapshot collection.

use core::future::Future;
use core::pin::Pin;
use core::time::Duration;
use std::io::ErrorKind;
use std::sync::Arc;
use std::time::Instant;

use mikrotik_client::Client;
use mikrotik_client::ClientBuilder;
use mikrotik_client::Error as ClientError;
use mikrotik_client::Protocol;
use mikrotik_client::TlsPolicy;
use mikrotik_common::warn_with_label;
use mikrotik_types::target::DeviceTarget;

use crate::CollectedSnapshot;
use crate::config::DEFAULT_COMMAND_TIMEOUT;
use crate::config::DEFAULT_CONNECT_TIMEOUT;
use crate::error::Error;
use crate::error::Result;
use crate::snapshot::RouterOsApiDiscoveryClient;

/// Boxed future returned by object-safe crawler connector traits.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Connected read-only discovery client.
pub trait DiscoveryClient: Send + Sync {
    /// Collect one read-only discovery snapshot.
    fn snapshot<'a>(&'a self, target_address: &'a str) -> BoxFuture<'a, Result<CollectedSnapshot>>;

    /// Collect the small, frequently sampled telemetry subset.
    fn telemetry<'a>(&'a self, target_address: &'a str) -> BoxFuture<'a, Result<crate::telemetry::TelemetrySnapshot>> {
        Box::pin(async move {
            let started = Instant::now();
            let snapshot = self.snapshot(target_address).await?;

            Ok(crate::telemetry::TelemetrySnapshot {
                target_address: snapshot.target_address,
                collected_at: snapshot.collected_at,
                collection_duration: started.elapsed(),
                resource: snapshot.snapshot.system.resource.data,
                health: snapshot.snapshot.system.health.data,
                interfaces: snapshot.snapshot.interface.interfaces.data,
            })
        })
    }
}

/// Connector for read-only snapshot clients.
pub trait SnapshotClientConnector: Send + Sync {
    /// Connect to one target.
    fn connect<'a>(&'a self, target: &'a DeviceTarget) -> BoxFuture<'a, Result<Arc<dyn DiscoveryClient>>>;

    /// Connect to one target with per-attempt timeout overrides.
    fn connect_with_timeouts<'a>(
        &'a self,
        target: &'a DeviceTarget,
        _connect_timeout: Duration,
        _command_timeout: Duration,
    ) -> BoxFuture<'a, Result<Arc<dyn DiscoveryClient>>> {
        self.connect(target)
    }
}

/// Default connector backed by `mikrotik-client`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouterOsApiConnector {
    /// `RouterOS` API transport protocol.
    protocol: Protocol,
    /// Whether to fall back from `api-ssl` to plaintext `api`.
    fallback_to_api: bool,
    /// Server authentication policy for encrypted sessions.
    tls_policy: TlsPolicy,
    /// Maximum time spent trying to connect to one target.
    connect_timeout: Duration,
    /// Maximum time spent waiting for one print command.
    command_timeout: Duration,
}

impl RouterOsApiConnector {
    /// Build a connector for the requested `RouterOS` API protocol.
    #[must_use]
    pub const fn new(protocol: Protocol) -> Self {
        Self {
            protocol,
            fallback_to_api: false,
            tls_policy: TlsPolicy::Verify,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            command_timeout: DEFAULT_COMMAND_TIMEOUT,
        }
    }

    /// Server authentication policy shared by API-SSL sessions.
    #[must_use]
    pub const fn tls_policy(&self) -> &TlsPolicy {
        &self.tls_policy
    }

    /// Replace the server authentication policy for API-SSL sessions.
    #[must_use]
    pub fn with_tls_policy(mut self, policy: TlsPolicy) -> Self {
        self.tls_policy = policy;
        self
    }

    /// Allow plaintext login only when the TLS port refuses the TCP connection.
    #[must_use]
    pub const fn with_api_fallback(mut self) -> Self {
        self.fallback_to_api = true;
        self
    }

    /// Override the maximum time spent trying to connect to one target.
    #[must_use]
    pub const fn with_connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// Override the maximum time spent waiting for one print command.
    #[must_use]
    pub const fn with_command_timeout(mut self, timeout: Duration) -> Self {
        self.command_timeout = timeout;
        self
    }
}

impl Default for RouterOsApiConnector {
    fn default() -> Self {
        Self::new(Protocol::ApiSsl)
    }
}

impl SnapshotClientConnector for RouterOsApiConnector {
    fn connect<'a>(&'a self, target: &'a DeviceTarget) -> BoxFuture<'a, Result<Arc<dyn DiscoveryClient>>> {
        self.connect_with_timeouts(target, self.connect_timeout, self.command_timeout)
    }

    fn connect_with_timeouts<'a>(
        &'a self,
        target: &'a DeviceTarget,
        connect_timeout: Duration,
        command_timeout: Duration,
    ) -> BoxFuture<'a, Result<Arc<dyn DiscoveryClient>>> {
        Box::pin(async move {
            match self
                .connect_with_protocol(target, self.protocol, connect_timeout, command_timeout)
                .await
            {
                Ok(client) => Ok(client),
                Err(error)
                    if self.fallback_to_api
                        && self.protocol == Protocol::ApiSsl
                        && is_api_ssl_fallback_error(&error) =>
                {
                    warn_with_label!(
                        target.address,
                        "api-ssl connection failed; falling back to api: {error}"
                    );
                    self.connect_with_protocol(target, Protocol::Api, connect_timeout, command_timeout)
                        .await
                }
                Err(error) => Err(error),
            }
        })
    }
}

impl RouterOsApiConnector {
    /// Apply the shared trust policy only to encrypted attempts.
    fn client_builder(&self, target: &DeviceTarget, protocol: Protocol, connect_timeout: Duration) -> ClientBuilder {
        let builder = builder_from_target(target, protocol, connect_timeout);
        match protocol {
            Protocol::ApiSsl => builder.with_tls_policy(self.tls_policy.clone()),
            Protocol::Api => builder,
        }
    }

    /// Open one binary API connection using an explicit protocol.
    async fn connect_with_protocol(
        &self,
        target: &DeviceTarget,
        protocol: Protocol,
        connect_timeout: Duration,
        command_timeout: Duration,
    ) -> Result<Arc<dyn DiscoveryClient>> {
        let builder = self.client_builder(target, protocol, connect_timeout);
        // The crawler owns the attempt budget and backoff for each target.
        let client = Client::connect_once(builder).await?;
        Ok(Arc::new(RouterOsApiDiscoveryClient {
            client,
            command_timeout,
        }) as Arc<dyn DiscoveryClient>)
    }
}

/// Build a connection builder from a target address.
pub fn builder_from_target(target: &DeviceTarget, protocol: Protocol, connect_timeout: Duration) -> ClientBuilder {
    let host = target.address.ip().to_string();
    let port = target.address.port();
    let port = port_for_protocol_attempt(port, protocol);
    ClientBuilder::new(host, protocol, target.credentials.clone())
        .with_port(port)
        .with_connect_retry_timeout(connect_timeout)
        .with_connect_attempt_timeout(connect_timeout)
}

/// Choose the TCP port for one protocol attempt.
fn port_for_protocol_attempt(port: u16, protocol: Protocol) -> u16 {
    match (port, protocol) {
        (8728, Protocol::ApiSsl) => Protocol::ApiSsl.default_port(),
        (8729, Protocol::Api) => Protocol::Api.default_port(),
        _ => port,
    }
}

/// Never downgrade an established connection after a TLS or login failure.
fn is_api_ssl_fallback_error(error: &Error) -> bool {
    matches!(error, Error::Client(ClientError::Transport { command: None, source }) if source.kind() == ErrorKind::ConnectionRefused)
}

#[cfg(test)]
mod tests {
    use std::io;

    use mikrotik_client::TrustedCas;
    use mikrotik_types::target::Credentials;
    use tokio::io::AsyncReadExt as _;
    use tokio::net::TcpListener;
    use tokio::time::timeout;

    use super::*;
    use crate::FailureKind;

    fn target(address: &str) -> DeviceTarget {
        DeviceTarget {
            address: address.parse().unwrap(),
            credentials: Credentials {
                username: "observer".to_owned(),
                password: Some("secret".to_owned()),
            },
        }
    }

    #[test]
    fn connector_defaults_and_timeout_builders_are_explicit() {
        let connector = RouterOsApiConnector::default();
        assert_eq!(connector.protocol, Protocol::ApiSsl);
        assert!(!connector.fallback_to_api);
        assert_eq!(connector.tls_policy, TlsPolicy::Verify);
        assert_eq!(connector.connect_timeout, DEFAULT_CONNECT_TIMEOUT);
        assert_eq!(connector.command_timeout, DEFAULT_COMMAND_TIMEOUT);

        let connector = RouterOsApiConnector::new(Protocol::Api)
            .with_api_fallback()
            .with_connect_timeout(Duration::from_secs(2))
            .with_command_timeout(Duration::from_secs(3));
        assert_eq!(connector.protocol, Protocol::Api);
        assert!(connector.fallback_to_api);
        assert_eq!(connector.connect_timeout, Duration::from_secs(2));
        assert_eq!(connector.command_timeout, Duration::from_secs(3));
    }

    #[test]
    fn custom_trust_reaches_only_encrypted_attempts() {
        let ca = include_bytes!("../../mikrotik-client/tests/fixtures/router-ca.pem");
        let policy = TlsPolicy::VerifyWith(TrustedCas::from_pem(ca).unwrap());
        let connector = RouterOsApiConnector::default()
            .with_tls_policy(policy.clone())
            .with_api_fallback();
        let device = target("192.0.2.1:8729");
        let ssl = connector.client_builder(&device, Protocol::ApiSsl, DEFAULT_CONNECT_TIMEOUT);
        assert_eq!(ssl.tls_policy(), &policy);
        let api = connector.client_builder(&device, Protocol::Api, DEFAULT_CONNECT_TIMEOUT);
        assert_eq!(api.tls_policy(), &TlsPolicy::Verify);
    }

    #[test]
    fn target_builder_switches_only_the_standard_api_ports() {
        let plaintext = builder_from_target(&target("192.0.2.1:8729"), Protocol::Api, Duration::from_secs(2));
        assert_eq!(plaintext.socket_address(), "192.0.2.1:8728");
        assert_eq!(plaintext.credentials().username, "observer");
        assert_eq!(plaintext.protocol(), Protocol::Api);

        let tls = builder_from_target(&target("[2001:db8::1]:8728"), Protocol::ApiSsl, Duration::from_secs(3));
        assert_eq!(tls.socket_address(), "[2001:db8::1]:8729");

        let custom = builder_from_target(&target("192.0.2.1:9000"), Protocol::ApiSsl, Duration::from_secs(4));
        assert_eq!(custom.socket_address(), "192.0.2.1:9000");
    }

    #[test]
    fn fallback_requires_a_refused_tcp_connection() {
        assert!(is_api_ssl_fallback_error(&Error::from(ClientError::Transport {
            command: None,
            source: io::Error::from(ErrorKind::ConnectionRefused),
        })));
        for error in [
            ClientError::Timeout {
                operation: "connect",
                duration: Duration::from_secs(1),
            },
            ClientError::ConnectionClosed { command: None },
            ClientError::Tls(io::Error::from(ErrorKind::InvalidData)),
        ] {
            assert!(!is_api_ssl_fallback_error(&Error::from(error)));
        }
    }

    #[tokio::test]
    async fn connector_leaves_retries_to_the_crawler() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let device = target(&listener.local_addr().unwrap().to_string());
        let connector = RouterOsApiConnector::new(Protocol::Api).with_connect_timeout(Duration::from_secs(10));
        let server = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0; 512];
            assert_ne!(stream.read(&mut request).await.unwrap(), 0);
            // Closing during login used to trigger the client's own retry loop.
        };
        let (result, ()) = timeout(Duration::from_secs(2), async {
            tokio::join!(connector.connect(&device), server)
        })
        .await
        .unwrap();
        let error = result.err().expect("peer closed during login");
        assert_eq!(error.failure_kind(), FailureKind::ConnectionReset);
        assert_eq!(
            listener.into_std().unwrap().accept().unwrap_err().kind(),
            ErrorKind::WouldBlock
        );
    }

    #[tokio::test]
    async fn failed_tls_handshake_never_retries_in_plaintext() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut hello = [0; 4096];
            assert_ne!(stream.read(&mut hello).await.unwrap(), 0);
            drop(stream);
            drop(listener);
        });
        let connector = RouterOsApiConnector::default().with_api_fallback();
        let result = connector.connect(&target(&address.to_string())).await;
        assert!(matches!(result, Err(Error::Client(ClientError::Tls(_)))));
        server.await.unwrap();
    }
}
