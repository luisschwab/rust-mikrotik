// SPDX-License-Identifier: MIT OR Apache-2.0

//! Tokio transport for the sans-IO `RouterOS` protocol state machines.

use core::fmt;
use core::result;
use std::io;
use std::sync::Arc;

use mikrotik_proto2::Connection;
use mikrotik_proto2::LoginProgress;
use mikrotik_proto2::handshake::Handshaking;
use rustls::ClientConfig;
use rustls::DigitallySignedStruct;
use rustls::Error as RustlsError;
use rustls::RootCertStore;
use rustls::SignatureScheme;
use rustls::client::danger::HandshakeSignatureValid;
use rustls::client::danger::ServerCertVerified;
use rustls::client::danger::ServerCertVerifier;
use rustls::crypto::CryptoProvider;
use rustls::crypto::ring;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::ServerName;
use rustls::pki_types::UnixTime;
use tokio::io::AsyncRead;
use tokio::io::AsyncReadExt;
use tokio::io::AsyncWrite;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use webpki_roots::TLS_SERVER_ROOTS;

use crate::TlsPolicy;
use crate::builder::ClientBuilder;
use crate::builder::Protocol;
use crate::error::Error;
use crate::error::Result;

/// Trait alias for streams that can carry `RouterOS` API frames.
pub(crate) trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T> AsyncStream for T where T: AsyncRead + AsyncWrite + Unpin + Send {}

/// Authenticated transport plus sans-IO protocol state.
pub(crate) struct Session {
    /// TCP or TLS stream connected to `RouterOS`.
    pub(crate) stream: Box<dyn AsyncStream>,
    /// Sans-IO connection state machine.
    pub(crate) connection: Connection,
    /// Reuse one read buffer across replies and keep it out of nested command futures.
    pub(crate) buffer: Box<[u8]>,
}

impl Session {
    /// Attach an authenticated connection to its stream.
    pub(crate) fn new(stream: Box<dyn AsyncStream>, connection: Connection) -> Self {
        Self {
            stream,
            connection,
            buffer: vec![0; 8192].into_boxed_slice(),
        }
    }
    /// Connect to a `RouterOS` API endpoint and complete login.
    pub(crate) async fn connect(config: &ClientBuilder) -> Result<Self> {
        let stream = connect_stream(config).await?;
        let connection = login(stream, config).await?;

        Ok(connection)
    }
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session").finish_non_exhaustive()
    }
}

/// Open the configured TCP or TLS stream.
async fn connect_stream(config: &ClientBuilder) -> Result<Box<dyn AsyncStream>> {
    let tcp_stream = TcpStream::connect(config.socket_address()).await?;
    tcp_stream.set_nodelay(true)?;
    match config.protocol {
        Protocol::Api => Ok(Box::new(tcp_stream)),
        Protocol::ApiSsl => {
            let connector = TlsConnector::from(tls_client_config(config));
            let server_name = ServerName::try_from(config.host.clone())
                .map_err(|error| Error::Tls(io::Error::new(io::ErrorKind::InvalidInput, error)))?;
            let stream = connector.connect(server_name, tcp_stream).await.map_err(Error::Tls)?;
            Ok(Box::new(stream))
        }
    }
}

/// Drive the `RouterOS` login handshake over an open stream.
async fn login(mut stream: Box<dyn AsyncStream>, config: &ClientBuilder) -> Result<Session> {
    let mut handshaking = Handshaking::new(&config.credentials.username, config.credentials.password.as_deref())?;

    flush_login_transmits(&mut *stream, &mut handshaking).await?;

    let mut buffer = [0u8; 4096];
    let connection = loop {
        let read = stream.read(&mut buffer).await?;
        if read == 0 {
            return Err(Error::ConnectionClosed { command: None });
        }

        handshaking.receive(&buffer[..read])?;
        flush_login_transmits(&mut *stream, &mut handshaking).await?;

        match handshaking.advance()? {
            LoginProgress::Pending(next) => handshaking = next,
            LoginProgress::Complete(authenticated) => break authenticated.into_connection(),
        }
    };

    Ok(Session::new(stream, connection))
}

/// Write all pending login handshake transmissions.
async fn flush_login_transmits(stream: &mut dyn AsyncStream, handshaking: &mut Handshaking) -> Result<()> {
    while let Some(transmit) = handshaking.poll_transmit() {
        stream.write_all(&transmit.data).await?;
    }
    Ok(())
}

/// Certificate verifier that accepts any server certificate.
#[derive(Debug)]
struct NoVerifier(Arc<CryptoProvider>);

impl ServerCertVerifier for NoVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> result::Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> result::Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> result::Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// Build the selected trust store without implicitly adding public roots to a private policy.
fn trusted_roots(builder: &ClientBuilder) -> RootCertStore {
    let public = TLS_SERVER_ROOTS.iter();
    match builder.tls_policy() {
        TlsPolicy::Verify => RootCertStore::from_iter(public.cloned()),
        TlsPolicy::VerifyWith(cas) => RootCertStore::from_iter(public.chain(cas.anchors()).cloned()),
        TlsPolicy::VerifyOnly(cas) => RootCertStore::from_iter(cas.anchors().iter().cloned()),
        TlsPolicy::Insecure => RootCertStore::empty(),
    }
}

/// Keep the unverified test configuration separate from normal connections.
fn tls_client_config(builder: &ClientBuilder) -> Arc<ClientConfig> {
    #[allow(
        deprecated,
        reason = "rustls 0.23.48 deprecated ring for lack of post-quantum support. The client explicitly selects ring."
    )]
    let provider = Arc::new(ring::default_provider());

    let config = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .expect("the ring provider supports rustls default protocol versions");
    let config = match builder.tls_policy() {
        TlsPolicy::Verify | TlsPolicy::VerifyWith(_) | TlsPolicy::VerifyOnly(_) => {
            config.with_root_certificates(trusted_roots(builder))
        }
        TlsPolicy::Insecure => config
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier(provider))),
    }
    .with_no_client_auth();

    Arc::new(config)
}

#[cfg(test)]
mod tests {
    use core::time::Duration;

    use mikrotik_proto2::codec;
    use mikrotik_proto2::codec::Decode;
    use mikrotik_proto2::word::Word;
    use mikrotik_types::target::Credentials;
    use rustls::client::WebPkiServerVerifier;
    use rustls::pki_types::pem::PemObject as _;
    use tokio::net::TcpListener;
    use tokio::time::timeout;

    use super::*;
    use crate::TrustedCas;

    fn config(protocol: Protocol) -> ClientBuilder {
        ClientBuilder::new(
            "192.0.2.1",
            protocol,
            Credentials {
                username: "admin".to_owned(),
                password: None,
            },
        )
    }

    async fn read_login_tag(stream: &mut tokio::io::DuplexStream) -> mikrotik_proto2::Tag {
        let mut data = Vec::new();
        loop {
            let mut buffer = [0; 512];
            let read = stream.read(&mut buffer).await.unwrap();
            assert_ne!(read, 0);
            data.extend_from_slice(&buffer[..read]);
            let Decode::Complete { value: sentence, .. } = codec::decode_sentence(&data).unwrap() else {
                continue;
            };
            return sentence
                .typed_words()
                .find_map(|word| match word.unwrap() {
                    Word::Tag(tag) => Some(tag),
                    _ => None,
                })
                .unwrap();
        }
    }

    fn sentence(words: &[&[u8]]) -> Vec<u8> {
        let mut data = Vec::new();
        for word in words {
            codec::encode_word(word, &mut data);
        }
        codec::encode_terminator(&mut data);
        data
    }

    #[tokio::test]
    async fn login_flushes_the_request_and_returns_an_active_session() {
        let (client_stream, mut server_stream) = tokio::io::duplex(4096);
        let server = tokio::spawn(async move {
            let tag = read_login_tag(&mut server_stream).await;
            let tag_word = format!(".tag={tag}");
            server_stream
                .write_all(&sentence(&[b"!done", tag_word.as_bytes()]))
                .await
                .unwrap();
        });

        let session = login(Box::new(client_stream), &config(Protocol::Api)).await.unwrap();
        assert!(session.connection.is_active());
        assert_eq!(session.connection.in_flight_count(), 0);
        assert_eq!(format!("{session:?}"), "Session { .. }");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn login_reports_a_peer_that_closes_before_replying() {
        let (client_stream, mut server_stream) = tokio::io::duplex(4096);
        let server = tokio::spawn(async move {
            let _ = read_login_tag(&mut server_stream).await;
        });

        let error = login(Box::new(client_stream), &config(Protocol::Api))
            .await
            .unwrap_err();
        assert!(matches!(error, Error::ConnectionClosed { command: None }));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn login_remains_pending_for_reply_rows_before_completion() {
        let (client_stream, mut server_stream) = tokio::io::duplex(4096);
        let server = tokio::spawn(async move {
            let tag = read_login_tag(&mut server_stream).await;
            let tag_word = format!(".tag={tag}");
            server_stream
                .write_all(&sentence(&[
                    b"!re",
                    tag_word.as_bytes(),
                    b"=message=still authenticating",
                ]))
                .await
                .unwrap();
            tokio::task::yield_now().await;
            server_stream
                .write_all(&sentence(&[b"!done", tag_word.as_bytes()]))
                .await
                .unwrap();
        });

        let session = login(Box::new(client_stream), &config(Protocol::Api)).await.unwrap();
        assert!(session.connection.is_active());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn api_ssl_transport_rejects_non_tls_peers_after_tcp_connect() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(&[0xff; 64]).await.unwrap();
        });
        let tls = ClientBuilder::new(
            "127.0.0.1",
            Protocol::ApiSsl,
            Credentials {
                username: "admin".to_owned(),
                password: None,
            },
        )
        .with_port(port);
        assert!(matches!(connect_stream(&tls).await, Err(Error::Tls(_))));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn truncated_tls_handshake_never_falls_back_to_plaintext_login() {
        for policy in [TlsPolicy::Verify, TlsPolicy::Insecure] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let builder = ClientBuilder::new(
                "127.0.0.1",
                Protocol::ApiSsl,
                Credentials::new("test", Some("private-password".into())),
            )
            .with_port(listener.local_addr().unwrap().port())
            .with_tls_policy(policy);
            let peer = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut header = [0; 5];
                stream.read_exact(&mut header).await.unwrap();
                assert_eq!(header[0], 22);
                let mut hello = vec![0; usize::from(u16::from_be_bytes([header[3], header[4]]))];
                stream.read_exact(&mut hello).await.unwrap();
                assert_eq!(hello[0], 1);
                stream.write_all(&[22, 3, 3, 0, 10, 2]).await.unwrap();
                stream.shutdown().await.unwrap();
                let mut remaining = Vec::new();
                stream.read_to_end(&mut remaining).await.unwrap();
                assert!(!remaining.windows(6).any(|window| window == b"/login"));
            });
            let result = timeout(Duration::from_secs(3), Session::connect(&builder))
                .await
                .unwrap();
            assert!(matches!(result, Err(Error::Tls(_))));
            peer.await.unwrap();
        }
    }

    const CA: &[u8] = include_bytes!("../tests/fixtures/router-ca.pem");
    const ROUTER: &[u8] = include_bytes!("../tests/fixtures/router.pem");

    #[test]
    fn private_ca_is_scoped_to_the_client_and_preserves_hostname_checks() {
        let defaults = config(Protocol::ApiSsl);
        let pem = defaults
            .clone()
            .with_tls_policy(TlsPolicy::Insecure)
            .with_trusted_ca_pem(CA)
            .unwrap();
        let der = CertificateDer::from_pem_slice(CA).unwrap();
        assert_eq!(pem, defaults.clone().with_trusted_ca_der(&der).unwrap());
        assert!(matches!(pem.tls_policy(), TlsPolicy::VerifyWith(_)));
        let reset = pem
            .clone()
            .with_tls_policy(TlsPolicy::Insecure)
            .with_tls_policy(TlsPolicy::Verify);
        assert_eq!(reset, defaults);
        assert_eq!(trusted_roots(&pem).len(), TLS_SERVER_ROOTS.len() + 1);

        let router = CertificateDer::from_pem_slice(ROUTER).unwrap();
        // 2027-01-01 falls within the fixture certificate's validity period.
        let now = UnixTime::since_unix_epoch(Duration::from_secs(1_798_761_600));
        let verify = |builder: &ClientBuilder, name: &'static str| {
            let verifier = WebPkiServerVerifier::builder_with_provider(
                Arc::new(trusted_roots(builder)),
                Arc::clone(tls_client_config(builder).crypto_provider()),
            )
            .build()
            .unwrap();
            verifier.verify_server_cert(&router, &[], &ServerName::try_from(name).unwrap(), &[], now)
        };
        assert!(verify(&defaults, "router.example.test").is_err());
        verify(&pem, "router.example.test").unwrap();
        assert!(verify(&pem, "other.example.test").is_err());
    }

    #[test]
    fn private_only_policy_never_imports_public_roots() {
        let cas = TrustedCas::from_pem(CA).unwrap();
        let private = config(Protocol::ApiSsl).with_tls_policy(TlsPolicy::VerifyOnly(cas.clone()));
        assert_eq!(trusted_roots(&private).roots, cas.anchors());

        let der = CertificateDer::from_pem_slice(CA).unwrap();
        let extended = private
            .with_trusted_ca_der(&der)
            .unwrap()
            .with_trusted_ca_pem(CA)
            .unwrap();
        assert!(matches!(extended.tls_policy(), TlsPolicy::VerifyOnly(_)));
        let roots = trusted_roots(&extended);
        assert_eq!(roots.len(), 3);
        assert!(roots.roots.iter().all(|root| cas.anchors().contains(root)));

        let public = extended.with_tls_policy(TlsPolicy::Verify);
        assert_eq!(trusted_roots(&public).roots, TLS_SERVER_ROOTS);
    }

    #[test]
    fn ca_bundles_accumulate_and_reject_invalid_input() {
        let builder = config(Protocol::ApiSsl);
        let bundle = [CA, CA].concat();
        assert_eq!(
            builder.clone().with_trusted_ca_pem(&bundle).unwrap(),
            builder
                .clone()
                .with_trusted_ca_pem(CA)
                .unwrap()
                .with_trusted_ca_pem(CA)
                .unwrap()
        );
        let bad = b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        for input in [b"".as_slice(), b"not PEM", &[CA, bad].concat()] {
            assert!(matches!(builder.clone().with_trusted_ca_pem(input), Err(Error::Tls(_))));
        }
        assert!(builder.with_trusted_ca_der(b"invalid").is_err());
        assert!(config(Protocol::Api).with_trusted_ca_pem(CA).is_err());
    }

    #[test]
    fn insecure_tls_config_supports_routeros_signature_schemes() {
        let config = tls_client_config(&config(Protocol::ApiSsl).with_tls_policy(TlsPolicy::Insecure));
        let verifier = NoVerifier(Arc::clone(config.crypto_provider()));
        assert!(!verifier.supported_verify_schemes().is_empty());
        assert!(
            verifier
                .verify_server_cert(
                    &CertificateDer::from(&[][..]),
                    &[],
                    &ServerName::try_from("mikrotik").unwrap(),
                    &[],
                    UnixTime::since_unix_epoch(Duration::ZERO),
                )
                .is_ok()
        );

        assert!(
            !config
                .crypto_provider()
                .signature_verification_algorithms
                .supported_schemes()
                .is_empty()
        );
    }
}
