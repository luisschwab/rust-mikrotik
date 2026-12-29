// SPDX-License-Identifier: MIT OR Apache-2.0

//! Exercise the crawler's TLS policy through a real loopback handshake and `RouterOS` login.

use core::time::Duration;
use std::io::ErrorKind;
use std::sync::Arc;

use mikrotik_client::Error as ClientError;
use mikrotik_client::TlsPolicy;
use mikrotik_client::TrustedCas;
use mikrotik_crawler::FailureKind;
use mikrotik_crawler::RouterOsApiConnector;
use mikrotik_crawler::SnapshotClientConnector;
use mikrotik_crawler::error::Error;
use mikrotik_proto2::codec;
use mikrotik_proto2::codec::Decode;
use mikrotik_types::target::Credentials;
use mikrotik_types::target::DeviceTarget;
use tokio::io::AsyncReadExt as _;
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::CertificateError;
use tokio_rustls::rustls::Error as RustlsError;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::crypto::ring;
use tokio_rustls::rustls::pki_types::CertificateDer;
use tokio_rustls::rustls::pki_types::PrivatePkcs8KeyDer;
use tokio_rustls::rustls::pki_types::pem::PemObject as _;
use tokio_rustls::server::TlsStream;

const CA: &[u8] = include_bytes!("fixtures/ca.pem");
const ROUTER: &[u8] = include_bytes!("fixtures/router.pem");
const DEADLINE: Duration = Duration::from_secs(5);

fn acceptor(certificate: &[u8]) -> TlsAcceptor {
    // The three leaf certificates use the same deliberately public, all-zero Ed25519
    // seed. This PKCS#8 header wraps the seed without storing a real router or CA key.
    let mut key = vec![
        0x30, 46, 0x02, 1, 0, 0x30, 5, 0x06, 3, 0x2b, 0x65, 0x70, 0x04, 34, 0x04, 32,
    ];
    key.extend_from_slice(&[0; 32]);
    #[allow(
        deprecated,
        reason = "Use the same ring backend as the client for the loopback test server"
    )]
    let provider = Arc::new(ring::default_provider());
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from_pem_slice(certificate).unwrap()],
            PrivatePkcs8KeyDer::from(key).into(),
        )
        .unwrap();
    TlsAcceptor::from(Arc::new(config))
}

fn private_ca() -> TlsPolicy {
    TlsPolicy::VerifyWith(TrustedCas::from_pem(CA).unwrap())
}

async fn endpoint() -> (TcpListener, DeviceTarget) {
    // On a custom forwarded port, a plaintext fallback would hit this same listener.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = DeviceTarget::new(listener.local_addr().unwrap(), Credentials::new("observer", None));
    (listener, target)
}

async fn acknowledge_login(mut stream: TlsStream<TcpStream>) {
    let mut request = Vec::new();
    loop {
        assert_ne!(stream.read_buf(&mut request).await.unwrap(), 0);
        let Decode::Complete { value, .. } = codec::decode_sentence(&request).unwrap() else {
            continue;
        };
        assert_eq!(value.words().next(), Some(b"/login".as_slice()));
        let tag = value.typed_words().find_map(|word| word.unwrap().tag()).unwrap();
        let mut reply = Vec::new();
        codec::encode_word(b"!done", &mut reply);
        codec::encode_word(format!(".tag={tag}").as_bytes(), &mut reply);
        codec::encode_terminator(&mut reply);
        stream.write_all(&reply).await.unwrap();
        stream.shutdown().await.unwrap();
        return;
    }
}

#[tokio::test]
async fn trusted_ca_allows_encrypted_login() {
    encrypted_login(private_ca()).await;
}

#[tokio::test]
async fn private_only_accepts_its_ca_and_rejects_another() {
    encrypted_login(TlsPolicy::VerifyOnly(TrustedCas::from_pem(CA).unwrap())).await;
    let other = include_bytes!("../../mikrotik-client/tests/fixtures/router-ca.pem");
    let policy = TlsPolicy::VerifyOnly(TrustedCas::from_pem(other).unwrap());
    assert_eq!(
        rejected_certificate(policy, ROUTER).await,
        CertificateError::UnknownIssuer
    );
}

async fn encrypted_login(policy: TlsPolicy) {
    let (listener, target) = endpoint().await;
    let connector = RouterOsApiConnector::default().with_tls_policy(policy);
    let server = async {
        let (socket, _) = listener.accept().await.unwrap();
        acknowledge_login(acceptor(ROUTER).accept(socket).await.unwrap()).await;
    };
    timeout(DEADLINE, async {
        let (result, ()) = tokio::join!(connector.connect(&target), server);
        result.unwrap();
    })
    .await
    .unwrap();
}

async fn rejected_certificate(policy: TlsPolicy, certificate: &[u8]) -> CertificateError {
    let (listener, target) = endpoint().await;
    let connector = RouterOsApiConnector::default()
        .with_tls_policy(policy)
        .with_api_fallback();
    let server = async {
        let (socket, _) = listener.accept().await.unwrap();
        assert!(acceptor(certificate).accept(socket).await.is_err());
    };
    let result = timeout(DEADLINE, async {
        let (result, ()) = tokio::join!(connector.connect(&target), server);
        result
    })
    .await
    .expect("unexpected retry after failed TLS handshake");
    // The client has returned, so a fallback attempt would already be queued.
    // Check the nonblocking listener directly instead of sleeping for a grace period.
    assert_eq!(
        listener.into_std().unwrap().accept().unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
    let failure = result.err().expect("expected a rejected server certificate");
    assert_eq!(failure.failure_kind(), FailureKind::TlsCertificate);
    assert!(!failure.failure_kind().is_retryable());
    let Error::Client(ClientError::Tls(error)) = failure else {
        panic!("expected a TLS failure before login");
    };
    let Some(RustlsError::InvalidCertificate(reason)) = error.get_ref().and_then(|source| source.downcast_ref()) else {
        panic!("expected a certificate error, got {error}");
    };
    reason.clone()
}

#[tokio::test]
async fn unknown_ca_never_falls_back_to_plaintext() {
    assert_eq!(
        rejected_certificate(TlsPolicy::Verify, ROUTER).await,
        CertificateError::UnknownIssuer
    );
}

#[tokio::test]
async fn expired_certificate_never_falls_back_to_plaintext() {
    let error = rejected_certificate(private_ca(), include_bytes!("fixtures/expired.pem")).await;
    assert!(matches!(
        error,
        CertificateError::Expired | CertificateError::ExpiredContext { .. }
    ));
}

#[tokio::test]
async fn wrong_ip_never_falls_back_to_plaintext() {
    for policy in [private_ca(), TlsPolicy::VerifyOnly(TrustedCas::from_pem(CA).unwrap())] {
        let error = rejected_certificate(policy, include_bytes!("fixtures/wrong-ip.pem")).await;
        assert!(matches!(
            error,
            CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. }
        ));
    }
}
