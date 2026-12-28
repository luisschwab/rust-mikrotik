// SPDX-License-Identifier: MIT OR Apache-2.0

//! Wire semantics and lifecycle of the disposable KME.

use core::net::Ipv4Addr;
use core::time::Duration;
use std::io;
use std::sync::Arc;

use hyper::Method;
use hyper::StatusCode;
use hyper::Uri;
use tokio::io::AsyncReadExt as _;
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::ClientConfig;
use tokio_rustls::rustls::RootCertStore;
use tokio_rustls::rustls::pki_types::CertificateDer;
use tokio_rustls::rustls::pki_types::PrivateKeyDer;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::pki_types::pem::PemObject as _;

use super::protocol::State;
use super::server::provider;
use crate::qkd_runtime::host::Host;

fn uri(operation: &str) -> Uri {
    format!("/api/v1/keys/audit-owned-peer-sae/{operation}")
        .parse()
        .unwrap()
}

#[test]
fn delivery_and_lookup_share_only_one_guests_bank() {
    let mut state = State::default();
    let delivered = state
        .respond(
            Method::POST,
            &uri("enc_keys?number=1&size=64"),
            br#"{"number":2,"additional_slave_SAE_IDs":["audit-owned-additional-sae"]}"#,
        )
        .unwrap();
    let keys = delivered["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 2);
    assert!(keys[0]["key"] == "AwMDAwMDAwM=");
    let ids = "key_ID=00000000-0000-4000-8000-000000000004&key_ID=00000000-0000-4000-8000-000000000003";
    let lookup = uri(&format!("dec_keys?{ids}"));
    let result = state.respond(Method::GET, &lookup, b"").unwrap();
    assert!(result["keys"][0] == keys[1] && result["keys"][1] == keys[0]);
    assert!(State::default().respond(Method::GET, &lookup, b"").is_err());
    let seeded = state
        .respond(
            Method::POST,
            &uri("dec_keys"),
            br#"{"key_IDs":[{"key_ID":"00000000-0000-4000-8000-000000000001"}]}"#,
        )
        .unwrap();
    assert_eq!(seeded["keys"].as_array().unwrap().len(), 1);
    assert_eq!(state.events[0].additional_sae_count, 1);
    assert_eq!(state.events[0].size, 64);
}

#[test]
fn invalid_delivery_never_issues_keys() {
    let mut state = State::default();
    for input in [
        "[]",
        "{",
        r#"{"size":null}"#,
        r#"{"number":"1"}"#,
        r#"{"number":false}"#,
        r#"{"number":0}"#,
        r#"{"number":17}"#,
        r#"{"size":56}"#,
        r#"{"size":65}"#,
        r#"{"size":4104}"#,
        r#"{"additional_slave_SAE_IDs":["unknown"]}"#,
    ] {
        assert_eq!(
            state
                .respond(Method::POST, &uri("enc_keys"), input.as_bytes())
                .unwrap_err()
                .0,
            StatusCode::BAD_REQUEST
        );
    }
    assert_eq!(
        state
            .respond(Method::GET, &"/api/v1/keys/other/status".parse().unwrap(), b"")
            .unwrap_err()
            .0,
        StatusCode::NOT_FOUND
    );
    let batch = state
        .respond(Method::GET, &uri("enc_keys?size=4096&number=16"), b"")
        .unwrap();
    assert_eq!(batch["keys"][0]["key_ID"], "00000000-0000-4000-8000-000000000003");
    assert_eq!(batch["keys"].as_array().unwrap().len(), 16);
}

async fn exchange(host: &Host, authenticated: bool, length: usize) -> io::Result<String> {
    let cert = |name| CertificateDer::from_pem_slice(host.pem(name).unwrap().as_bytes()).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(cert("ca.pem")).unwrap();
    let config = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots);
    let config = if authenticated {
        let key = PrivateKeyDer::from_pem_slice(host.pem("sae.key").unwrap().as_bytes()).unwrap();
        config.with_client_auth_cert(vec![cert("sae.pem")], key).unwrap()
    } else {
        config.with_no_client_auth()
    };
    let stream = TcpStream::connect((Ipv4Addr::LOCALHOST, host.server.port)).await?;
    let mut tls = TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("audit-owned-kme").unwrap(), stream)
        .await?;
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: audit-owned-kme\r\nContent-Length: {length}\r\n\r\n",
        uri("status")
    );
    tls.write_all(request.as_bytes()).await?;
    let mut response = String::new();
    tls.read_to_string(&mut response).await?;
    Ok(response)
}

#[tokio::test]
async fn mutual_tls_and_shutdown_with_an_idle_connection() {
    let host = Host::spawn(Ipv4Addr::LOCALHOST).await.unwrap();
    let port = host.server.port;
    let _idle = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await.unwrap();
    timeout(Duration::from_secs(10), async {
        assert!(exchange(&host, false, 0).await.is_err());
        assert!(exchange(&host, true, 16385).await.unwrap().starts_with("HTTP/1.1 400"));
        assert!(host.server.requests().unwrap().is_empty());
        let response = exchange(&host, true, 0).await.unwrap();
        assert!(response.starts_with("HTTP/1.1 200"));
        assert!(response.contains("audit-owned-kme"));
        assert_eq!(host.server.requests().unwrap().len(), 1);
        host.close().await.unwrap();
        assert!(TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await.is_err());
    })
    .await
    .unwrap();
}
