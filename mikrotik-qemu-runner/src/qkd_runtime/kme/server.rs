// SPDX-License-Identifier: MIT OR Apache-2.0

//! One loopback-only TLS listener and its per-guest connection tasks.

use core::convert::Infallible;
use core::net::Ipv4Addr;
use core::time::Duration;
use std::path::Path;
use std::sync::Arc;
use std::sync::Mutex;

use http_body_util::BodyExt as _;
use http_body_util::Full;
use http_body_util::Limited;
use hyper::Request;
use hyper::Response;
use hyper::StatusCode;
use hyper::body::Body as _;
use hyper::body::Bytes;
use hyper::body::Incoming;
use hyper::header::CONTENT_TYPE;
use hyper::header::HeaderValue;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde_json::Value;
use serde_json::json;
use tokio::net::TcpListener;
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::RootCertStore;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::crypto::CryptoProvider;
use tokio_rustls::rustls::crypto::ring;
use tokio_rustls::rustls::pki_types::CertificateDer;
use tokio_rustls::rustls::pki_types::PrivateKeyDer;
use tokio_rustls::rustls::pki_types::pem::PemObject as _;
use tokio_rustls::rustls::server::WebPkiClientVerifier;

use super::Event;
use super::protocol::INVALID;
use super::protocol::Rejection;
use super::protocol::State;
use crate::Error;
use crate::Result;

/// Limit both declared and streamed request bodies.
const LIMIT: usize = 16_384;
/// No key material or parser diagnostics belong in the audit output.
fn tls_error<T>(_: T) -> Error {
    Error::Tool("invalid private QKD TLS configuration".into())
}

/// Use the same explicit backend as the workspace client.
pub(super) fn provider() -> Arc<CryptoProvider> {
    #[allow(
        deprecated,
        reason = "The local CHR fixture uses the workspace ring backend for its RSA certificates."
    )]
    Arc::new(ring::default_provider())
}

/// Trust only the ephemeral CA created for this guest.
pub(super) fn roots(root: &Path) -> Result<RootCertStore> {
    let mut store = RootCertStore::empty();
    store
        .add(CertificateDer::from_pem_file(root.join("ca.pem")).map_err(tls_error)?)
        .map_err(tls_error)?;
    Ok(store)
}

/// The additional leaf comparison restricts the CA to the exact issued SAE identity.
#[derive(Clone)]
struct Service {
    /// Mutual TLS with client authentication required.
    acceptor: TlsAcceptor,
    /// Owned leaf certificate, loaded before releasing the listener port.
    sae: CertificateDer<'static>,
    /// Key bank and ledger shared between requests from the same guest.
    state: Arc<Mutex<State>>,
}

impl Service {
    /// Load all private files before spawning. No task retains a filesystem dependency.
    fn new(root: &Path) -> Result<Self> {
        let crypto = provider();
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots(root)?), crypto.clone())
            .build()
            .map_err(tls_error)?;
        let config = ServerConfig::builder_with_provider(crypto)
            .with_safe_default_protocol_versions()
            .map_err(tls_error)?
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                vec![CertificateDer::from_pem_file(root.join("server.pem")).map_err(tls_error)?],
                PrivateKeyDer::from_pem_file(root.join("server.key")).map_err(tls_error)?,
            )
            .map_err(tls_error)?;
        Ok(Self {
            acceptor: TlsAcceptor::from(Arc::new(config)),
            sae: CertificateDer::from_pem_file(root.join("sae.pem")).map_err(tls_error)?,
            state: Arc::default(),
        })
    }

    /// Isolate malformed connections from subsequent requests. Never log raw HTTP or TLS errors.
    async fn serve(self, stream: TcpStream) {
        let Ok(tls) = self.acceptor.accept(stream).await else {
            return;
        };
        let owned = tls.get_ref().1.peer_certificates().and_then(|chain| chain.first()) == Some(&self.sae);
        let handler = service_fn(|request| async {
            let result = if owned {
                self.handle(request).await
            } else {
                Err((StatusCode::FORBIDDEN, "unexpected owned SAE certificate"))
            };
            let (status, payload) = match result {
                Ok(payload) => (StatusCode::OK, payload),
                Err((status, message)) => (status, json!({"message":message})),
            };
            let mut reply = Response::new(Full::new(Bytes::from(payload.to_string())));
            *reply.status_mut() = status;
            reply
                .headers_mut()
                .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            Ok::<_, Infallible>(reply)
        });
        if http1::Builder::new()
            .keep_alive(false)
            .serve_connection(TokioIo::new(tls), handler)
            .await
            .is_err()
        {
            tracing::debug!("owned QKD HTTP connection closed with an error");
        }
    }

    /// Reject excessive content lengths immediately, including on a stalled socket.
    async fn handle(&self, request: Request<Incoming>) -> core::result::Result<Value, Rejection> {
        let (parts, body) = request.into_parts();
        if body.size_hint().lower() > LIMIT as u64 {
            return Err((StatusCode::BAD_REQUEST, "owned request exceeds its bound"));
        }
        let bytes = Limited::new(body, LIMIT)
            .collect()
            .await
            .map_err(|_| INVALID)?
            .to_bytes();
        self.state
            .lock()
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "KME state unavailable"))?
            .respond(parts.method, &parts.uri, &bytes)
    }
}

/// Dropping the shutdown sender also stops the listener on audit cancellation.
pub(in crate::qkd_runtime) struct Server {
    /// Ephemeral port assigned by the kernel.
    pub(in crate::qkd_runtime) port: u16,
    /// Request evidence for native response assertions.
    state: Arc<Mutex<State>>,
    /// Stop accepting and drain connection tasks.
    shutdown: oneshot::Sender<()>,
    /// Explicit shutdown also reports listener failures.
    task: JoinHandle<Result<()>>,
}

impl Server {
    /// Bind before returning so a guest can connect immediately.
    pub(in crate::qkd_runtime) async fn start(root: &Path) -> Result<Self> {
        let service = Service::new(root)?;
        let state = service.state.clone();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let port = listener.local_addr()?.port();
        let (shutdown, mut stop) = oneshot::channel();
        let task = tokio::spawn(async move {
            let mut workers = JoinSet::new();
            loop {
                tokio::select! {
                    _ = &mut stop => break,
                    result = workers.join_next(), if !workers.is_empty() => {
                        if let Some(Err(_)) = result {
                            return Err(Error::Tool("QKD connection task failed".into()));
                        }
                    }
                    connection = listener.accept() => {
                        let (stream, _) = connection?;
                        let connection = service.clone();
                        workers.spawn(async move {
                            if timeout(Duration::from_secs(30), connection.serve(stream)).await.is_err() {
                                tracing::debug!("owned QKD connection timed out");
                            }
                        });
                    }
                }
            }
            workers.shutdown().await;
            Ok(())
        });
        Ok(Self {
            port,
            state,
            shutdown,
            task,
        })
    }

    /// Snapshot the metadata without retaining a lock across guest operations.
    pub(in crate::qkd_runtime) fn requests(&self) -> Result<Vec<Event>> {
        self.state
            .lock()
            .map(|state| state.events.clone())
            .map_err(|_| Error::Tool("QKD state unavailable".into()))
    }

    /// A closed channel means the listener already exited. Its result is authoritative.
    pub(in crate::qkd_runtime) async fn close(self) -> Result<()> {
        let _ = self.shutdown.send(());
        self.task
            .await
            .map_err(|_| Error::Tool("QKD listener task failed".into()))?
    }
}
