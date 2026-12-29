// SPDX-License-Identifier: MIT OR Apache-2.0

//! Certificate verification for API-SSL connections.

use std::io;
use std::sync::Arc;

use rustls::RootCertStore;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::TrustAnchor;
use rustls::pki_types::pem::PemObject as _;

use crate::Error;
use crate::Result;

/// Server authentication policy for an API-SSL connection.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum TlsPolicy {
    /// Verify the target name and certificate chain against Mozilla's roots.
    #[default]
    Verify,
    /// Also trust the supplied CA certificates while verifying the target name.
    VerifyWith(TrustedCas),
    /// Verify the target name and chain using only the supplied CAs, excluding Mozilla's roots.
    VerifyOnly(TrustedCas),
    /// Skip server authentication. Use only for isolated, disposable test routers.
    Insecure,
}

/// Parsed CA certificates shared by connections using the same policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedCas(Arc<Vec<TrustAnchor<'static>>>);

impl TrustedCas {
    /// Parse one or more CA certificates from a PEM bundle.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Tls`] if the bundle contains no certificates or a certificate is invalid.
    pub fn from_pem(pem: &[u8]) -> Result<Self> {
        let mut roots = RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(pem) {
            roots.add(cert.map_err(invalid_ca)?).map_err(invalid_ca)?;
        }
        if roots.is_empty() {
            return Err(invalid_ca("no CA certificates found in PEM input"));
        }
        Ok(Self(Arc::new(roots.roots)))
    }

    /// Parse one DER-encoded CA certificate.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Tls`] if the certificate is invalid.
    pub fn from_der(der: &[u8]) -> Result<Self> {
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(der)).map_err(invalid_ca)?;
        Ok(Self(Arc::new(roots.roots)))
    }

    /// Combine repeated CA additions without modifying other clients that share this policy.
    pub(crate) fn merge(mut self, other: Self) -> Self {
        Arc::make_mut(&mut self.0).extend(Arc::unwrap_or_clone(other.0));
        self
    }

    /// Borrow parsed anchors when constructing the TLS root store.
    pub(crate) fn anchors(&self) -> &[TrustAnchor<'static>] {
        &self.0
    }
}

/// Report trust configuration errors before starting a connection.
pub(crate) fn invalid_ca(error: impl Into<Box<dyn core::error::Error + Send + Sync>>) -> Error {
    Error::Tls(io::Error::new(io::ErrorKind::InvalidInput, error))
}
