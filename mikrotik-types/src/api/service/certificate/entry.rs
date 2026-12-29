// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/certificate/crl/print`, `/certificate/print`.

use alloc::string::String;
use alloc::vec::Vec;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::SensitiveString;
use crate::primitives::certificate::CertificateReference;
use crate::primitives::certificate::CertificateRevokedCount;
use crate::primitives::certificate::CertificateScepStatus;
use crate::primitives::system::RouterOsDateTime;
use crate::primitives::system::RouterOsDuration;

/// Response row from `/certificate/crl/print`.
///
/// A configured but undownloaded list has `invalid=true`, `cert=none`, and
/// `revoked=unknown`; these values must not be replaced with successful empty data.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct CertificateCrl {
    /// Internal revocation-list row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// URL from which the list is downloaded.
    pub url: Option<String>,
    /// Associated certificate, or the explicit `none` selection.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub cert: Option<CertificateReference>,
    /// Whether this row was discovered automatically.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub dynamic: Option<bool>,
    /// Whether the list is currently invalid or has not been downloaded.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub invalid: Option<bool>,
    /// Whether the downloaded list has expired.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub expired: Option<bool>,
    /// Number of revoked certificates, or the unknown-count sentinel.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub revoked: Option<CertificateRevokedCount>,
    /// Services allowed to use this list, preserving version-specific wire text.
    pub trust_store: Option<String>,
    /// Revocation list sequence number, when supplied by a downloaded list.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub num: Option<u64>,
    /// Time the downloaded list was issued.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub last_update: Option<RouterOsDateTime>,
    /// Time the downloaded list must next be refreshed.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub next_update: Option<RouterOsDateTime>,
    /// Authority key identifier of the downloaded list.
    pub akid: Option<String>,
    /// Digest identifying the downloaded list.
    pub fingerprint: Option<String>,
    /// Signature algorithm or diagnostic text returned by the release.
    pub signature: Option<String>,
}

/// Response row from `/certificate/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Certificate {
    /// Enrollment server URL for a SCEP-managed certificate.
    pub scep_url: Option<String>,
    /// SCEP enrollment progress state or diagnostic text.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub status: Option<CertificateScepStatus>,
    /// Fingerprint of the enrollment authority's certificate.
    pub ca_fingerprint: Option<String>,
    /// Digest identifying the pending certificate signing request.
    pub req_fingerprint: Option<String>,
    /// Secret challenge used during enrollment; omitted from public snapshots.
    #[serde(skip_serializing)]
    pub challenge_password: Option<SensitiveString>,
    /// Certificate digest algorithm.
    pub digest_algorithm: Option<String>,
    /// Subject key identifier.
    pub skid: Option<String>,
    /// Country reported by `RouterOS`.
    pub country: Option<String>,
    /// Locality reported by `RouterOS`.
    pub locality: Option<String>,
    /// Organization reported by `RouterOS`.
    pub organization: Option<String>,
    /// State reported by `RouterOS`.
    pub state: Option<String>,
    /// Unit reported by `RouterOS`.
    pub unit: Option<String>,
    /// Akid reported by `RouterOS`.
    pub akid: Option<String>,
    /// Ca reported by `RouterOS`.
    pub ca: Option<String>,

    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    /// Certificate name.
    pub name: Option<String>,
    /// Certificate common name.
    pub common_name: Option<String>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Certificate subject alternative names.
    pub subject_alt_name: Vec<String>,
    /// Certificate issuer.
    pub issuer: Option<String>,
    /// Certificate serial number.
    pub serial_number: Option<String>,
    /// Certificate fingerprint.
    pub fingerprint: Option<String>,
    /// Private key algorithm.
    pub key_type: Option<String>,
    /// Private key size in bits or elliptic curve name.
    pub key_size: Option<String>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Certificate validity period in days.
    pub days_valid: Option<u32>,
    /// Earliest validity timestamp.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub invalid_before: Option<RouterOsDateTime>,
    /// Latest validity timestamp.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub invalid_after: Option<RouterOsDateTime>,
    /// Remaining time before this certificate expires.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub expires_after: Option<RouterOsDuration>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Certificate key usage flags.
    pub key_usage: Vec<String>,
    /// CA CRL host.
    pub ca_crl_host: Option<String>,
    /// Trust store selection.
    pub trust_store: Option<String>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this certificate has CRL data.
    pub crl: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this certificate uses a smart-card key.
    pub smart_card_key: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this certificate is a certificate authority.
    pub authority: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this certificate has been issued.
    pub issued: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this certificate has been revoked.
    pub revoked: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this certificate is expired.
    pub expired: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this certificate is trusted.
    pub trusted: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether the private key is present.
    pub private_key: Option<bool>,
}
