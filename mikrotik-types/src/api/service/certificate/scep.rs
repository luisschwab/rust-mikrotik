// SPDX-License-Identifier: MIT OR Apache-2.0

//! Response types for the `/certificate/scep-server` menu family.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::SensitiveString;
use crate::primitives::certificate::CertificateName;
use crate::primitives::certificate::CertificateReference;
use crate::primitives::certificate::CertificateScepStatus;
use crate::primitives::system::RouterOsDateTime;
use crate::primitives::system::RouterOsDuration;

/// Response row from `/certificate/scep-server/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct CertificateScepServer {
    /// Internal server row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Signing certificate selected for this enrollment endpoint.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub ca_cert: Option<CertificateReference>,
    /// Replacement signing certificate, or the explicit `none` selection.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub next_ca_cert: Option<CertificateReference>,
    /// HTTP path where this server accepts enrollment requests.
    pub path: Option<String>,
    /// Whether enrollment is disabled for this server.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Validity in days of newly issued certificates.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub days_valid: Option<u32>,
    /// Time allowed for an enrollment request to be approved.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub request_lifetime: Option<RouterOsDuration>,
}

/// Response row from `/certificate/scep-server/requests/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct CertificateScepRequest {
    /// Alternative subject names requested by the enrollment client.
    pub subject_alt_name: Option<String>,

    /// Internal enrollment request row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Certificate authority that received the request.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub authority: Option<CertificateReference>,
    /// Requested certificate subject common name.
    pub common_name: Option<String>,
    /// Time when the server received this enrollment request.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub created: Option<RouterOsDateTime>,
    /// Digest identifying the certificate signing request.
    pub req_fingerprint: Option<String>,
    /// Request progress state or diagnostic text.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub status: Option<CertificateScepStatus>,
}

/// Response row from `/certificate/scep-server/ra/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct CertificateScepRa {
    /// Internal registration-agent row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Registration-agent configuration name.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub name: Option<CertificateName>,
    /// Certificate template used when requesting the agent's credentials.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub template: Option<CertificateReference>,
    /// Expected identity of the upstream certificate authority.
    pub ca_identity: Option<String>,
    /// Enrollment endpoint of the upstream certificate authority.
    pub server_url: Option<String>,
    /// HTTP path exposed by this registration agent.
    pub ra_path: Option<String>,
    /// Allowed lifetime for a registration-agent transaction.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub ra_transaction_lifetime: Option<RouterOsDuration>,
    /// Fingerprint digest algorithm selected by this release.
    pub fingerprint_algorithm: Option<String>,
    /// Enrollment request fingerprint, empty before credentials have been requested.
    pub req_fingerprint: Option<String>,
    /// Upstream authority fingerprint, empty before enrollment discovers it.
    pub ca_fingerprint: Option<String>,
    /// Whether this registration agent is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Whether private-key storage on a smart card is requested.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub on_smart_card: Option<bool>,
    /// Whether the agent's current credential actually uses a smart card.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub smart_card_key: Option<bool>,
    /// Enrollment progress state or diagnostic text.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub status: Option<CertificateScepStatus>,
    /// Upstream enrollment challenge, omitted from public snapshots.
    #[serde(skip_serializing)]
    pub challenge_password: Option<SensitiveString>,
}

/// One-time enrollment credential row from `/certificate/scep-server/otp/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CertificateScepOtp {
    /// Internal one-time credential row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Secret enrollment password, omitted from public snapshots.
    #[serde(skip_serializing)]
    pub password: Option<SensitiveString>,
    /// Time remaining before this credential expires.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub expires: Option<RouterOsDuration>,
    /// Whether this credential has expired.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub expired: Option<bool>,
    /// Whether an enrollment request has already consumed this credential.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub used: Option<bool>,
}

/// Secret credential reply from `/certificate/scep-server/otp/generate`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CertificateScepOtpGenerated {
    /// Newly generated enrollment password, omitted from public serialization.
    #[serde(skip_serializing)]
    pub password: Option<SensitiveString>,
}
