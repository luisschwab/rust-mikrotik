// SPDX-License-Identifier: MIT OR Apache-2.0

//! Certificates, requests, enrollment and revocation data.

use alloc::vec::Vec;

use serde::Deserialize;
use serde::Serialize;

use super::EndpointSnapshot;
use crate::api::service::Certificate;
use crate::api::service::CertificateBuiltin;
use crate::api::service::CertificateCrl;
use crate::api::service::CertificateScepOtp;
use crate::api::service::CertificateScepRa;
use crate::api::service::CertificateScepRequest;
use crate::api::service::CertificateScepServer;
use crate::api::service::CertificateSettings;

/// Endpoint snapshots collected from the `/certificate` section.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CertificateSnapshot {
    /// `/certificate/builtin/print` rows.
    #[serde(default)]
    pub certificate_builtin_rows: EndpointSnapshot<Vec<CertificateBuiltin>>,
    /// `/certificate/print` rows.
    pub certificates: EndpointSnapshot<Vec<Certificate>>,
    /// `/certificate/settings/print` rows.
    pub certificate_settings: EndpointSnapshot<Vec<CertificateSettings>>,
    /// `/certificate/crl/print` rows, including undownloaded and invalid lists.
    #[serde(default)]
    pub revocation_lists: EndpointSnapshot<Vec<CertificateCrl>>,
    /// `/certificate/scep-server/print` rows.
    #[serde(default)]
    pub scep_servers: EndpointSnapshot<Vec<CertificateScepServer>>,
    /// `/certificate/scep-server/requests/print` rows.
    #[serde(default)]
    pub scep_requests: EndpointSnapshot<Vec<CertificateScepRequest>>,
    /// `/certificate/scep-server/ra/print` rows.
    #[serde(default)]
    pub scep_registration_agents: EndpointSnapshot<Vec<CertificateScepRa>>,
    /// `/certificate/scep-server/otp/print` rows, with passwords excluded from serialization.
    #[serde(default)]
    pub scep_one_time_passwords: EndpointSnapshot<Vec<CertificateScepOtp>>,
}
