// SPDX-License-Identifier: MIT OR Apache-2.0

//! PPP profiles, secrets and active sessions.

use alloc::vec::Vec;

use serde::Deserialize;
use serde::Serialize;

use super::EndpointSnapshot;
use crate::api::service::PppAaa;
use crate::api::service::PppActive;
use crate::api::service::PppL2tpSecret;
use crate::api::service::PppProfile;
use crate::api::service::PppSecret;

/// Endpoint snapshots collected from the `/ppp` section.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PppSnapshot {
    /// `/ppp/l2tp-secret/print` rows.
    #[serde(default)]
    pub ppp_l2tp_secrets: EndpointSnapshot<Vec<PppL2tpSecret>>,
    /// `/ppp/secret/print` rows.
    #[serde(default)]
    pub ppp_secret_rows: EndpointSnapshot<Vec<PppSecret>>,
    /// `/ppp/active/print` runtime session rows.
    #[serde(default)]
    pub active_sessions: EndpointSnapshot<Vec<PppActive>>,
    /// `/ppp/aaa/print` rows.
    pub ppp_aaa: EndpointSnapshot<Vec<PppAaa>>,
    /// `/ppp/profile/print` rows.
    pub ppp_profiles: EndpointSnapshot<Vec<PppProfile>>,
}
