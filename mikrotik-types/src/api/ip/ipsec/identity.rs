// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/ip/ipsec/identity/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::SensitiveString;

/// Response row from `/ip/ipsec/identity/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct IpsecIdentity {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// `IPsec` peer name.
    pub peer: Option<String>,
    /// Authentication method.
    pub auth_method: Option<String>,
    /// Policy generation mode.
    pub generate_policy: Option<String>,
    /// Certificate selector used by certificate authentication.
    pub certificate: Option<String>,
    /// EAP methods allowed for this identity.
    pub eap_methods: Option<String>,
    /// Identity matching mode.
    pub match_by: Option<String>,
    /// Notrack firewall chain name.
    pub notrack_chain: Option<String>,
    /// Mode configuration assigned to this identity.
    pub mode_config: Option<String>,
    /// Locally advertised identity.
    pub my_id: Option<String>,
    /// Policy template group name.
    pub policy_template_group: Option<String>,
    /// Remote certificate selector.
    pub remote_certificate: Option<String>,
    /// Required remote identity.
    pub remote_id: Option<String>,
    /// Account name for EAP authentication.
    pub username: Option<String>,
    /// Shared secret, excluded from serialized snapshots.
    #[serde(skip_serializing)]
    pub secret: Option<SensitiveString>,
    /// Private key material, excluded from serialized snapshots.
    #[serde(skip_serializing)]
    pub key: Option<SensitiveString>,
    /// Remote private key material, excluded from serialized snapshots.
    #[serde(skip_serializing)]
    pub remote_key: Option<SensitiveString>,
    /// EAP password, excluded from serialized snapshots.
    #[serde(skip_serializing)]
    pub password: Option<SensitiveString>,
    /// Whether `RouterOS` created this row dynamically.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub dynamic: Option<bool>,
    /// Whether the identity is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// User-supplied comment.
    pub comment: Option<String>,
}
