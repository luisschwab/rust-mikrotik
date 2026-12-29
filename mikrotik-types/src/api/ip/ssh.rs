// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/ip/ssh/print`.

use alloc::string::String;
use alloc::vec::Vec;

use serde::Deserialize;
use serde::Serialize;

use crate::primitives::ip::IpPrefix;

/// Response row from `/ip/ssh/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Ssh {
    /// Public SSH host key fingerprint.
    pub host_key_fingerprint: Option<String>,
    /// Trusted subnets for SSH host validation.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub known_hosts_trusted_subnets: Vec<IpPrefix>,
    /// Whether SSH known hosts are validated.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub known_hosts_validation: Option<bool>,
    /// Whether SSH forwarding is enabled.
    pub forwarding_enabled: Option<String>,
    /// SSH host key algorithm.
    pub host_key_type: Option<String>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// SSH host key size in bits.
    pub host_key_size: Option<u16>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether SSH allows the none cipher.
    pub allow_none_crypto: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether SSH password login remains allowed even with keys configured.
    pub always_allow_password_login: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether SSH is restricted to stronger cryptographic algorithms.
    pub strong_crypto: Option<bool>,
    /// SSH ciphers enabled by the server.
    pub ciphers: Option<String>,
    /// SSH password-authentication policy.
    pub password_authentication: Option<String>,
    /// SSH public-key authentication policy.
    pub publickey_authentication_options: Option<String>,
}
