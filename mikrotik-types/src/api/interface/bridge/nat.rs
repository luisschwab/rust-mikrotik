// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/interface/bridge/nat/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::ip::IpPrefix;

/// Response row from `/interface/bridge/nat/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct BridgeNat {
    /// Internal `RouterOS` rule ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Rule chain, including user-defined chains.
    pub chain: Option<String>,
    /// Rule action.
    pub action: Option<String>,
    /// Whether matching packets are logged.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub log: Option<bool>,
    /// Prefix included in logged messages, including an explicitly empty prefix.
    pub log_prefix: Option<String>,
    /// Ethernet protocol selector, including named and numeric `EtherTypes`.
    pub mac_protocol: Option<String>,
    /// Matched IPv4 address or prefix.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub dst_address: Option<IpPrefix>,
    /// User-supplied comment.
    pub comment: Option<String>,
    /// Whether the rule is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Whether `RouterOS` generated this rule.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub dynamic: Option<bool>,
    /// Whether the rule is invalid.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub invalid: Option<bool>,
    /// Number of matched packets.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub packets: Option<u64>,
    /// Number of matched bytes.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub bytes: Option<u64>,
}
