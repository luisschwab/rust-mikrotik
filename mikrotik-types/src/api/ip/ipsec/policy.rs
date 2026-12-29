// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/ip/ipsec/policy/group/print`, `/ip/ipsec/policy/print`.

use alloc::string::String;
use core::net::IpAddr;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::ip::IpPrefix;

/// Response row from `/ip/ipsec/policy/group/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IpIpsecPolicyGroup {
    /// `RouterOS` `.id` field.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// `RouterOS` `default` field.
    #[serde(rename = "default", deserialize_with = "crate::optional_bool")]
    pub default: Option<bool>,
    /// `RouterOS` `name` field.
    #[serde(rename = "name")]
    pub name: Option<String>,
}

/// Response row from `/ip/ipsec/policy/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct IpsecPolicy {
    /// Ph2 state reported by `RouterOS`.
    pub ph2_state: Option<String>,

    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Source address or source address matcher.
    pub src_address: Option<IpPrefix>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Destination address or destination address matcher.
    pub dst_address: Option<IpPrefix>,
    /// `IPsec` policy group name.
    pub group: Option<String>,
    /// `IPsec` proposal selected by the policy.
    pub proposal: Option<String>,
    /// Protocol value.
    pub protocol: Option<String>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this is the default row.
    pub default: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this row is disabled.
    pub disabled: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this row was created dynamically by `RouterOS`.
    pub dynamic: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether the `IPsec` policy is a template policy.
    pub template: Option<bool>,
    /// Action taken by the `IPsec` policy.
    pub action: Option<String>,
    /// Whether the policy is active.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub active: Option<bool>,
    /// Comment configured on the policy.
    pub comment: Option<String>,
    /// Destination port selector.
    pub dst_port: Option<String>,
    /// Whether `RouterOS` considers the policy invalid.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub invalid: Option<bool>,
    /// `IPsec` protocols selected by the policy.
    pub ipsec_protocols: Option<String>,
    /// `IPsec` policy level.
    pub level: Option<String>,
    /// Peer associated with the policy.
    pub peer: Option<String>,
    /// Number of active phase-two security associations.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub ph2_count: Option<u32>,
    /// Security-association destination address.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub sa_dst_address: Option<IpAddr>,
    /// Security-association source address.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub sa_src_address: Option<IpAddr>,
    /// Source port selector.
    pub src_port: Option<String>,
    /// Whether the policy uses tunnel mode.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub tunnel: Option<bool>,
}
