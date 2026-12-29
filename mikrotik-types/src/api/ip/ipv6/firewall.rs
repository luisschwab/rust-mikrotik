// SPDX-License-Identifier: MIT OR Apache-2.0

//! Response types for the `/ipv6/firewall` menu family.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::system::RouterOsDateTime;

/// Response row from `/ipv6/firewall/address-list/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Ipv6FirewallAddressListEntry {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// IPv6 address, prefix, or address expression in this list.
    pub address: Option<String>,
    /// User-supplied comment.
    pub comment: Option<String>,
    /// Creation timestamp reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub creation_time: Option<RouterOsDateTime>,
    /// Whether this entry is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Whether `RouterOS` created this entry dynamically.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub dynamic: Option<bool>,
    /// Name of the address list.
    pub list: Option<String>,
}

/// Response row from `/ipv6/firewall/filter/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Ipv6FirewallFilterRule {
    /// Source port or port expression matched by the rule.
    pub src_port: Option<String>,
    /// IPv6 hop limit matcher.
    pub hop_limit: Option<String>,
    /// Destination address list matcher.
    pub dst_address_list: Option<String>,
    /// Incoming interface list matcher.
    pub in_interface_list: Option<String>,
    /// Outgoing interface list matcher.
    pub out_interface_list: Option<String>,
    /// `IPsec` policy selector.
    pub ipsec_policy: Option<String>,
    /// Connection states to match.
    pub connection_state: Option<String>,
    /// Destination address matcher including optional negation.
    pub dst_address: Option<String>,
    /// Incoming interface matcher.
    pub in_interface: Option<String>,
    /// Source address list matcher.
    pub src_address_list: Option<String>,
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Rule action.
    pub action: Option<String>,
    /// Number of bytes matched by this rule.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub bytes: Option<u64>,
    /// Firewall chain containing this rule.
    pub chain: Option<String>,
    /// User-supplied comment.
    pub comment: Option<String>,
    /// Whether this rule is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Whether `RouterOS` created this rule dynamically.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub dynamic: Option<bool>,
    /// Whether the rule is invalid in the current configuration.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub invalid: Option<bool>,
    /// Whether matching traffic is logged.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub log: Option<bool>,
    /// Prefix added to logged packets.
    pub log_prefix: Option<String>,
    /// Number of packets matched by this rule.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub packets: Option<u64>,
    /// Protocol matcher.
    pub protocol: Option<String>,
    /// Destination port or port expression matched by the rule.
    pub dst_port: Option<String>,
    /// Reply sent by a reject action.
    pub reject_with: Option<String>,
    /// Source IPv6 address or matcher expression.
    pub src_address: Option<String>,
}

/// Response row from `/ipv6/firewall/mangle/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Ipv6FirewallMangleRule {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Action configured for the rule.
    pub action: Option<String>,
    /// Number of bytes matched by the rule.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub bytes: Option<u64>,
    /// Firewall chain containing the rule.
    pub chain: Option<String>,
    /// User-supplied comment.
    pub comment: Option<String>,
    /// Whether this rule is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Whether `RouterOS` created this rule dynamically.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub dynamic: Option<bool>,
    /// Whether the rule is invalid in the current configuration.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub invalid: Option<bool>,
    /// Whether matching traffic is logged.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub log: Option<bool>,
    /// Connection mark assigned by this rule.
    pub new_connection_mark: Option<String>,
    /// Packet mark assigned by this rule.
    pub new_packet_mark: Option<String>,
    /// Number of packets matched by the rule.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub packets: Option<u64>,
    /// Whether firewall processing continues after this rule.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub passthrough: Option<bool>,
    /// Protocol matcher.
    pub protocol: Option<String>,
    /// Destination port or port expression matched by the rule.
    pub dst_port: Option<String>,
    /// Source IPv6 address or matcher expression.
    pub src_address: Option<String>,
}

/// Response row from `/ipv6/firewall/nat/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Ipv6FirewallNatRule {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Action configured for the rule.
    pub action: Option<String>,
    /// Number of bytes matched by the rule.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub bytes: Option<u64>,
    /// Firewall chain containing the rule.
    pub chain: Option<String>,
    /// User-supplied comment.
    pub comment: Option<String>,
    /// Whether this rule is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Whether `RouterOS` created this rule dynamically.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub dynamic: Option<bool>,
    /// Whether the rule is invalid in the current configuration.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub invalid: Option<bool>,
    /// Whether matching traffic is logged.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub log: Option<bool>,
    /// Number of packets matched by the rule.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub packets: Option<u64>,
    /// Protocol matcher.
    pub protocol: Option<String>,
    /// Destination port or port expression matched by the rule.
    pub dst_port: Option<String>,
    /// Source IPv6 address or matcher expression.
    pub src_address: Option<String>,
    /// Destination IPv6 address or matcher expression.
    pub dst_address: Option<String>,
    /// Translated IPv6 address or address range.
    pub to_address: Option<String>,
    /// Translated port or port range.
    pub to_ports: Option<String>,
}

/// Response row from `/ipv6/firewall/raw/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Ipv6FirewallRawRule {
    /// Source port or port expression matched by the rule.
    pub src_port: Option<String>,
    /// Incoming interface matcher.
    pub in_interface: Option<String>,
    /// Prefix added to logged packets.
    pub log_prefix: Option<String>,
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Action configured for the rule.
    pub action: Option<String>,
    /// Number of bytes matched by the rule.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub bytes: Option<u64>,
    /// Firewall chain containing the rule.
    pub chain: Option<String>,
    /// User-supplied comment.
    pub comment: Option<String>,
    /// Whether this rule is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Whether `RouterOS` created this rule dynamically.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub dynamic: Option<bool>,
    /// Whether the rule is invalid in the current configuration.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub invalid: Option<bool>,
    /// Whether matching traffic is logged.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub log: Option<bool>,
    /// Number of packets matched by the rule.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub packets: Option<u64>,
    /// Protocol matcher.
    pub protocol: Option<String>,
    /// Destination port or port expression matched by the rule.
    pub dst_port: Option<String>,
    /// Source IPv6 address or matcher expression.
    pub src_address: Option<String>,
    /// Destination IPv6 address or matcher expression.
    pub dst_address: Option<String>,
}
