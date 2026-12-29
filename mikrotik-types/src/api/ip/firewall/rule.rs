// SPDX-License-Identifier: MIT OR Apache-2.0

//! Rules shared by IPv4 and IPv6 firewall menus.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::FirewallDscpMatch;
use crate::primitives::FirewallPriorityMatch;
use crate::primitives::ip::PortScanDetection;

/// Common response row shape for firewall filter, NAT, mangle, and raw rules.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct FirewallRule {
    /// Port-scan detection thresholds and weights.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub psd: Option<PortScanDetection>,
    /// Named layer-7 protocol matcher.
    pub layer7_protocol: Option<String>,
    /// Response sent by a reject action.
    pub reject_with: Option<String>,
    /// Packet priority matcher, including negated values such as `!7`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub priority: Option<FirewallPriorityMatch>,
    /// Packet payload substring matched by this rule.
    pub content: Option<String>,
    /// Address list populated by this rule.
    pub address_list: Option<String>,
    /// Address-list lifetime, including permanent-entry policies.
    pub address_list_timeout: Option<String>,
    /// NAT state matcher, including optional negation.
    pub connection_nat_state: Option<String>,
    /// DSCP matcher, including optional negation.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub dscp: Option<FirewallDscpMatch>,

    /// Diagnostic explaining the current row state.
    #[serde(rename = ".about")]
    pub about: Option<String>,
    /// Prefix added to logged packets.
    pub log_prefix: Option<String>,
    /// Destination address type matcher, including optional negation.
    pub dst_address_type: Option<String>,
    /// Connection mark reported by `RouterOS`.
    pub connection_mark: Option<String>,
    /// New packet mark reported by `RouterOS`.
    pub new_packet_mark: Option<String>,
    /// Packet mark reported by `RouterOS`.
    pub packet_mark: Option<String>,
    /// Hw offload reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub hw_offload: Option<bool>,
    /// New dscp reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub new_dscp: Option<u8>,
    /// Src address type reported by `RouterOS`.
    pub src_address_type: Option<String>,
    /// Hotspot reported by `RouterOS`.
    pub hotspot: Option<String>,
    /// Jump target reported by `RouterOS`.
    pub jump_target: Option<String>,
    /// New priority reported by `RouterOS`.
    pub new_priority: Option<String>,
    /// Icmp options reported by `RouterOS`.
    pub icmp_options: Option<String>,
    /// Limit reported by `RouterOS`.
    pub limit: Option<String>,

    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    /// Firewall chain name.
    pub chain: Option<String>,
    /// Action configured for this row.
    pub action: Option<String>,
    /// Protocol value.
    pub protocol: Option<String>,
    /// Comment configured on this firewall rule.
    #[serde(deserialize_with = "crate::api::optional_display_text")]
    pub comment: Option<String>,
    /// Connection states matched by the firewall rule.
    pub connection_state: Option<String>,
    /// Source address or source address matcher.
    pub src_address: Option<String>,
    /// Destination address or destination address matcher.
    pub dst_address: Option<String>,
    /// Source address list matched by the firewall rule.
    pub src_address_list: Option<String>,
    /// Destination address list matched by the firewall rule.
    pub dst_address_list: Option<String>,
    /// Ingress interface matched by the firewall rule.
    pub in_interface: Option<String>,
    /// Ingress interface list matched by the firewall rule.
    pub in_interface_list: Option<String>,
    /// Egress interface matched by the firewall rule.
    pub out_interface: Option<String>,
    /// Egress interface list matched by the firewall rule.
    pub out_interface_list: Option<String>,
    /// Destination ports matched by the firewall rule.
    pub dst_port: Option<String>,
    /// Source ports matched by the firewall rule.
    pub src_port: Option<String>,
    /// Address or address range used by NAT translation actions.
    pub to_addresses: Option<String>,
    /// Port or port range used by NAT translation actions.
    pub to_ports: Option<String>,
    /// `IPsec` policy matcher used by the firewall rule.
    pub ipsec_policy: Option<String>,
    /// TCP flags matched by the firewall rule.
    pub tcp_flags: Option<String>,
    /// MSS value set by the firewall rule.
    pub new_mss: Option<String>,
    /// Routing mark set by the firewall rule.
    pub new_routing_mark: Option<String>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Byte counter for this row.
    pub bytes: Option<u64>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Packet counter for this row.
    pub packets: Option<u64>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this row is disabled.
    pub disabled: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this row was created dynamically by `RouterOS`.
    pub dynamic: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether `RouterOS` considers this row invalid.
    pub invalid: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether matching firewall traffic is logged.
    pub log: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether firewall processing continues after this rule.
    pub passthrough: Option<bool>,
    /// Connection mark assigned by this rule.
    pub new_connection_mark: Option<String>,
}
