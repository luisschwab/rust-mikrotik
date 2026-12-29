// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/interface/bridge/print`, `/interface/bridge/settings/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::ArpMode;
use crate::primitives::DhcpAgentIdTemplate;
use crate::primitives::interface::ArpTimeout;
use crate::primitives::interface::InterfaceName;
use crate::primitives::interface::Mtu;
use crate::primitives::ip::MacAddress;
use crate::primitives::system::RouterOsDuration;

/// Response row from `/interface/bridge/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Bridge {
    /// Whether IGMP queries use the bridge address instead of 0.0.0.0.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub querier_uses_bridge_address: Option<bool>,
    /// Add dhcp option82 reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub add_dhcp_option82: Option<bool>,

    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Name of this bridge.
    pub name: Option<InterfaceName>,
    /// Comment configured on this bridge.
    pub comment: Option<String>,
    /// ARP handling mode.
    pub arp: Option<ArpMode>,
    /// Timeout used for learned ARP entries.
    pub arp_timeout: Option<ArpTimeout>,
    /// `EtherType` used for bridge VLAN filtering.
    pub ether_type: Option<String>,
    /// Bridge frame admission policy.
    pub frame_types: Option<String>,
    /// Bridge port cost calculation mode.
    pub port_cost_mode: Option<String>,
    /// Priority value used by the entry.
    pub priority: Option<String>,
    /// Spanning tree protocol mode used by the bridge.
    pub protocol_mode: Option<String>,
    /// Configured MTU.
    pub mtu: Option<Mtu>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Actual MTU currently in use.
    pub actual_mtu: Option<u32>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Layer-2 MTU.
    pub l2mtu: Option<u32>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Port VLAN ID.
    pub pvid: Option<u16>,
    /// MAC address associated with this row.
    pub mac_address: Option<MacAddress>,
    /// Administrative MAC address configured for the bridge.
    pub admin_mac: Option<MacAddress>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether `RouterOS` automatically selects the bridge MAC address.
    pub auto_mac: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this row is disabled.
    pub disabled: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this interface or service is running.
    pub running: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether DHCP snooping is enabled on the bridge.
    pub dhcp_snooping: Option<bool>,
    /// DHCP option 82 circuit ID expression configured on the bridge.
    pub dhcp_agent_circuit_id: Option<DhcpAgentIdTemplate>,
    /// DHCP option 82 remote ID expression configured on the bridge.
    pub dhcp_agent_remote_id: Option<DhcpAgentIdTemplate>,
    /// `DHCPv6` option 18 circuit ID expression configured on the bridge.
    pub dhcpv6_agent_circuit_id: Option<DhcpAgentIdTemplate>,
    /// `DHCPv6` option 37 remote ID expression configured on the bridge.
    pub dhcpv6_agent_remote_id: Option<DhcpAgentIdTemplate>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether bridge fast-forward is enabled.
    pub fast_forward: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether IGMP snooping is enabled.
    pub igmp_snooping: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether ingress VLAN filtering is enabled.
    pub ingress_filtering: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether MVRP is enabled.
    pub mvrp: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether bridge VLAN filtering is enabled.
    pub vlan_filtering: Option<bool>,
    /// Time after which an inactive forwarding-database entry expires.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub ageing_time: Option<RouterOsDuration>,
    /// Whether `DHCPv6` snooping is enabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub dhcpv6_snooping: Option<bool>,
    /// Whether this bridge was created dynamically by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub dynamic: Option<bool>,
    /// Spanning-tree forward-delay interval.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub forward_delay: Option<RouterOsDuration>,
    /// Whether traffic to reserved MAC addresses is forwarded.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub forward_reserved_addresses: Option<bool>,
    /// IGMP protocol version used by the bridge querier.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub igmp_version: Option<u8>,
    /// Last-member multicast query interval.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub last_member_interval: Option<RouterOsDuration>,
    /// Number of last-member multicast queries.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub last_member_query_count: Option<u32>,
    /// Last-member query interval reported under the `RouterOS` 7.25 field name.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub last_member_query_interval: Option<RouterOsDuration>,
    /// Whether this row is managed internally by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub managed: Option<bool>,
    /// Maximum number of multicast-router hops.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub max_hops: Option<u8>,
    /// Configured learned-entry limit, including symbolic values such as `auto`.
    pub max_learned_entries: Option<String>,
    /// Spanning-tree maximum-message-age interval.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub max_message_age: Option<RouterOsDuration>,
    /// Multicast membership interval.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub membership_interval: Option<RouterOsDuration>,
    /// MLAG heartbeat interval.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub mlag_heartbeat: Option<RouterOsDuration>,
    /// MLAG initialization delay.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub mlag_init_delay: Option<RouterOsDuration>,
    /// Whether MLAG allows LACP fallback.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub mlag_lacp_fallback: Option<bool>,
    /// MLAG peer port.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub mlag_peer_port: Option<InterfaceName>,
    /// MLAG system priority.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub mlag_priority: Option<u16>,
    /// MLD protocol version used by the bridge querier.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub mld_version: Option<u8>,
    /// Whether the bridge acts as a multicast querier.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub multicast_querier: Option<bool>,
    /// Multicast-router behavior.
    pub multicast_router: Option<String>,
    /// Multicast querier interval.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub querier_interval: Option<RouterOsDuration>,
    /// General multicast query interval.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub query_interval: Option<RouterOsDuration>,
    /// Multicast query-response interval.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub query_response_interval: Option<RouterOsDuration>,
    /// Whether IPv6 router advertisements are guarded.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub ra_guard: Option<bool>,
    /// MSTP region revision.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub region_revision: Option<u16>,
    /// MSTP region identifier, exposed when the bridge uses MSTP.
    pub region_name: Option<String>,
    /// Number of startup multicast queries.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub startup_query_count: Option<u32>,
    /// Startup multicast query interval.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub startup_query_interval: Option<RouterOsDuration>,
    /// Spanning-tree transmit hold count.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub transmit_hold_count: Option<u32>,
}

/// Response row from `/interface/bridge/settings/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct BridgeSettings {
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether fast path forwarding is allowed.
    pub allow_fast_path: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether bridge fast path is currently active.
    pub bridge_fast_path_active: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether bridged traffic is passed through the IP firewall.
    pub use_ip_firewall: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether bridged `PPPoE` traffic is passed through the IP firewall.
    pub use_ip_firewall_for_pppoe: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether bridged VLAN traffic is passed through the IP firewall.
    pub use_ip_firewall_for_vlan: Option<bool>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Bytes forwarded through bridge fast-forward.
    pub bridge_fast_forward_bytes: Option<u64>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Packets forwarded through bridge fast-forward.
    pub bridge_fast_forward_packets: Option<u64>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Bytes forwarded through bridge fast path.
    pub bridge_fast_path_bytes: Option<u64>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Packets forwarded through bridge fast path.
    pub bridge_fast_path_packets: Option<u64>,
}
