// SPDX-License-Identifier: MIT OR Apache-2.0

//! Response types for the `/interface/bridge` menu family.

use alloc::string::String;
use alloc::vec::Vec;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::interface::BridgePortPriority;
use crate::primitives::interface::BridgePortStatus;
use crate::primitives::interface::InterfaceName;
use crate::primitives::system::RouterOsDuration;

/// Response row from `/interface/bridge/port-controller/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct BridgePortController {
    /// Device support information.
    #[serde(rename = ".about")]
    pub about: Option<String>,
    /// Interfaces connecting controlled switches.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub cascade_ports: Vec<InterfaceName>,
    /// Bridge selected for external port control, or `none`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub bridge: Option<InterfaceName>,
    /// Switch selected for external port control, or `none`.
    pub switch: Option<String>,
}

/// Response row from `/interface/bridge/port-extender/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct BridgePortExtender {
    /// Device support information.
    #[serde(rename = ".about")]
    pub about: Option<String>,
    /// Interfaces carrying port-extender control traffic.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub control_ports: Vec<InterfaceName>,
    /// Interfaces excluded from port extension.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub excluded_ports: Vec<InterfaceName>,
    /// Switch selected for port extension, or `none`.
    pub switch: Option<String>,
}

/// Response row from `/interface/bridge/port/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct BridgePort {
    /// Parent interface of the bridge port.
    pub parent: Option<String>,
    /// Whether this port is trusted for ARP.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub trusted_arp: Option<bool>,
    /// Native diagnostic describing pending port activation, when reported.
    #[serde(rename = ".about")]
    pub about: Option<String>,
    /// Legacy designated bridge identifier.
    pub designated_bridge: Option<String>,
    /// Legacy designated port number.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub designated_port_number: Option<u32>,

    /// Next row identifier reported by the API.
    #[serde(rename = ".nextid", deserialize_with = "crate::optional_from_str")]
    pub nextid: Option<RouterOsId>,
    /// Effective spanning-tree path cost.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub actual_path_cost: Option<u32>,
    /// Configured internal spanning-tree path cost.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub internal_path_cost: Option<u32>,
    /// Configured spanning-tree path cost.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub path_cost: Option<u32>,
    /// Spanning-tree diagnostic output.
    pub debug_info: Option<String>,
    /// Hardware switch offload group.
    pub hw_offload_group: Option<String>,
    /// Whether the bridge port is managed.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub managed: Option<bool>,
    /// Whether router advertisements are trusted on this port.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub trusted_ra: Option<bool>,
    /// Trusted dhcpv6 reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub trusted_dhcpv6: Option<bool>,
    /// Designated bridge id reported by `RouterOS`.
    pub designated_bridge_id: Option<String>,
    /// Designated cost reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub designated_cost: Option<u64>,
    /// Designated port id reported by `RouterOS`.
    pub designated_port_id: Option<String>,
    /// Discard transitions reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub discard_transitions: Option<u64>,
    /// Forward transitions reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub forward_transitions: Option<u64>,
    /// Last topology change reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub last_topology_change: Option<RouterOsDuration>,
    /// Port id reported by `RouterOS`.
    pub port_id: Option<String>,
    /// Root path cost reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub root_path_cost: Option<u64>,
    /// Rx bpdu reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub rx_bpdu: Option<u64>,
    /// Rx tc reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub rx_tc: Option<u64>,
    /// Topology changes reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub topology_changes: Option<u64>,
    /// Tx bpdu reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub tx_bpdu: Option<u64>,
    /// Tx tc reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub tx_tc: Option<u64>,

    /// Internal `RouterOS` row id.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Bridge this port belongs to.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub bridge: Option<InterfaceName>,
    /// Bridge member interface.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub interface: Option<InterfaceName>,
    /// Port comment.
    pub comment: Option<String>,
    /// Port VLAN id.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub pvid: Option<u16>,
    /// Bridge port number.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub port_number: Option<u16>,
    /// Bridge port status.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub status: Option<BridgePortStatus>,
    /// Whether this row is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Whether this row is dynamic.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub dynamic: Option<bool>,
    /// Whether this port is inactive.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub inactive: Option<bool>,
    /// Whether this port is forwarding.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub forwarding: Option<bool>,
    /// Whether hardware offload is enabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub hw_offload: Option<bool>,
    /// Whether hardware acceleration is requested.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub hw: Option<bool>,
    /// Whether BPDU guard is enabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub bpdu_guard: Option<bool>,
    /// Whether broadcast flooding is enabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub broadcast_flood: Option<bool>,
    /// Whether fast leave is enabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub fast_leave: Option<bool>,
    /// Whether ingress filtering is enabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub ingress_filtering: Option<bool>,
    /// Whether the port is learning.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub learning: Option<bool>,
    /// Whether the port is an edge port.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub edge_port: Option<bool>,
    /// Whether edge-port discovery is enabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub edge_port_discovery: Option<bool>,
    /// Whether the port is point-to-point.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub point_to_point_port: Option<bool>,
    /// Whether the port is sending RSTP.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub sending_rstp: Option<bool>,
    /// Whether restricted role is enabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub restricted_role: Option<bool>,
    /// Whether restricted TCN is enabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub restricted_tcn: Option<bool>,
    /// Whether tag stacking is enabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub tag_stacking: Option<bool>,
    /// Whether the port is trusted.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub trusted: Option<bool>,
    /// Whether unknown multicast flooding is enabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub unknown_multicast_flood: Option<bool>,
    /// Whether unknown unicast flooding is enabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub unknown_unicast_flood: Option<bool>,
    /// Frame admission policy.
    pub frame_types: Option<String>,
    /// Edge mode.
    pub edge: Option<String>,
    /// Learn mode.
    pub learn: Option<String>,
    /// Horizon setting.
    pub horizon: Option<String>,
    /// Multicast router mode.
    pub multicast_router: Option<String>,
    /// Point-to-point mode.
    pub point_to_point: Option<String>,
    /// Spanning-tree port priority.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub priority: Option<BridgePortPriority>,
    /// STP role.
    pub role: Option<String>,
    /// MVRP applicant state.
    pub mvrp_applicant_state: Option<String>,
    /// MVRP registrar state.
    pub mvrp_registrar_state: Option<String>,
    /// External FDB status.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub external_fdb_status: Option<bool>,
    /// Auto-isolate status.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub auto_isolate: Option<bool>,
}
