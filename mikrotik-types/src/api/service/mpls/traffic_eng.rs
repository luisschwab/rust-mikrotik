// SPDX-License-Identifier: MIT OR Apache-2.0

//! MPLS traffic engineering paths, tunnels and interfaces.

use alloc::string::String;
use alloc::vec::Vec;
use core::net::IpAddr;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::InterfaceName;
use crate::primitives::MplsFloodFactor;
use crate::primitives::MplsFloodThreshold;
use crate::primitives::MplsTunnelSource;
use crate::primitives::RouterOsDuration;
use crate::primitives::mpls::MplsPathHop;

/// Response row from `/mpls/traffic-eng/interface/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct MplsTrafficEngInterface {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Diagnostic explaining tunnel availability.
    #[serde(rename = ".about")]
    pub about: Option<String>,
    /// Administrator comment.
    pub comment: Option<String>,
    /// Whether the configuration is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Whether prerequisites make the configuration invalid.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub invalid: Option<bool>,
    /// Interface reserving traffic-engineering resources.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub interface: Option<InterfaceName>,
    /// Reservable bandwidth in bits per second.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub bandwidth: Option<u64>,
    /// Blockade coefficient for resource flooding.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub blockade_k_factor: Option<MplsFloodFactor>,
    /// Resource flood-control coefficient.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub k_factor: Option<MplsFloodFactor>,
    /// Thresholds for falling available bandwidth.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub down_flood_thresholds: Vec<MplsFloodThreshold>,
    /// Thresholds for rising available bandwidth.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub up_flood_thresholds: Vec<MplsFloodThreshold>,
    /// Periodic IGP resource advertisement interval.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub igp_flood_period: Option<RouterOsDuration>,
    /// RSVP refresh interval.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub refresh_time: Option<RouterOsDuration>,
    /// Resource classification bitmask.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub resource_class: Option<u32>,
    /// Traffic-engineering path metric.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub te_metric: Option<u32>,
    /// Local RSVP logical-interface handle.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub lih: Option<u32>,
    /// IPv6 address selected for RSVP signaling.
    #[serde(rename = "local-address-ip6", deserialize_with = "crate::optional_from_str")]
    pub local_address_ip6: Option<IpAddr>,
    /// Remaining reservable bandwidth in bits per second.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub remaining_bw: Option<u64>,
    /// Remaining bandwidth for each reservation priority.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub remaining_bw_prios: Vec<u64>,
    /// Whether RSVP uses UDP encapsulation.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub use_udp: Option<bool>,
}
/// Response row from v7 `/mpls/traffic-eng/tunnel/print` or v6 `/interface/traffic-eng/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct TrafficEngineeringTunnel {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Diagnostic explaining tunnel availability.
    #[serde(rename = ".about")]
    pub about: Option<String>,
    /// Administrator comment.
    pub comment: Option<String>,
    /// Whether the configuration is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Whether prerequisites make the configuration invalid.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub invalid: Option<bool>,
    /// Tunnel interface name.
    pub name: Option<String>,
    /// Resource-class bits excluded when computing the path.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub affinity_exclude: Option<u32>,
    /// Resource-class bits that must all be present.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub affinity_include_all: Option<u32>,
    /// Resource-class bits of which at least one must be present.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub affinity_include_any: Option<u32>,
    /// Remote egress address.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub to_address: Option<IpAddr>,
    /// Explicit or automatic ingress address.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub from_address: Option<MplsTunnelSource>,
    /// Layer-three maximum transmission unit.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub mtu: Option<u32>,
    /// Whether the tunnel is operational.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub running: Option<bool>,
    /// Whether interface running checks are bypassed.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disable_running_check: Option<bool>,
    /// Reserved tunnel bandwidth in bits per second.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub bandwidth: Option<u64>,
    /// Configured percentage limit or disabled sentinel.
    pub bandwidth_limit: Option<String>,
    /// Referenced primary path name or unassigned sentinel.
    pub primary_path: Option<String>,
    /// Interval before retrying the primary path.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub primary_retry_interval: Option<RouterOsDuration>,
    /// Bandwidth averaging interval.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub auto_bandwidth_avg_interval: Option<RouterOsDuration>,
    /// Automatic reservation adjustment interval.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub auto_bandwidth_update_interval: Option<RouterOsDuration>,
    /// Automatic reservation range.
    pub auto_bandwidth_range: Option<String>,
    /// Additional automatic reservation percentage.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub auto_bandwidth_reserve: Option<u32>,
}

/// An `/mpls/traffic-eng/path/print` row.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct MplsTrafficEngPath {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Path name.
    pub name: Option<String>,
    /// Explicit hop addresses and adjacency requirements.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub hops: Vec<MplsPathHop>,
    /// Whether the path is selected dynamically using CSPF.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub use_cspf: Option<bool>,
    /// Whether this path is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Resource classes excluded from the selected path.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub affinity_exclude: Option<u32>,
    /// Resource classes all required on the selected path.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub affinity_include_all: Option<u32>,
    /// Resource classes of which at least one is required.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub affinity_include_any: Option<u32>,
    /// Administrator comment.
    pub comment: Option<String>,
}
