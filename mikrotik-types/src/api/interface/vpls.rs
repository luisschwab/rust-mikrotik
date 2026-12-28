// SPDX-License-Identifier: MIT OR Apache-2.0

//! VPLS interface rows available without a live LDP peer.

use alloc::string::String;
use alloc::vec::Vec;
use core::net::IpAddr;
use core::net::Ipv4Addr;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::ArpMode;
use crate::primitives::BgpRouteDistinguisher;
use crate::primitives::BridgeHorizon;
use crate::primitives::InterfaceName;
use crate::primitives::interface::ArpTimeout;
use crate::primitives::ip::MacAddress;

/// Response row from `/interface/vpls/bgp-vpls/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct LegacyBgpVpls {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Configured profile name.
    pub name: Option<String>,
    /// Operator comment.
    pub comment: Option<String>,
    /// Whether the profile is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Whether signaling dependencies make this profile inactive.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub inactive: Option<bool>,
    /// Bridge for generated pseudowire ports.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub bridge: Option<InterfaceName>,
    /// Generated bridge port path cost.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub bridge_cost: Option<u32>,
    /// Generated bridge port split horizon.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub bridge_horizon: Option<BridgeHorizon>,
    /// Advertised pseudowire MTU.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub pw_mtu: Option<u32>,
    /// VPN route distinguisher.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub route_distinguisher: Option<BgpRouteDistinguisher>,
    /// Imported VPN route targets.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub import_route_targets: Vec<BgpRouteDistinguisher>,
    /// Exported VPN route targets.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub export_route_targets: Vec<BgpRouteDistinguisher>,
    /// Pseudowire control word policy.
    pub use_control_word: Option<VplsControlWord>,
    /// Local VPLS site identifier.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub site_id: Option<u32>,
    /// Pseudowire encapsulation reported by `RouterOS`.
    pub pw_type: Option<String>,
}

/// Response row from `/interface/vpls/cisco-bgp-vpls/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct LegacyCiscoBgpVpls {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Configured profile name.
    pub name: Option<String>,
    /// Operator comment.
    pub comment: Option<String>,
    /// Whether the profile is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Whether signaling dependencies make this profile inactive.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub inactive: Option<bool>,
    /// Bridge for generated pseudowire ports.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub bridge: Option<InterfaceName>,
    /// Generated bridge port path cost.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub bridge_cost: Option<u32>,
    /// Generated bridge port split horizon.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub bridge_horizon: Option<BridgeHorizon>,
    /// Advertised pseudowire MTU.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub pw_mtu: Option<u32>,
    /// VPN route distinguisher.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub route_distinguisher: Option<BgpRouteDistinguisher>,
    /// Imported VPN route targets.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub import_route_targets: Vec<BgpRouteDistinguisher>,
    /// Exported VPN route targets.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub export_route_targets: Vec<BgpRouteDistinguisher>,
    /// Pseudowire control word policy.
    pub use_control_word: Option<VplsControlWord>,
    /// Cisco VPLS identifier.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub vpls_id: Option<BgpRouteDistinguisher>,
    /// Layer-two signaling router ID.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub l2router_id: Option<Ipv4Addr>,
}

/// VPLS control-word policy reported by `RouterOS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VplsControlWord {
    /// Inherit the default policy.
    #[serde(rename = "default")]
    Default,
    /// Always include the control word.
    #[serde(rename = "true")]
    Enabled,
    /// Never include the control word.
    #[serde(rename = "false")]
    Disabled,
}

/// `RouterOS` 7 pseudowire control-word policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VplsPwControlWord {
    /// Inherit the default policy.
    Default,
    /// Always include the control word.
    Enabled,
    /// Never include the control word.
    Disabled,
}

/// A `/interface/vpls/print` row.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct VplsInterface {
    /// Automatic bridge port path cost on `RouterOS` 7.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub bridge_cost: Option<u32>,
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Interface name.
    pub name: Option<String>,
    /// Remote signaling peer.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub remote_peer: Option<IpAddr>,
    /// `RouterOS` 7 signaling peer, renamed from `remote-peer`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub peer: Option<IpAddr>,
    /// VPLS tunnel identifier.
    pub vpls_id: Option<String>,
    /// Pseudowire mode.
    pub pw_type: Option<String>,
    /// Advertised pseudowire layer-2 MTU.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub pw_l2mtu: Option<u32>,
    /// Interface MTU.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub mtu: Option<u32>,
    /// Advertised layer-2 MTU.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub advertised_l2mtu: Option<u32>,
    /// ARP mode.
    pub arp: Option<ArpMode>,
    /// ARP entry timeout, including `RouterOS` special values.
    pub arp_timeout: Option<ArpTimeout>,
    /// Interface MAC address.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub mac_address: Option<MacAddress>,
    /// Whether Cisco signaling conventions are used.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub cisco_style: Option<bool>,
    /// Cisco-style pseudowire ID.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub cisco_style_id: Option<u32>,
    /// Whether to use the pseudowire control word.
    pub use_control_word: Option<VplsControlWord>,
    /// `RouterOS` 7 pseudowire control-word policy.
    pub pw_control_word: Option<VplsPwControlWord>,
    /// Whether to skip the running-state check.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disable_running_check: Option<bool>,
    /// Whether the interface is currently running.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub running: Option<bool>,
    /// Whether the interface is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Administrator comment.
    pub comment: Option<String>,
}
