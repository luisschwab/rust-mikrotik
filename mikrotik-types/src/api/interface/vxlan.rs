// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/interface/vxlan/print`, `/interface/vxlan/vteps/print`.

use alloc::string::String;
use core::net::IpAddr;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::ArpMode;
use crate::primitives::LoopProtection;
use crate::primitives::LoopProtectionStatus;
use crate::primitives::interface::ArpTimeout;
use crate::primitives::interface::InterfaceName;
use crate::primitives::interface::Mtu;
use crate::primitives::ip::MacAddress;
use crate::primitives::system::RouterOsDuration;

/// Response row from `/interface/vxlan/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct VxlanInterface {
    /// Whether ARP acceptance is enabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub arp_accept: Option<bool>,
    /// .id reported by `RouterOS`.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Name reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub name: Option<InterfaceName>,
    /// Comment reported by `RouterOS`.
    pub comment: Option<String>,
    /// Allow fast path reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub allow_fast_path: Option<bool>,
    /// Arp reported by `RouterOS`.
    pub arp: Option<ArpMode>,
    /// Arp timeout reported by `RouterOS`.
    pub arp_timeout: Option<ArpTimeout>,
    /// Checksum reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub checksum: Option<bool>,
    /// Disabled reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Dont fragment reported by `RouterOS`.
    pub dont_fragment: Option<String>,
    /// Hw reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub hw: Option<bool>,
    /// Whether hardware offload is active for this VXLAN interface.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub hw_offloaded: Option<bool>,
    /// Layer-2 MTU available to the tunnel.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub l2mtu: Option<u32>,
    /// Learning reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub learning: Option<bool>,
    /// Explicit local VTEP address; omitted when selected automatically.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub local_address: Option<IpAddr>,
    /// Loop protect reported by `RouterOS`.
    pub loop_protect: Option<LoopProtection>,
    /// Loop protect disable time reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub loop_protect_disable_time: Option<RouterOsDuration>,
    /// Loop protect send interval reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub loop_protect_send_interval: Option<RouterOsDuration>,
    /// Loop protect status reported by `RouterOS`.
    pub loop_protect_status: Option<LoopProtectionStatus>,
    /// Mac address reported by `RouterOS`.
    pub mac_address: Option<MacAddress>,
    /// Max fdb size reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub max_fdb_size: Option<u32>,
    /// Mtu reported by `RouterOS`.
    pub mtu: Option<Mtu>,
    /// Port reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub port: Option<u16>,
    /// Rem csum reported by `RouterOS`.
    pub rem_csum: Option<String>,
    /// Running reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub running: Option<bool>,
    /// Ttl reported by `RouterOS`.
    pub ttl: Option<String>,
    /// Vni reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub vni: Option<u32>,
    /// Vtep vrf reported by `RouterOS`.
    pub vtep_vrf: Option<String>,
    /// Vteps ip version reported by `RouterOS`.
    pub vteps_ip_version: Option<String>,
}

/// An `/interface/vxlan/vteps/print` row.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct VxlanVtep {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Owning VXLAN interface.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub interface: Option<InterfaceName>,
    /// Remote VTEP address.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub remote_ip: Option<IpAddr>,
    /// Whether `RouterOS` learned this row dynamically.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub dynamic: Option<bool>,
    /// Whether this entry is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Administrator comment.
    pub comment: Option<String>,
}
