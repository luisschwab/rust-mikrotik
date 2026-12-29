// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/interface/bonding/monitor-slaves`, `/interface/bonding/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::ArpMode;
use crate::primitives::LacpPortFlags;
use crate::primitives::interface::ArpTimeout;
use crate::primitives::interface::InterfaceName;
use crate::primitives::interface::Mtu;
use crate::primitives::ip::MacAddress;

/// Native row from `/interface/bonding/monitor-slaves` with `once=yes`.
/// LACP fields are absent in active-backup mode. Partner state needs a linked
/// peer fixture; the disconnected CHR contract covers local member state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct BondingSlaveMonitor {
    /// Monitor section index, rather than a persistent row ID.
    #[serde(rename = ".section", deserialize_with = "crate::optional_from_str")]
    pub section: Option<u32>,
    /// Interface belonging to the selected bond.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub port: Option<InterfaceName>,
    /// Local LACP state, omitted for non-LACP modes.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub flags: Option<LacpPortFlags>,
    /// Local LACP aggregation key.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub key: Option<u16>,
}

/// Response row from `/interface/bonding/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct BondingInterface {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Bond interface name.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub name: Option<InterfaceName>,
    /// Member interface list.
    pub slaves: Option<String>,
    /// Bonding mode.
    pub mode: Option<String>,
    /// Primary member or automatic selection.
    pub primary: Option<String>,
    /// Member link-monitoring method.
    pub link_monitoring: Option<String>,
    /// ARP policy.
    pub arp: Option<ArpMode>,
    /// ARP probe interval as reported by `RouterOS`.
    pub arp_interval: Option<String>,
    /// ARP timeout mode or duration.
    pub arp_timeout: Option<ArpTimeout>,
    /// ARP probe target list.
    pub arp_ip_targets: Option<String>,
    /// MII polling interval.
    pub mii_interval: Option<String>,
    /// Delay before a member is considered down.
    pub down_delay: Option<String>,
    /// Delay before a member is considered up.
    pub up_delay: Option<String>,
    /// Minimum active link count.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub min_links: Option<u16>,
    /// LACP rate.
    pub lacp_rate: Option<String>,
    /// LACP negotiation mode on supported releases.
    pub lacp_mode: Option<String>,
    /// LACP system identifier.
    pub lacp_system_id: Option<String>,
    /// LACP system priority.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub lacp_system_priority: Option<u16>,
    /// LACP user key.
    pub lacp_user_key: Option<String>,
    /// Multichassis LAG identifier.
    pub mlag_id: Option<String>,
    /// Packet transmit-hash policy.
    pub transmit_hash_policy: Option<String>,
    /// Effective bond MAC address.
    pub mac_address: Option<MacAddress>,
    /// Administratively forced MAC address.
    pub forced_mac_address: Option<MacAddress>,
    /// Configured MTU.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub mtu: Option<Mtu>,
    /// Whether the bond is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Whether the bond currently has a usable member.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub running: Option<bool>,
    /// User-supplied comment.
    pub comment: Option<String>,
}
