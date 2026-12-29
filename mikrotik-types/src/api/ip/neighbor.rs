// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/ip/neighbor/print`, `/ip/neighbor/discovery-settings/print`.

use alloc::string::String;
use alloc::vec::Vec;
use core::net::IpAddr;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::interface::InterfaceName;
use crate::primitives::ip::DiscoveryProtocol;
use crate::primitives::ip::MacAddress;
use crate::primitives::ip::SystemCapability;
use crate::primitives::system::RouterOsDuration;
use crate::primitives::system::RouterOsVersion;

/// Response row from `/ip/neighbor/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Neighbor {
    /// Running reported by `RouterOS`.
    pub running: Option<String>,

    /// Internal `RouterOS` row id.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Local interface where the neighbor was seen.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub interface: Option<InterfaceName>,
    /// Remote interface name reported by LLDP/CDP/MNDP.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub interface_name: Option<InterfaceName>,
    /// Neighbor management address.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub address: Option<IpAddr>,
    /// IPv4 neighbor address.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub address4: Option<IpAddr>,
    /// IPv6 neighbor address.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub address6: Option<IpAddr>,
    /// Neighbor MAC address.
    pub mac_address: Option<MacAddress>,
    /// Neighbor identity or hostname.
    pub identity: Option<String>,
    /// Neighbor platform.
    pub platform: Option<String>,
    /// Neighbor `RouterOS` version, when reported.
    #[serde(deserialize_with = "mikrotik_common::serde::optional_empty_from_str")]
    pub version: Option<RouterOsVersion>,
    /// Neighbor board, when reported.
    pub board: Option<String>,
    /// `MikroTik` software id, when reported.
    pub software_id: Option<String>,
    /// Neighbor uptime, when reported.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub uptime: Option<RouterOsDuration>,
    /// Neighbor age.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub age: Option<RouterOsDuration>,
    /// Whether the neighbor row includes IPv6.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub ipv6: Option<bool>,
    /// LLDP system capabilities.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub system_caps: Vec<SystemCapability>,
    /// Enabled LLDP system capabilities.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub system_caps_enabled: Vec<SystemCapability>,
    /// LLDP system description.
    pub system_description: Option<String>,
    /// Whether neighbor discovery unpacks advertised details.
    pub unpack: Option<String>,
    /// Discovery protocols that reported this neighbor.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub discovered_by: Vec<DiscoveryProtocol>,
}

impl Neighbor {
    /// Returns a usable management address, filtering `RouterOS` placeholder values.
    #[must_use]
    pub fn management_address(&self) -> Option<IpAddr> {
        // Neighbor rows carry no local scope ID for connecting to a link-local IPv6 peer.
        self.address.filter(|address| {
            !address.is_unspecified() && !matches!(address, IpAddr::V6(ip) if ip.is_unicast_link_local())
        })
    }

    /// Whether this neighbor looks like a `MikroTik` `RouterOS` device.
    #[must_use]
    pub fn is_mikrotik(&self) -> bool {
        self.board.is_some()
            || self
                .version
                .as_ref()
                .is_some_and(|version| version.as_str().contains("(stable)") || version.as_str().contains("RouterOS"))
    }
}

/// Response row from `/ip/neighbor/discovery-settings/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct NeighborDiscoverySettings {
    /// Whether LLDP advertises the `PoE` input power.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub lldp_poe_in_power: Option<bool>,
    /// Whether LLDP advertises data-center bridging information.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub lldp_dcbx: Option<bool>,

    /// Lldp poe power reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub lldp_poe_power: Option<bool>,

    /// Interface list where neighbor discovery is enabled.
    pub discover_interface_list: Option<String>,
    /// Whether LLDP MAC/PHY configuration TLVs are advertised.
    pub lldp_mac_phy_config: Option<String>,
    /// Whether LLDP maximum-frame-size TLVs are advertised.
    pub lldp_max_frame_size: Option<String>,
    /// VLAN ID advertised in LLDP-MED network policy.
    pub lldp_med_net_policy_vlan: Option<String>,
    /// Operating mode configured for this entry.
    pub mode: Option<String>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Protocol value.
    pub protocol: Vec<DiscoveryProtocol>,
    /// Whether learned neighbors create DNS entries.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub add_dns_entries: Option<bool>,
    /// Suffix applied to learned-neighbor DNS entries.
    pub add_dns_entries_suffix: Option<String>,
    /// Neighbor-discovery announcement interval.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub discover_interval: Option<RouterOsDuration>,
    /// Interfaces used for LLDP dying-gasp announcements.
    pub dying_gasp: Option<String>,
    /// Whether LLDP-MED information is advertised.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub lldp_med: Option<bool>,
    /// Whether VLAN information is advertised through LLDP.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub lldp_vlan_info: Option<bool>,
}
