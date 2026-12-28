// SPDX-License-Identifier: MIT OR Apache-2.0

//! Local networks, switch ports and attached hosts.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::net::IpAddr;
use core::str::FromStr;

use serde::Deserialize;
use serde::Serialize;

use crate::ParseError;
use crate::device::TopologyNodeKey;
use crate::primitives::interface::InterfaceName;
use crate::primitives::ip::MacAddress;

/// LAN map assembled from ARP, DHCP lease, and bridge host tables.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanMap {
    /// Router target used to collect the map.
    pub router: TopologyNodeKey,
    /// Known bridge ports on the router.
    pub ports: Vec<LanPort>,
    /// Hosts correlated by MAC address.
    pub hosts: Vec<LanHost>,
}

/// Bridge port shown in a LAN map.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanPort {
    /// Bridge this port belongs to.
    pub bridge: Option<InterfaceName>,
    /// Bridge member interface.
    pub interface: Option<InterfaceName>,
    /// Port VLAN id.
    pub pvid: Option<u16>,
    /// Human comment from `RouterOS`.
    pub comment: Option<String>,
    /// Number of non-local bridge host rows currently seen on this port.
    pub learned_hosts: usize,
}

/// Host shown in a LAN map.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanHost {
    /// Host MAC address.
    pub mac_address: MacAddress,
    /// IP addresses associated through ARP and DHCP leases.
    pub ip_addresses: Vec<IpAddr>,
    /// Hostnames reported by DHCP leases.
    pub host_names: Vec<String>,
    /// Bridge this MAC was learned on.
    pub bridge: Option<InterfaceName>,
    /// Layer-3 interface associated through ARP.
    pub layer3_interface: Option<InterfaceName>,
    /// Bridge port where this MAC was learned.
    pub bridge_port: Option<InterfaceName>,
    /// VLAN id where this MAC was learned.
    pub vlan_id: Option<u16>,
    /// `RouterOS` sources that contributed to this row.
    pub sources: Vec<LanHostSource>,
}

/// Source tables used to identify a LAN host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LanHostSource {
    /// Host was seen in `/ip/arp/print`.
    Arp,
    /// Host was seen in `/ip/dhcp-server/lease/print`.
    DhcpLease,
    /// Host was seen in `/interface/bridge/host/print`.
    BridgeHost,
}

impl fmt::Display for LanHostSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Arp => "arp",
            Self::DhcpLease => "dhcp",
            Self::BridgeHost => "bridge",
        })
    }
}

impl FromStr for LanHostSource {
    type Err = ParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "arp" => Ok(Self::Arp),
            "dhcp" => Ok(Self::DhcpLease),
            "bridge" => Ok(Self::BridgeHost),
            _ => Err(ParseError::LanHostSource),
        }
    }
}
