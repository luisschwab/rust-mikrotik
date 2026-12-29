// SPDX-License-Identifier: MIT OR Apache-2.0

//! Response types for the `/interface` menu family.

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

/// Response row from `/interface/6to4/print` on `RouterOS` 7.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct SixToFourInterface {
    /// Tunnel liveness interval and retry count in `RouterOS` keepalive syntax.
    pub keepalive: Option<String>,
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Tunnel interface name.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub name: Option<InterfaceName>,
    /// Local IPv4 endpoint.
    pub local_address: Option<IpAddr>,
    /// Remote IPv4 endpoint.
    pub remote_address: Option<IpAddr>,
    /// Configured tunnel MTU or automatic selection.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub mtu: Option<Mtu>,
    /// Effective tunnel MTU.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub actual_mtu: Option<u32>,
    /// Whether TCP MSS clamping is enabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub clamp_tcp_mss: Option<bool>,
    /// IPv4 fragmentation mode reported by `RouterOS`.
    pub dont_fragment: Option<String>,
    /// DSCP policy reported by `RouterOS`.
    pub dscp: Option<String>,
    /// User-supplied comment.
    pub comment: Option<String>,
    /// Whether the tunnel is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Whether the tunnel is running.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub running: Option<bool>,
}

/// Response row from `/interface/gre/print`, `/interface/ipip/print`,
/// `/interface/gre6/print`, and `/interface/ipipv6/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct IpTunnel {
    /// Pre-shared key for tunnel encryption.
    #[serde(skip_serializing)]
    pub ipsec_secret: Option<crate::primitives::SensitiveString>,
    /// .id reported by `RouterOS`.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Name reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub name: Option<InterfaceName>,
    /// Comment reported by `RouterOS`.
    pub comment: Option<String>,
    /// Actual mtu reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub actual_mtu: Option<u32>,
    /// Allow fast path reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub allow_fast_path: Option<bool>,
    /// Clamp tcp mss reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub clamp_tcp_mss: Option<bool>,
    /// Disabled reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Dont fragment reported by `RouterOS`.
    pub dont_fragment: Option<String>,
    /// Dscp reported by `RouterOS`.
    pub dscp: Option<String>,
    /// Keepalive reported by `RouterOS`.
    pub keepalive: Option<String>,
    /// Local address reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub local_address: Option<IpAddr>,
    /// Mtu reported by `RouterOS`.
    pub mtu: Option<Mtu>,
    /// Remote address reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub remote_address: Option<IpAddr>,
    /// Running reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub running: Option<bool>,
}

/// Response row from `/interface/eoip/print` and `/interface/eoipv6/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct EoipInterface {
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
    /// Actual mtu reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub actual_mtu: Option<u32>,
    /// Allow fast path reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub allow_fast_path: Option<bool>,
    /// Clamp tcp mss reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub clamp_tcp_mss: Option<bool>,
    /// Disabled reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Dont fragment reported by `RouterOS`.
    pub dont_fragment: Option<String>,
    /// Dscp reported by `RouterOS`.
    pub dscp: Option<String>,
    /// Keepalive reported by `RouterOS`.
    pub keepalive: Option<String>,
    /// Local address reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub local_address: Option<IpAddr>,
    /// Mtu reported by `RouterOS`.
    pub mtu: Option<Mtu>,
    /// Remote address reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub remote_address: Option<IpAddr>,
    /// Running reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub running: Option<bool>,
    /// Arp reported by `RouterOS`.
    pub arp: Option<ArpMode>,
    /// Arp timeout reported by `RouterOS`.
    pub arp_timeout: Option<ArpTimeout>,
    /// L2mtu reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub l2mtu: Option<u32>,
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
    /// Tunnel id reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub tunnel_id: Option<u16>,
}
