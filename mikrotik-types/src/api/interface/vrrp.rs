// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/interface/vrrp/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::ArpMode;
use crate::primitives::SensitiveString;
use crate::primitives::interface::ArpTimeout;
use crate::primitives::interface::InterfaceName;
use crate::primitives::interface::Mtu;
use crate::primitives::ip::MacAddress;
use crate::primitives::system::RouterOsDuration;

/// Response row from `/interface/vrrp/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct VrrpInterface {
    /// Group authority selector, including self, none and an interface name.
    pub group_authority: Option<String>,
    /// Private program executed on a VRRP state transition.
    #[serde(skip_serializing)]
    pub on_backup: Option<SensitiveString>,
    /// Private program executed on a VRRP state transition.
    #[serde(skip_serializing)]
    pub on_fail: Option<SensitiveString>,
    /// Private program executed on a VRRP state transition.
    #[serde(skip_serializing)]
    pub on_master: Option<SensitiveString>,
    /// VRRP authentication password, excluded from snapshots.
    #[serde(skip_serializing)]
    pub password: Option<SensitiveString>,

    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// VRRP interface name.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub name: Option<InterfaceName>,
    /// Underlying interface.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub interface: Option<InterfaceName>,
    /// Virtual router identifier.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub vrid: Option<u8>,
    /// Router priority.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub priority: Option<u8>,
    /// VRRP protocol version.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub version: Option<u8>,
    /// VRRP advertisement interval.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub interval: Option<RouterOsDuration>,
    /// Interface MAC address.
    pub mac_address: Option<MacAddress>,
    /// Configured interface MTU.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub mtu: Option<Mtu>,
    /// ARP mode.
    pub arp: Option<ArpMode>,
    /// ARP timeout mode.
    pub arp_timeout: Option<ArpTimeout>,
    /// Authentication mode.
    pub authentication: Option<String>,
    /// Connection-tracking synchronization mode on supported releases.
    pub connection_tracking_mode: Option<String>,
    /// V3 address-family mode.
    pub v3_protocol: Option<String>,
    /// User-supplied comment.
    pub comment: Option<String>,
    /// Whether preemption is enabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub preemption_mode: Option<bool>,
    /// Whether connection tracking is synchronized.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub sync_connection_tracking: Option<bool>,
    /// Whether v3 uses the v2 checksum form.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub v3_checksum_as_v2: Option<bool>,
    /// Whether the interface is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Whether the interface is running.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub running: Option<bool>,
}
