// SPDX-License-Identifier: MIT OR Apache-2.0

//! Response types for the `/interface/ethernet/switch` menu family.

use alloc::string::String;
use alloc::vec::Vec;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::api::interface::EthernetCounters;
use crate::primitives::interface::InterfaceName;

/// Response row from `/interface/ethernet/switch/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case", from = "super::wire::EthernetSwitchRow")]
pub struct EthernetSwitch {
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    /// Name of this ethernet switch.
    pub name: Option<String>,
    #[serde(rename = "type")]
    /// Switch chip type.
    pub switch_type: Option<String>,
    /// Switch port mirrored as the traffic source.
    pub mirror_source: Option<String>,
    /// Switch port receiving mirrored traffic.
    pub mirror_target: Option<String>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether switch CPU-port flow control is enabled.
    pub cpu_flow_control: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether `RouterOS` considers this row invalid.
    pub invalid: Option<bool>,
    #[serde(flatten)]
    /// Driver and hardware counters reported by this row.
    pub counters: EthernetCounters,
}

/// Response row from `/interface/ethernet/switch/port/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case", from = "super::wire::EthernetSwitchPortRow")]
pub struct EthernetSwitchPort {
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Name of this ethernet switch port.
    pub name: Option<InterfaceName>,
    /// Switch chip or switch group associated with the interface.
    pub switch: Option<String>,
    /// VLAN header handling mode for the switch port.
    pub vlan_header: Option<String>,
    /// VLAN mode configured for the switch port.
    pub vlan_mode: Option<String>,
    /// Default VLAN ID assigned to untagged traffic.
    pub default_vlan_id: Option<String>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether `RouterOS` considers this row invalid.
    pub invalid: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this interface or service is running.
    pub running: Option<bool>,
    #[serde(flatten)]
    /// Driver and hardware counters reported by this row.
    pub counters: EthernetCounters,
}

/// Response row from `/interface/ethernet/switch/port-isolation/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct EthernetSwitchPortIsolation {
    /// Next API row identifier.
    #[serde(rename = ".nextid", deserialize_with = "crate::optional_from_str")]
    pub nextid: Option<RouterOsId>,
    /// Whether this isolation entry is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Whether this isolation entry was created dynamically.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub dynamic: Option<bool>,
    /// Forwarding modes matched by the isolation entry.
    #[serde(deserialize_with = "crate::comma_list")]
    pub forwarding_type: Vec<String>,
    /// Switch port profile number.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub port_profile: Option<u32>,
    /// Ports selected by the isolation entry.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub ports: Vec<InterfaceName>,
    /// Protocols matched by the isolation entry.
    #[serde(deserialize_with = "crate::comma_list")]
    pub protocol_type: Vec<String>,
    /// Registration state matched by the isolation entry.
    pub registration_status: Option<String>,
    /// Traffic class matched by the isolation entry.
    pub traffic_type: Option<String>,
    /// Isolation entry direction.
    #[serde(rename = "type")]
    pub isolation_type: Option<String>,

    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Name of this ethernet switch port isolation.
    pub name: Option<InterfaceName>,
    /// Switch chip or switch group associated with the interface.
    pub switch: Option<String>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether `RouterOS` considers this row invalid.
    pub invalid: Option<bool>,
}
