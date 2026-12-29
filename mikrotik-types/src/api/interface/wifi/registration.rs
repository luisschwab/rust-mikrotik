// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/interface/wifi/registration-table/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::interface::InterfaceName;
use crate::primitives::ip::MacAddress;
use crate::primitives::system::RouterOsDuration;

/// Response row from `/interface/wifi/registration-table/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct WifiRegistration {
    /// Internal `RouterOS` row ID, when returned.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// `WiFi` interface on which the peer is registered.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub interface: Option<InterfaceName>,
    /// MAC address of the registered peer.
    pub mac_address: Option<MacAddress>,
    /// Time elapsed since association.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub uptime: Option<RouterOsDuration>,
    /// Time elapsed since the last peer transmit or receive activity.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub last_activity: Option<RouterOsDuration>,
    /// Whether the peer has successfully authenticated.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub authorized: Option<bool>,
    /// Authentication method used for the peer.
    pub auth_type: Option<String>,
    /// Signal strength received from the peer, in dBm.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub signal: Option<i16>,
    /// Current peer receive rate.
    pub rx_rate: Option<String>,
    /// Current peer transmit rate.
    pub tx_rate: Option<String>,
    /// Current receive throughput from the peer.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub rx_bits_per_second: Option<u64>,
    /// Current transmit throughput to the peer.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub tx_bits_per_second: Option<u64>,
}
