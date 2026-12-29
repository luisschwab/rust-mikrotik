// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/interface/wireless/registration-table/print`.

use alloc::string::String;
use alloc::vec::Vec;
use core::net::IpAddr;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::interface::InterfaceName;
use crate::primitives::ip::MacAddress;
use crate::primitives::system::RouterOsDuration;
use crate::primitives::system::RouterOsVersion;

/// Response row from `/interface/wireless/registration-table/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct WirelessRegistration {
    /// Ap reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub ap: Option<bool>,
    /// Bridge reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub bridge: Option<bool>,
    /// Bytes reported by `RouterOS`.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub bytes: Vec<u64>,
    /// Distance reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub distance: Option<u64>,
    /// Encryption reported by `RouterOS`.
    pub encryption: Option<String>,
    /// Frame bytes reported by `RouterOS`.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub frame_bytes: Vec<u64>,
    /// Frames reported by `RouterOS`.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub frames: Vec<u64>,
    /// Group encryption reported by `RouterOS`.
    pub group_encryption: Option<String>,
    /// Last ip reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub last_ip: Option<IpAddr>,
    /// Packets reported by `RouterOS`.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub packets: Vec<u64>,
    /// Radio name reported by `RouterOS`.
    pub radio_name: Option<String>,
    /// Routeros version reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub routeros_version: Option<RouterOsVersion>,
    /// Rx ccq reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub rx_ccq: Option<u64>,
    /// Signal strength ch0 reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub signal_strength_ch0: Option<i64>,
    /// Signal strength ch1 reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub signal_strength_ch1: Option<i64>,
    /// Signal to noise reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub signal_to_noise: Option<u64>,
    /// Strength at rates reported by `RouterOS`.
    #[serde(deserialize_with = "crate::comma_list")]
    pub strength_at_rates: Vec<String>,
    /// Tdma retx reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub tdma_retx: Option<u64>,
    /// Tdma rx size reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub tdma_rx_size: Option<u64>,
    /// Tdma timing offset reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub tdma_timing_offset: Option<u64>,
    /// Tdma tx size reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub tdma_tx_size: Option<u64>,
    /// Tdma winfull reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub tdma_winfull: Option<u64>,
    /// Tx ccq reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub tx_ccq: Option<u64>,
    /// Tx rate set reported by `RouterOS`.
    pub tx_rate_set: Option<String>,
    /// Tx signal strength reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub tx_signal_strength: Option<i64>,
    /// Tx signal strength ch0 reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub tx_signal_strength_ch0: Option<i64>,
    /// Tx signal strength ch1 reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub tx_signal_strength_ch1: Option<i64>,
    /// Wds reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub wds: Option<bool>,
    /// Compression reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub compression: Option<bool>,
    /// Framing mode reported by `RouterOS`.
    pub framing_mode: Option<String>,
    /// Hw frame bytes reported by `RouterOS`.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub hw_frame_bytes: Vec<u64>,
    /// Hw frames reported by `RouterOS`.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub hw_frames: Vec<u64>,
    /// Management protection reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub management_protection: Option<bool>,
    /// Nstreme reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub nstreme: Option<bool>,
    /// Nstreme plus reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub nstreme_plus: Option<bool>,
    /// P throughput reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub p_throughput: Option<u64>,
    /// Tx frames timed out reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub tx_frames_timed_out: Option<u64>,
    /// Wmm enabled reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub wmm_enabled: Option<bool>,
    /// Framing limit reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub framing_limit: Option<u64>,

    /// Internal `RouterOS` row ID, when returned.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Wireless interface on which the peer is registered.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub interface: Option<InterfaceName>,
    /// MAC address of the registered peer.
    pub mac_address: Option<MacAddress>,
    /// Time elapsed since the peer associated with the access point.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub uptime: Option<RouterOsDuration>,
    /// Time elapsed since the last peer transmit or receive activity.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub last_activity: Option<RouterOsDuration>,
    /// Whether 802.1X permits data exchange with the peer.
    #[serde(rename = "802.1x-port-enabled", deserialize_with = "crate::optional_bool")]
    pub dot1x_port_enabled: Option<bool>,
    /// Authentication method used for the peer.
    pub authentication_type: Option<String>,
    /// Average signal strength reported for the peer.
    pub signal_strength: Option<String>,
    /// Current peer receive rate.
    pub rx_rate: Option<String>,
    /// Current peer transmit rate.
    pub tx_rate: Option<String>,
}
