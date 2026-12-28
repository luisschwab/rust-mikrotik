// SPDX-License-Identifier: MIT OR Apache-2.0

//! Response types for the `/interface/wireless` menu family.

use alloc::string::String;
use core::net::IpAddr;

use serde::Deserialize;
use serde::Serialize;

use crate::primitives::ip::MacAddress;
use crate::primitives::system::RouterOsDuration;

/// Response row from `/interface/wireless/align/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct WirelessAlign {
    /// Whether alignment uses active mode.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub active_mode: Option<bool>,
    /// Upper audio signal threshold in dBm.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub audio_max: Option<i16>,
    /// Lower audio signal threshold in dBm.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub audio_min: Option<i16>,
    /// MAC address monitored for audio alignment.
    pub audio_monitor: Option<MacAddress>,
    /// MAC address filter used during alignment.
    pub filter_mac: Option<MacAddress>,
    /// Alignment frame size in bytes.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub frame_size: Option<u16>,
    /// Frames sent per second.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub frames_per_second: Option<u16>,
    /// Whether all received frames are considered.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub receive_all: Option<bool>,
    /// Whether alignment accepts all SSIDs.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub ssid_all: Option<bool>,
}

/// Response row from `/interface/wireless/sniffer/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct WirelessSniffer {
    /// Capture file name; empty when file capture is disabled.
    pub file_name: Option<String>,
    /// Time spent on each channel.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub channel_time: Option<RouterOsDuration>,
    /// Capture file limit as reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub file_limit: Option<u64>,
    /// In-memory capture limit as reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub memory_limit: Option<u64>,
    /// Whether the sniffer rotates across channels.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub multiple_channels: Option<bool>,
    /// Whether captured frames retain only headers.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub only_headers: Option<bool>,
    /// Whether frames with receive errors are included.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub receive_errors: Option<bool>,
    /// Whether captured frames are streamed.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub streaming_enabled: Option<bool>,
    /// Maximum streaming rate as reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub streaming_max_rate: Option<u64>,
    /// Destination for streamed frames.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub streaming_server: Option<IpAddr>,
}

/// Response row from `/interface/wireless/snooper/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct WirelessSnooper {
    /// Time spent on each channel.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub channel_time: Option<RouterOsDuration>,
    /// Whether the snooper rotates across channels.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub multiple_channels: Option<bool>,
    /// Whether frames with receive errors are included.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub receive_errors: Option<bool>,
}
