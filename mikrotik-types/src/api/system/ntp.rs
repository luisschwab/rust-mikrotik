// SPDX-License-Identifier: MIT OR Apache-2.0

//! Response types for the `/system/ntp` menu family.

use alloc::string::String;
use alloc::vec::Vec;
use core::net::IpAddr;
use core::num::NonZeroU8;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::SensitiveString;
use crate::primitives::system::RouterOsDuration;

/// Response row from `/system/ntp/client/servers/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SystemNtpClientServers {
    /// Resolved server address.
    #[serde(
        rename = "resolved-address",
        deserialize_with = "mikrotik_common::serde::optional_empty_from_str"
    )]
    pub resolved_address: Option<IpAddr>,
    /// `RouterOS` `.id` field.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// `RouterOS` `address` field.
    #[serde(rename = "address")]
    pub address: Option<String>,
    /// `RouterOS` `auth-key` field.
    #[serde(rename = "auth-key", skip_serializing)]
    pub auth_key: Option<SensitiveString>,
    /// `RouterOS` `disabled` field.
    #[serde(rename = "disabled", deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// `RouterOS` `dynamic` field.
    #[serde(rename = "dynamic", deserialize_with = "crate::optional_bool")]
    pub dynamic: Option<bool>,
    /// `RouterOS` `iburst` field.
    #[serde(rename = "iburst")]
    pub iburst: Option<String>,
    /// `RouterOS` `max-poll` field.
    #[serde(rename = "max-poll")]
    pub max_poll: Option<String>,
    /// `RouterOS` `min-poll` field.
    #[serde(rename = "min-poll")]
    pub min_poll: Option<String>,
}

/// Response row from `/system/ntp/client/print`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct NtpClient {
    /// Legacy active NTP server address.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub active_server: Option<IpAddr>,
    /// Legacy signed clock adjustment, preserving the reported duration text.
    pub last_adjustment: Option<String>,
    /// Time elapsed since the last rejected NTP packet.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub last_bad_packet_before: Option<RouterOsDuration>,
    /// Source of the last rejected NTP packet.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub last_bad_packet_from: Option<IpAddr>,
    /// Reason the last NTP packet was rejected.
    pub last_bad_packet_reason: Option<String>,
    /// Time elapsed since the last NTP update.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub last_update_before: Option<RouterOsDuration>,
    /// Source of the last NTP update.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub last_update_from: Option<IpAddr>,
    /// Current NTP polling interval.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub poll_interval: Option<RouterOsDuration>,
    /// Server dns names reported by `RouterOS`.
    #[serde(deserialize_with = "crate::comma_list")]
    pub server_dns_names: Vec<String>,

    /// Operating mode configured for this entry.
    pub mode: Option<String>,
    /// Current NTP client synchronization status.
    pub status: Option<String>,
    /// VRF name.
    pub vrf: Option<String>,
    #[serde(deserialize_with = "crate::comma_list")]
    /// Configured NTP server names or addresses.
    pub servers: Vec<String>,
    /// Server currently used for synchronization.
    pub synced_server: Option<String>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Measured NTP frequency drift.
    pub freq_drift: Option<f64>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Stratum reported by the synchronized server.
    pub synced_stratum: Option<u8>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Current system clock offset from the synchronized server.
    pub system_offset: Option<f64>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this feature is enabled.
    pub enabled: Option<bool>,
    /// Legacy primary NTP server.
    pub primary_ntp: Option<String>,
    /// Legacy secondary NTP server.
    pub secondary_ntp: Option<String>,
}

/// Response row from `/system/ntp/server/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct NtpServer {
    /// Broadcast addresses reported by `RouterOS`.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub broadcast_addresses: Vec<IpAddr>,

    /// Authentication key used by the NTP server.
    pub auth_key: Option<String>,
    /// VRF name.
    pub vrf: Option<String>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Stratum advertised when using the local clock.
    pub local_clock_stratum: Option<NonZeroU8>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether broadcast mode is enabled.
    pub broadcast: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this feature is enabled.
    pub enabled: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether NTP manycast mode is enabled.
    pub manycast: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether multicast mode is enabled.
    pub multicast: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether the NTP server uses the router local clock.
    pub use_local_clock: Option<bool>,
}

/// A `/system/ntp/key/print` row.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct NtpKey {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Numeric NTP key identifier.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub key_id: Option<u32>,
    /// NTP authentication secret, excluded from serialized snapshots.
    #[serde(skip_serializing)]
    pub key_val: Option<SensitiveString>,
    /// Administrator comment, if returned by the release.
    pub comment: Option<String>,
}
