// SPDX-License-Identifier: MIT OR Apache-2.0

//! Response types for the `/interface/wireless` menu family.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::MacAddress;
use crate::primitives::SensitiveString;
use crate::primitives::WirelessInterfaceSelector;
use crate::primitives::WirelessMhz;
use crate::primitives::WirelessPrivateAlgorithm;
use crate::primitives::WirelessSignalGrace;
use crate::primitives::WirelessSignalRange;
use crate::primitives::WirelessTimeWindow;

/// Response row from `/interface/wireless/access-list/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct WirelessAccessList {
    /// Time-of-day and weekday restriction, absent when unrestricted.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub time: Option<WirelessTimeWindow>,
    /// Internal row identifier.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Station MAC address.
    pub mac_address: Option<MacAddress>,
    /// Interface selection.
    pub interface: Option<WirelessInterfaceSelector>,
    /// Inclusive permitted signal range.
    pub signal_range: Option<WirelessSignalRange>,
    /// Grace interval for out-of-range signal.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub allow_signal_out_of_range: Option<WirelessSignalGrace>,
    /// Whether authentication is permitted.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub authentication: Option<bool>,
    /// Whether station forwarding is permitted.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub forwarding: Option<bool>,
    /// AP transmit limit in bits per second.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub ap_tx_limit: Option<u64>,
    /// Station transmit limit in bits per second.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub client_tx_limit: Option<u64>,
    /// Private encryption override.
    pub private_algo: Option<WirelessPrivateAlgorithm>,
    /// Private encryption key, excluded from public snapshots.
    #[serde(skip_serializing)]
    pub private_key: Option<SensitiveString>,
    /// Private pre-shared key, excluded from public snapshots.
    #[serde(skip_serializing)]
    pub private_pre_shared_key: Option<SensitiveString>,
    /// Management protection key, excluded from public snapshots.
    #[serde(skip_serializing)]
    pub management_protection_key: Option<SensitiveString>,
    /// VLAN policy mode as reported on the wire.
    pub vlan_mode: Option<String>,
    /// VLAN identifier.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub vlan_id: Option<u16>,
    /// Whether the rule is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Administrative comment.
    pub comment: Option<String>,
}

/// Response row from `/interface/wireless/connect-list/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct WirelessConnectList {
    /// Internal row identifier.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Interface reference; an omitted interface has an explicit unassigned sentinel.
    pub interface: Option<WirelessInterfaceSelector>,
    /// Whether connection is permitted.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub connect: Option<bool>,
    /// Access point MAC address.
    pub mac_address: Option<MacAddress>,
    /// SSID match.
    pub ssid: Option<String>,
    /// Inclusive permitted signal range.
    pub signal_range: Option<WirelessSignalRange>,
    /// Grace interval for out-of-range signal.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub allow_signal_out_of_range: Option<WirelessSignalGrace>,
    /// Area prefix match.
    pub area_prefix: Option<String>,
    /// Security profile name or native none sentinel.
    pub security_profile: Option<String>,
    /// Protocol selection as reported on the wire.
    pub wireless_protocol: Option<String>,
    /// Interworking match expression as reported on the wire.
    pub interworking: Option<String>,
    /// Interworking network type match as reported on the wire.
    pub iw_network_type: Option<String>,
    /// Venue match expression as reported on the wire.
    pub iw_venue: Option<String>,
    /// Homogeneous extended service set identifier.
    pub iw_hessid: Option<MacAddress>,
    /// Interworking match expression retained as native wire text.
    pub iw_internet: Option<String>,
    /// Interworking match expression retained as native wire text.
    pub iw_asra: Option<String>,
    /// Interworking match expression retained as native wire text.
    pub iw_esr: Option<String>,
    /// Interworking match expression retained as native wire text.
    pub iw_uesa: Option<String>,
    /// Interworking match expression retained as native wire text.
    pub iw_hotspot20: Option<String>,
    /// Interworking match expression retained as native wire text.
    pub iw_hotspot20_dgaf: Option<String>,
    /// Interworking match expression retained as native wire text.
    pub iw_roaming_ois: Option<String>,
    /// Interworking match expression retained as native wire text.
    pub iw_authentication_types: Option<String>,
    /// Interworking match expression retained as native wire text.
    pub iw_ipv4_availability: Option<String>,
    /// Interworking match expression retained as native wire text.
    pub iw_ipv6_availability: Option<String>,
    /// Interworking match expression retained as native wire text.
    pub iw_realms: Option<String>,
    /// Cellular network match expression retained as native wire text.
    #[serde(rename = "3gpp")]
    pub three_gpp: Option<String>,
    /// Connection capability match expression retained as native wire text.
    pub iw_connection_capabilities: Option<String>,
    /// Whether the rule is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Administrative comment.
    pub comment: Option<String>,
}

/// Response row from `/interface/wireless/channels/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct WirelessChannel {
    /// Administrative comment, absent until configured.
    pub comment: Option<String>,
    /// Internal row identifier.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Channel list name.
    pub list: Option<String>,
    /// Channel definition name.
    pub name: Option<String>,
    /// Exact center frequency in MHz.
    pub frequency: Option<WirelessMhz>,
    /// Exact channel width in MHz.
    pub width: Option<WirelessMhz>,
    /// Radio band selection as reported on the wire.
    pub band: Option<String>,
    /// Extension channel selection as reported on the wire.
    pub extension_channel: Option<String>,
    /// Whether the channel definition is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
}
