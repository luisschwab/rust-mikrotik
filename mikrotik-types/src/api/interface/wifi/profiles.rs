// SPDX-License-Identifier: MIT OR Apache-2.0

//! Response types for the `/interface/wifi` menu family.

use alloc::string::String;
use alloc::vec::Vec;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::SensitiveString;
use crate::primitives::interface::InterfaceName;
use crate::primitives::ip::MacAddress;
use crate::primitives::system::RouterOsDuration;

/// Response row from `/interface/wifi/channel/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct WifiChannelProfile {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Profile name.
    pub name: Option<String>,
    /// Selected radio band, as printed by `RouterOS`.
    pub band: Option<String>,
    /// Frequency or frequency list, preserved as `RouterOS` text.
    pub frequency: Option<String>,
    /// Channel width, preserved as `RouterOS` text.
    pub width: Option<String>,
    /// Whether the profile is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Operator comment.
    pub comment: Option<String>,
}

/// Response row from `/interface/wifi/datapath/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct WifiDatapathProfile {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Profile name.
    pub name: Option<String>,
    /// Bridge used by the datapath.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub bridge: Option<InterfaceName>,
    /// Whether stations using this datapath are isolated from one another.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub client_isolation: Option<bool>,
    /// Whether the profile is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Operator comment.
    pub comment: Option<String>,
}

/// Response row from `/interface/wifi/configuration/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct WifiConfigurationProfile {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Profile name.
    pub name: Option<String>,
    /// Network name advertised by the profile.
    pub ssid: Option<String>,
    /// Named channel profile.
    pub channel: Option<String>,
    /// Channel band inherited from the channel profile.
    #[serde(rename = "channel.band")]
    pub channel_band: Option<String>,
    /// Channel frequency inherited from the channel profile.
    #[serde(rename = "channel.frequency")]
    pub channel_frequency: Option<String>,
    /// Channel width inherited from the channel profile.
    #[serde(rename = "channel.width")]
    pub channel_width: Option<String>,
    /// Named datapath profile.
    pub datapath: Option<String>,
    /// Bridge inherited from the datapath profile.
    #[serde(rename = "datapath.bridge", deserialize_with = "crate::optional_from_str")]
    pub datapath_bridge: Option<InterfaceName>,
    /// Whether the profile is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Operator comment.
    pub comment: Option<String>,
}

/// Response row from `/interface/wifi/aaa/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct WifiAaaProfile {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Profile name.
    pub name: Option<String>,
    /// Whether this profile is disabled; enabled native rows may omit the flag.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Interval between interim accounting updates.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub interim_update: Option<RouterOsDuration>,
    /// Operator comment.
    pub comment: Option<String>,
}

/// Response row from `/interface/wifi/steering/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct WifiSteeringProfile {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Profile name.
    pub name: Option<String>,
    /// Whether this profile is disabled; enabled native rows may omit the flag.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Whether radio-resource management is enabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub rrm: Option<bool>,
    /// Whether wireless network management is enabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub wnm: Option<bool>,
    /// Operator comment.
    pub comment: Option<String>,
}

/// Response row from `/interface/wifi/interworking/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct WifiInterworkingProfile {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Profile name.
    pub name: Option<String>,
    /// Whether this profile is disabled; enabled native rows may omit the flag.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Advertised home-network domain names.
    #[serde(deserialize_with = "crate::comma_list")]
    pub domain_names: Vec<String>,
    /// Operator comment.
    pub comment: Option<String>,
}

/// Response row from `/interface/wifi/security/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct WifiSecurityProfile {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Profile name.
    pub name: Option<String>,
    /// Accepted authentication methods, preserved as `RouterOS` text.
    pub authentication_types: Option<String>,
    /// Wireless passphrase, if the API includes it in a privileged response.
    #[serde(skip_serializing)]
    pub passphrase: Option<SensitiveString>,
    /// Whether the profile is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Operator comment.
    pub comment: Option<String>,
}

/// Response row from `/interface/wifi/access-list/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct WifiAccessListRule {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Client MAC address matched by the rule.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub mac_address: Option<MacAddress>,
    /// Result applied to matching clients.
    pub action: Option<String>,
    /// How long a client may remain outside the permitted signal range.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub allow_signal_out_of_range: Option<RouterOsDuration>,
    /// Whether the rule is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Operator comment.
    pub comment: Option<String>,
}

/// Response row from `/interface/wifi/provisioning/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct WifiProvisioningRule {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Provisioning action, preserved as `RouterOS` text.
    pub action: Option<String>,
    /// Master configuration profile selected for matching radios.
    pub master_configuration: Option<String>,
    /// `RouterOS` regular expression matched against the remote CAP identity.
    pub identity_regexp: Option<String>,
    /// Whether the rule is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Operator comment.
    pub comment: Option<String>,
}

/// Response row from `/interface/wifi/network/print`, available since 7.22.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct WifiNetworkProfile {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Network name advertised by the profile.
    pub ssid: Option<String>,
    /// Interval between transmitted beacon frames.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub beacon_interval: Option<RouterOsDuration>,
    /// Whether `RouterOS` manages this network entry.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub managed: Option<bool>,
    /// Whether the profile is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Operator comment.
    pub comment: Option<String>,
}
