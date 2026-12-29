// SPDX-License-Identifier: MIT OR Apache-2.0

//! Response types for the `/caps-man` menu family.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::ArpMode;
use crate::primitives::BridgeHorizon;
use crate::primitives::SensitiveString;
use crate::primitives::WirelessSignalRange;
use crate::primitives::interface::InterfaceName;
use crate::primitives::interface::Mtu;
use crate::primitives::ip::MacAddress;
use crate::primitives::system::RouterOsDuration;

/// Response row from `/caps-man/channel/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct CapsManChannel {
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    /// Channel profile name.
    pub name: Option<String>,
    /// Administrator comment.
    pub comment: Option<String>,
    /// Radio band requested by the profile.
    pub band: Option<String>,
    /// Channel width requested by the profile.
    pub control_channel_width: Option<String>,
    /// Frequency selection syntax, including lists and ranges.
    pub frequency: Option<String>,
    /// Extension-channel selection.
    pub extension_channel: Option<String>,
    /// Secondary frequency selection.
    pub secondary_frequency: Option<String>,
    /// DFS channel selection policy.
    pub skip_dfs_channels: Option<String>,
    /// Channel reselection interval.
    pub reselect_interval: Option<String>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether to retain a selected channel.
    pub save_selected: Option<bool>,
    /// Transmit power requested by the profile.
    pub tx_power: Option<String>,
}

/// Response row from `/caps-man/datapath/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct CapsManDatapath {
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    /// Datapath profile name.
    pub name: Option<String>,
    /// Administrator comment.
    pub comment: Option<String>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Local bridge assigned to CAP traffic.
    pub bridge: Option<InterfaceName>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether CAP traffic is forwarded locally.
    pub local_forwarding: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether wireless clients may communicate with each other.
    pub client_to_client_forwarding: Option<bool>,
    /// VLAN selection mode.
    pub vlan_mode: Option<String>,
    /// VLAN ID assigned to client traffic.
    pub vlan_id: Option<String>,
    /// Interface list receiving dynamically created interfaces.
    pub interface_list: Option<String>,
    /// ARP mode for dynamic CAP interfaces.
    pub arp: Option<ArpMode>,
    /// Configured MTU.
    pub mtu: Option<Mtu>,
    /// Configured layer-2 MTU.
    pub l2mtu: Option<String>,
    /// Bridge path cost.
    pub bridge_cost: Option<String>,
    /// Bridge horizon.
    pub bridge_horizon: Option<BridgeHorizon>,
    /// `OpenFlow` switch assignment.
    pub openflow_switch: Option<String>,
}

/// Response row from `/caps-man/security/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct CapsManSecurity {
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    /// Security profile name.
    pub name: Option<String>,
    /// Administrator comment.
    pub comment: Option<String>,
    /// Accepted authentication methods.
    pub authentication_types: Option<String>,
    /// Unicast encryption algorithms.
    pub encryption: Option<String>,
    /// Group encryption algorithm.
    pub group_encryption: Option<String>,
    /// Rekey interval.
    pub group_key_update: Option<RouterOsDuration>,
    /// EAP methods.
    pub eap_methods: Option<String>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether to disable PMKID.
    pub disable_pmkid: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether RADIUS accounts for EAP clients.
    pub eap_radius_accounting: Option<bool>,
    /// Certificate used for EAP TLS.
    pub tls_certificate: Option<String>,
    /// TLS negotiation mode.
    pub tls_mode: Option<String>,
    /// Wi-Fi shared secret, never emitted in serialized snapshots.
    #[serde(skip_serializing)]
    pub passphrase: Option<SensitiveString>,
}

/// Response row from `/caps-man/rates/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct CapsManRates {
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    /// Rate profile name.
    pub name: Option<String>,
    /// Administrator comment.
    pub comment: Option<String>,
    /// Basic legacy rates.
    pub basic: Option<String>,
    /// Supported legacy rates.
    pub supported: Option<String>,
    /// Basic HT MCS rates.
    pub ht_basic_mcs: Option<String>,
    /// Supported HT MCS rates.
    pub ht_supported_mcs: Option<String>,
    /// Basic VHT MCS rates.
    pub vht_basic_mcs: Option<String>,
    /// Supported VHT MCS rates.
    pub vht_supported_mcs: Option<String>,
}

/// Response row from `/caps-man/configuration/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct CapsManConfiguration {
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    /// Configuration profile name.
    pub name: Option<String>,
    /// Administrator comment.
    pub comment: Option<String>,
    /// Wireless operating mode.
    pub mode: Option<String>,
    /// Advertised service set identifier.
    pub ssid: Option<String>,
    /// Channel profile reference.
    pub channel: Option<String>,
    /// Datapath profile reference.
    pub datapath: Option<String>,
    /// Security profile reference.
    pub security: Option<String>,
    /// Rate profile reference.
    pub rates: Option<String>,
    /// Country regulatory domain.
    pub country: Option<String>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether the SSID is hidden.
    pub hide_ssid: Option<bool>,
    /// Antenna receive-chain selection.
    pub rx_chains: Option<String>,
    /// Antenna transmit-chain selection.
    pub tx_chains: Option<String>,
    /// Multicast forwarding mode.
    pub multicast_helper: Option<String>,
    /// Frame lifetime.
    pub frame_lifetime: Option<String>,
    /// Disconnect timeout.
    pub disconnect_timeout: Option<String>,
    /// CAP installation environment.
    pub installation: Option<String>,
}

/// Response row from `/caps-man/access-list/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct CapsManAccessList {
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    /// Administrator comment.
    pub comment: Option<String>,
    /// Matching client MAC address.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub mac_address: Option<MacAddress>,
    /// Matching MAC mask.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub mac_address_mask: Option<MacAddress>,
    /// Access decision for matching clients.
    pub action: Option<String>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether the rule is disabled.
    pub disabled: Option<bool>,
    /// Matching interface.
    pub interface: Option<String>,
    /// Matching SSID regular expression.
    pub ssid_regexp: Option<String>,
    /// Received-signal range.
    pub signal_range: Option<WirelessSignalRange>,
    /// Time window in which the rule applies.
    pub time: Option<String>,
    /// VLAN assignment mode.
    pub vlan_mode: Option<String>,
    /// VLAN assigned to matching clients.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub vlan_id: Option<u16>,
    /// Per-client private passphrase, never emitted in serialized snapshots.
    #[serde(skip_serializing)]
    pub private_passphrase: Option<SensitiveString>,
}

/// Response row from `/caps-man/provisioning/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct CapsManProvisioning {
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    /// Administrator comment.
    pub comment: Option<String>,
    /// Provisioning action.
    pub action: Option<String>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this rule is disabled.
    pub disabled: Option<bool>,
    /// Configuration applied to the primary interface.
    pub master_configuration: Option<String>,
    /// Additional configurations applied to slave interfaces.
    pub slave_configurations: Option<String>,
    /// Format for generated interface names.
    pub name_format: Option<String>,
    /// Prefix for generated interface names.
    pub name_prefix: Option<String>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Radio MAC selector.
    pub radio_mac: Option<MacAddress>,
    /// Device identity selector.
    pub identity_regexp: Option<String>,
    /// Common-name selector.
    pub common_name_regexp: Option<String>,
    /// Supported hardware mode selector.
    pub hw_supported_modes: Option<String>,
    /// Allowed CAP address ranges.
    pub ip_address_ranges: Option<String>,
}
