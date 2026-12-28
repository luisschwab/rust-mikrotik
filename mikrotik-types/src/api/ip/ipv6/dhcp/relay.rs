// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/ipv6/dhcp-relay/option/print`, `/ipv6/dhcp-relay/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;

/// Response row from `/ipv6/dhcp-relay/option/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Ipv6DhcpRelayOption {
    /// `RouterOS` `.id` field.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// `RouterOS` `code` field.
    #[serde(rename = "code", deserialize_with = "crate::optional_from_str")]
    pub code: Option<u16>,
    /// User-supplied comment.
    pub comment: Option<String>,
    /// `RouterOS` `default` field.
    #[serde(rename = "default", deserialize_with = "crate::optional_bool")]
    pub default: Option<bool>,
    /// `RouterOS` `name` field.
    #[serde(rename = "name")]
    pub name: Option<String>,
    /// `RouterOS` `only-if-mac-available` field.
    #[serde(rename = "only-if-mac-available", deserialize_with = "crate::optional_bool")]
    pub only_if_mac_available: Option<bool>,
    /// `RouterOS` `raw-value` field.
    #[serde(rename = "raw-value")]
    pub raw_value: Option<String>,
    /// `RouterOS` `value` field.
    #[serde(rename = "value")]
    pub value: Option<String>,
}

/// Response row from `/ipv6/dhcp-relay/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Ipv6DhcpRelay {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// User-supplied comment.
    pub comment: Option<String>,
    /// Minimum delay before relaying a request, in the `RouterOS` wire format.
    pub delay_threshold: Option<String>,
    /// Relay option set, when supported by this release.
    pub dhcp_options: Option<String>,
    /// Upstream `DHCPv6` server address.
    pub dhcp_server: Option<String>,
    /// Whether this relay is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Client-facing interface.
    pub interface: Option<String>,
    /// Whether the configured relay is currently invalid.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub invalid: Option<bool>,
    /// Link address advertised to the upstream server.
    pub link_address: Option<String>,
    /// Configured relay name.
    pub name: Option<String>,
    /// Whether relayed bindings are retained.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub store_relayed_bindings: Option<bool>,
}
