// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/ip/hotspot/service-port/print`, `/ip/hotspot/ip-binding/print`, `/ip/hotspot/print`.

use alloc::string::String;
use core::net::IpAddr;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::interface::InterfaceName;
use crate::primitives::system::RouterOsDurationOrNone;

/// Response row from `/ip/hotspot/service-port/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IpHotspotServicePort {
    /// `RouterOS` `.id` field.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// `RouterOS` `disabled` field.
    #[serde(rename = "disabled", deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// `RouterOS` `name` field.
    #[serde(rename = "name")]
    pub name: Option<String>,
    /// `RouterOS` `ports` field.
    #[serde(rename = "ports")]
    pub ports: Option<String>,
}

/// Response row from `/ip/hotspot/ip-binding/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct HotspotIpBinding {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Matched address or address range.
    pub address: Option<String>,
    /// Replacement address where configured.
    pub to_address: Option<IpAddr>,
    /// Matched MAC address.
    pub mac_address: Option<String>,
    /// Hotspot server scope.
    pub server: Option<String>,
    /// Binding action reported by `RouterOS`.
    #[serde(rename = "type")]
    pub binding_type: Option<String>,
    /// Whether the binding bypasses hotspot authentication.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub bypassed: Option<bool>,
    /// Whether the binding blocks hotspot access.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub blocked: Option<bool>,
    /// Whether the binding is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Whether the binding is invalid.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub invalid: Option<bool>,
    /// User-supplied comment.
    pub comment: Option<String>,
}

/// Response row from `/ip/hotspot/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct HotspotServer {
    /// Diagnostic state of the hotspot HTTP proxy.
    pub proxy_status: Option<String>,

    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Server name.
    pub name: Option<String>,
    /// Interface serving hotspot clients.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub interface: Option<InterfaceName>,
    /// Address pool name or `none`.
    pub address_pool: Option<String>,
    /// Hotspot profile name.
    pub profile: Option<String>,
    /// Resolved DNS name address when `RouterOS` exposes it.
    pub ip_of_dns_name: Option<IpAddr>,
    /// HTTPS status, spelled in uppercase by the API.
    #[serde(rename = "HTTPS", deserialize_with = "crate::optional_bool")]
    pub https: Option<bool>,
    /// Maximum client addresses per MAC address.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub addresses_per_mac: Option<u32>,
    /// Idle timeout text, including `none` where applicable.
    pub idle_timeout: Option<RouterOsDurationOrNone>,
    /// Keepalive timeout text, including `none` where applicable.
    pub keepalive_timeout: Option<RouterOsDurationOrNone>,
    /// Login timeout text, including `none` where applicable.
    pub login_timeout: Option<String>,
    /// Whether the server is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Whether the server has an invalid configuration.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub invalid: Option<bool>,
}
