// SPDX-License-Identifier: MIT OR Apache-2.0

//! Response types for the `/ipv6/nd` menu family.

use alloc::string::String;
use alloc::vec::Vec;
use core::net::Ipv6Addr;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::interface::InterfaceName;
use crate::primitives::ip::IpPrefix;
use crate::primitives::system::RouterOsDuration;

/// Response row from `/ipv6/nd/prefix/default/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Ipv6NdPrefixDefault {
    /// `RouterOS` `autonomous` field.
    #[serde(rename = "autonomous", deserialize_with = "crate::optional_bool")]
    pub autonomous: Option<bool>,
    /// `RouterOS` `dhcp6-pd-preferred` field.
    #[serde(rename = "dhcp6-pd-preferred", deserialize_with = "crate::optional_bool")]
    pub dhcp6_pd_preferred: Option<bool>,
    /// `RouterOS` `preferred-lifetime` field.
    #[serde(rename = "preferred-lifetime", deserialize_with = "crate::optional_from_str")]
    pub preferred_lifetime: Option<RouterOsDuration>,
    /// `RouterOS` `valid-lifetime` field.
    #[serde(rename = "valid-lifetime", deserialize_with = "crate::optional_from_str")]
    pub valid_lifetime: Option<RouterOsDuration>,
}

/// Response row from `/ipv6/nd/prefix/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Ipv6NdPrefix {
    /// Operator comment.
    pub comment: Option<String>,
    /// `RouterOS` `.id` field.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// `RouterOS` `6to4-interface` field.
    #[serde(rename = "6to4-interface")]
    pub field_6to4_interface: Option<String>,
    /// `RouterOS` `autonomous` field.
    #[serde(rename = "autonomous", deserialize_with = "crate::optional_bool")]
    pub autonomous: Option<bool>,
    /// `RouterOS` `dhcp6-pd-preferred` field.
    #[serde(rename = "dhcp6-pd-preferred", deserialize_with = "crate::optional_bool")]
    pub dhcp6_pd_preferred: Option<bool>,
    /// `RouterOS` `disabled` field.
    #[serde(rename = "disabled", deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// `RouterOS` `dynamic` field.
    #[serde(rename = "dynamic", deserialize_with = "crate::optional_bool")]
    pub dynamic: Option<bool>,
    /// `RouterOS` `interface` field.
    #[serde(rename = "interface", deserialize_with = "crate::optional_from_str")]
    pub interface: Option<InterfaceName>,
    /// `RouterOS` `invalid` field.
    #[serde(rename = "invalid", deserialize_with = "crate::optional_bool")]
    pub invalid: Option<bool>,
    /// `RouterOS` `on-link` field.
    #[serde(rename = "on-link", deserialize_with = "crate::optional_bool")]
    pub on_link: Option<bool>,
    /// `RouterOS` `preferred-lifetime` field.
    #[serde(rename = "preferred-lifetime", deserialize_with = "crate::optional_from_str")]
    pub preferred_lifetime: Option<RouterOsDuration>,
    /// `RouterOS` `prefix` field.
    #[serde(rename = "prefix", deserialize_with = "crate::optional_from_str")]
    pub prefix: Option<IpPrefix>,
    /// `RouterOS` `valid-lifetime` field.
    #[serde(rename = "valid-lifetime", deserialize_with = "crate::optional_from_str")]
    pub valid_lifetime: Option<RouterOsDuration>,
}

/// Response row from `/ipv6/nd/settings/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Ipv6NdSettings {
    /// `RouterOS` `router-advertisement-route-distance` field.
    #[serde(
        rename = "router-advertisement-route-distance",
        deserialize_with = "crate::optional_from_str"
    )]
    pub router_advertisement_route_distance: Option<u32>,
    /// Advertised option names ignored while processing router advertisements.
    #[serde(
        rename = "router-advertisement-ignored-options",
        deserialize_with = "crate::comma_list"
    )]
    pub router_advertisement_ignored_options: Vec<String>,
}

/// Response row from `/ipv6/nd/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Ipv6NeighborDiscovery {
    /// NAT64 prefixes advertised in PREF64 router advertisement options.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub pref64: Vec<IpPrefix>,
    /// Explicit recursive DNS servers advertised instead of system DNS servers.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub dns: Vec<Ipv6Addr>,
    /// Diagnostic explaining the current discovery state.
    #[serde(rename = ".about")]
    pub about: Option<String>,

    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    /// IPv6 hop limit advertised by neighbor discovery.
    pub hop_limit: Option<String>,
    /// Interface associated with this row.
    pub interface: Option<String>,
    /// Configured MTU.
    pub mtu: Option<String>,
    /// Interval between router advertisements.
    pub ra_interval: Option<String>,
    /// Router preference advertised in IPv6 router advertisements.
    pub ra_preference: Option<String>,
    /// Reachable time advertised by IPv6 neighbor discovery.
    pub reachable_time: Option<String>,
    /// Retransmit interval advertised by IPv6 neighbor discovery.
    pub retransmit_interval: Option<String>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Delay before sending IPv6 router advertisements.
    pub ra_delay: Option<RouterOsDuration>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Router lifetime advertised in IPv6 router advertisements.
    pub ra_lifetime: Option<RouterOsDuration>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether DNS information is advertised through IPv6 neighbor discovery.
    pub advertise_dns: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether MAC address information is advertised through IPv6 neighbor discovery.
    pub advertise_mac_address: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this is the default row.
    pub default: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this row is disabled.
    pub disabled: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether `RouterOS` considers this row invalid.
    pub invalid: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether router advertisements set the managed-address flag.
    pub managed_address_configuration: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether router advertisements set the other-configuration flag.
    pub other_configuration: Option<bool>,
}

/// An `/ipv6/nd/proxy/print` row.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Ipv6NdProxy {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// IPv6 address advertised on behalf of another host.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub address: Option<Ipv6Addr>,
    /// Interface receiving neighbor solicitations.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub interface: Option<InterfaceName>,
    /// Whether this proxy entry is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Administrator comment.
    pub comment: Option<String>,
}
