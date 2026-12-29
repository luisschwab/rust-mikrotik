// SPDX-License-Identifier: MIT OR Apache-2.0

//! Configured PIM-SM rows available on software-only CHR guests.

use alloc::string::String;
use alloc::vec::Vec;
use core::net::IpAddr;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::ip::IpPrefix;
use crate::primitives::ip::ScopedIpAddress;
use crate::primitives::system::RouterOsDuration;

/// Address family selected for a PIM-SM instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PimsmAddressFamily {
    /// IPv4 multicast routing (`ip` in the binary API).
    #[serde(rename = "ip", alias = "ipv4")]
    Ip,
    /// IPv6 multicast routing.
    #[serde(rename = "ipv6", alias = "ip6")]
    Ipv6,
}

/// Response row from `/routing/pimsm/instance/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct PimsmInstance {
    /// Number of leading address bits used to select a rendezvous point.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub rp_hash_mask_length: Option<u8>,
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Configured instance name.
    pub name: Option<String>,
    /// Address family chosen for this instance.
    pub afi: Option<PimsmAddressFamily>,
    /// Whether the instance is administratively disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Whether the instance is operationally inactive.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub inactive: Option<bool>,
}

/// Response row from `/routing/pimsm/interface-template/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct PimsmInterfaceTemplate {
    /// Next template in the configured order.
    #[serde(rename = ".nextid", deserialize_with = "crate::optional_from_str")]
    pub next_id: Option<RouterOsId>,
    /// Explicit source addresses used by matched interfaces.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub source_addresses: Vec<IpAddr>,
    /// Diagnostic explaining why a configured template is inactive.
    #[serde(rename = ".about")]
    pub about: Option<String>,
    /// Period between PIM hello messages.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub hello_period: Option<RouterOsDuration>,
    /// Designated-router election priority.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub priority: Option<u32>,
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Referenced PIM-SM instance.
    pub instance: Option<String>,
    /// Interface selector in the original `RouterOS` syntax.
    pub interfaces: Option<String>,
    /// Whether the template is administratively disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Whether the template is operationally inactive.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub inactive: Option<bool>,
}

/// A `/routing/pimsm/bsr/candidate/print` row.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct PimsmBsrCandidate {
    /// Endpoint diagnostic explaining the inactive state.
    #[serde(rename = ".about")]
    pub about: Option<String>,
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Candidate bootstrap-router address.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub address: Option<ScopedIpAddress>,
    /// IPv4 administratively scoped multicast range, when explicitly configured.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub scope4: Option<IpPrefix>,
    /// IPv6 administratively scoped multicast range, when explicitly configured.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub scope6: Option<IpPrefix>,
    /// PIM-SM instance owning this candidate.
    pub instance: Option<String>,
    /// Election priority.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub priority: Option<u8>,
    /// Whether this candidate is inactive.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub inactive: Option<bool>,
    /// Whether this candidate is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
}

/// A `/routing/pimsm/bsr/rp-candidate/print` row.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct PimsmBsrRpCandidate {
    /// Endpoint diagnostic explaining the inactive state.
    #[serde(rename = ".about")]
    pub about: Option<String>,
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Rendezvous-point address advertised to the bootstrap router.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub address: Option<ScopedIpAddress>,
    /// Multicast group prefix served by this candidate.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub group: Option<IpPrefix>,
    /// PIM-SM instance owning this candidate.
    pub instance: Option<String>,
    /// Election priority.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub priority: Option<u8>,
    /// Whether this candidate is inactive.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub inactive: Option<bool>,
    /// Whether this candidate is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
}

/// A `/routing/pimsm/static-rp/print` row.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RoutingPimsmStaticRp {
    /// Diagnostic explaining why the rendezvous point is inactive.
    #[serde(rename = ".about")]
    pub about: Option<String>,
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Rendezvous-point address.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub address: Option<IpAddr>,
    /// Multicast group prefix served by this rendezvous point.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub group: Option<IpPrefix>,
    /// PIM-SM instance owning this entry.
    pub instance: Option<String>,
    /// Whether this entry is inactive.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub inactive: Option<bool>,
    /// Whether this entry is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Administrator comment.
    pub comment: Option<String>,
}
