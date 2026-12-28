// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/ip/dns/static/print`.

use alloc::string::String;
use core::net::IpAddr;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::system::RouterOsDuration;

/// DNS record alternatives exposed by the CHR static-record menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DnsRecordType {
    /// IPv4 host address.
    #[serde(rename = "A")]
    A,
    /// IPv6 host address.
    #[serde(rename = "AAAA")]
    Aaaa,
    /// Canonical-name alias.
    #[serde(rename = "CNAME")]
    Cname,
    /// Forward matching queries to another resolver.
    #[serde(rename = "FWD")]
    Forward,
    /// Mail exchanger.
    #[serde(rename = "MX")]
    Mx,
    /// Authoritative name server.
    #[serde(rename = "NS")]
    Ns,
    /// Explicit negative response.
    #[serde(rename = "NXDOMAIN")]
    NxDomain,
    /// Service location.
    #[serde(rename = "SRV")]
    Srv,
    /// Text record.
    #[serde(rename = "TXT")]
    Txt,
}

/// Response row from `/ip/dns/static/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct DnsStaticEntry {
    /// .id reported by `RouterOS`.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Name reported by `RouterOS`.
    pub name: Option<String>,
    /// Address reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub address: Option<IpAddr>,
    /// Comment reported by `RouterOS`.
    pub comment: Option<String>,
    /// Disabled reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Dynamic reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub dynamic: Option<bool>,
    /// Ttl reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub ttl: Option<RouterOsDuration>,
    /// Type reported by `RouterOS`.
    #[serde(rename = "type")]
    pub record_type: Option<DnsRecordType>,
    /// Regexp reported by `RouterOS`.
    pub regexp: Option<String>,
    /// Match subdomain reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub match_subdomain: Option<bool>,
    /// Address list reported by `RouterOS`.
    pub address_list: Option<String>,
    /// Cname reported by `RouterOS`.
    pub cname: Option<String>,
    /// Mx exchange reported by `RouterOS`.
    pub mx_exchange: Option<String>,
    /// Mx preference reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub mx_preference: Option<u16>,
    /// Ns reported by `RouterOS`.
    pub ns: Option<String>,
    /// Srv port reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub srv_port: Option<u16>,
    /// Srv priority reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub srv_priority: Option<u16>,
    /// Srv target reported by `RouterOS`.
    pub srv_target: Option<String>,
    /// Srv weight reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub srv_weight: Option<u16>,
    /// Text reported by `RouterOS`.
    pub text: Option<String>,
    /// Forward to reported by `RouterOS`.
    pub forward_to: Option<String>,
}
