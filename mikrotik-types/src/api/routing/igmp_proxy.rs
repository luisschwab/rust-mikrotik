// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/routing/igmp-proxy/print`, `/routing/igmp-proxy/interface/print`.

use alloc::string::String;
use alloc::vec::Vec;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::ip::IpPrefix;
use crate::primitives::system::RouterOsDuration;

/// Response row from `/routing/igmp-proxy/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct IgmpProxy {
    /// Interval between last-member IGMP queries.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub last_member_query_interval: Option<RouterOsDuration>,
    /// IGMP robustness variable.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub robustness: Option<u32>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Interval between IGMP proxy membership queries.
    pub query_interval: Option<RouterOsDuration>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Time allowed for IGMP proxy query responses.
    pub query_response_interval: Option<RouterOsDuration>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether IGMP proxy quick-leave behavior is enabled.
    pub quick_leave: Option<bool>,
}

/// A `/routing/igmp-proxy/interface/print` row.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RoutingIgmpProxyInterface {
    /// Additional source subnets accepted for multicast traffic.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub alternative_subnets: Vec<IpPrefix>,

    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Attached interface name.
    pub interface: Option<String>,
    /// Whether this is the upstream interface.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub upstream: Option<bool>,
    /// Multicast forwarding TTL threshold.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub threshold: Option<u8>,
    /// Whether this row is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Whether the interface is currently inactive.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub inactive: Option<bool>,
    /// User-supplied comment.
    pub comment: Option<String>,
}
