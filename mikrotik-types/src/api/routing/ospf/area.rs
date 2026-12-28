// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/routing/ospf/area/range/print`, `/routing/ospf/area/print`.

use alloc::string::String;
use alloc::string::ToString as _;
use core::fmt;
use core::str::FromStr;

use serde::Deserialize;
use serde::Serialize;
use serde::Serializer;

use crate::RouterOsId;
use crate::primitives::ParseError;
use crate::primitives::ip::IpPrefix;

/// Cost of a `RouterOS` 6 OSPF area range summary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OspfRangeCost {
    /// Compute the summary cost from contributing routes.
    Calculated,
    /// Use this explicit numeric cost.
    Explicit(u32),
}

impl FromStr for OspfRangeCost {
    type Err = ParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value == "calculated" {
            Ok(Self::Calculated)
        } else {
            value.parse().map(Self::Explicit).map_err(|_| ParseError::OspfRangeCost)
        }
    }
}

impl fmt::Display for OspfRangeCost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Calculated => f.write_str("calculated"),
            Self::Explicit(value) => fmt::Display::fmt(value, f),
        }
    }
}

impl Serialize for OspfRangeCost {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for OspfRangeCost {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// Response row from `/routing/ospf/area/range/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RoutingOspfAreaRange {
    /// Diagnostic explaining why this configuration is inactive.
    #[serde(rename = ".about")]
    pub about: Option<String>,
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Parent OSPF area name.
    pub area: Option<String>,
    /// Address prefix summarized by this range.
    #[serde(alias = "range", deserialize_with = "crate::optional_from_str")]
    pub prefix: Option<IpPrefix>,
    /// `RouterOS` 6 explicit route cost for the aggregate.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub cost: Option<OspfRangeCost>,
    /// Whether the range is advertised.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub advertise: Option<bool>,
    /// Whether the range is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Whether the range cannot currently participate in routing.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub inactive: Option<bool>,
    /// User-supplied comment.
    pub comment: Option<String>,
}

/// Response row from `/routing/ospf/area/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RoutingOspfArea {
    /// `RouterOS` `.id` field.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Endpoint diagnostic text explaining the area's current inactive state.
    #[serde(rename = ".about")]
    pub about: Option<String>,
    /// Cost of the default route originated by a stub area.
    #[serde(rename = "default-cost", deserialize_with = "crate::optional_from_str")]
    pub default_cost: Option<u32>,
    /// Whether summary LSAs are injected into a legacy stub area.
    #[serde(rename = "inject-summary-lsas", deserialize_with = "crate::optional_bool")]
    pub inject_summary_lsas: Option<bool>,
    /// User-supplied comment.
    #[serde(rename = "comment")]
    pub comment: Option<String>,
    /// Whether the area cannot currently participate in routing.
    #[serde(rename = "inactive", deserialize_with = "crate::optional_bool")]
    pub inactive: Option<bool>,
    /// `RouterOS` `active-interfaces` field.
    #[serde(rename = "active-interfaces")]
    pub active_interfaces: Option<String>,
    /// `RouterOS` `adjacent-neighbors` field.
    #[serde(rename = "adjacent-neighbors")]
    pub adjacent_neighbors: Option<String>,
    /// `RouterOS` `area-id` field.
    #[serde(rename = "area-id")]
    pub area_id: Option<String>,
    /// `RouterOS` `default` field.
    #[serde(rename = "default", deserialize_with = "crate::optional_bool")]
    pub default: Option<bool>,
    /// `RouterOS` `disabled` field.
    #[serde(rename = "disabled", deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// `RouterOS` `instance` field.
    #[serde(rename = "instance")]
    pub instance: Option<String>,
    /// `RouterOS` `interfaces` field.
    #[serde(rename = "interfaces")]
    pub interfaces: Option<String>,
    /// `RouterOS` `invalid` field.
    #[serde(rename = "invalid", deserialize_with = "crate::optional_bool")]
    pub invalid: Option<bool>,
    /// `RouterOS` `name` field.
    #[serde(rename = "name")]
    pub name: Option<String>,
    /// `RouterOS` `neighbors` field.
    #[serde(rename = "neighbors")]
    pub neighbors: Option<String>,
    /// `RouterOS` `type` field.
    #[serde(rename = "type")]
    pub row_type: Option<String>,
}
