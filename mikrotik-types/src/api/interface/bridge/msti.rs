// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/interface/bridge/msti/print`, `/interface/bridge/port/mst-override/print`.

use alloc::string::String;
use core::fmt;
use core::str::FromStr;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::interface::InterfaceName;

/// Response row from `/interface/bridge/msti/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct InterfaceBridgeMsti {
    /// `RouterOS` `.id` field.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// `RouterOS` `bridge` field.
    #[serde(rename = "bridge")]
    pub bridge: Option<String>,
    /// `RouterOS` `disabled` field.
    #[serde(rename = "disabled", deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// `RouterOS` `dynamic` field.
    #[serde(rename = "dynamic", deserialize_with = "crate::optional_bool")]
    pub dynamic: Option<bool>,
    /// `RouterOS` `identifier` field.
    #[serde(rename = "identifier")]
    pub identifier: Option<String>,
    /// `RouterOS` `priority` field.
    #[serde(rename = "priority")]
    pub priority: Option<String>,
    /// `RouterOS` `vlan-mapping` field.
    #[serde(rename = "vlan-mapping")]
    pub vlan_mapping: Option<String>,
}

/// MST port priority, accepted in decimal or `RouterOS`'s `0x` hexadecimal form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MstPortPriority(u8);

impl MstPortPriority {
    /// Return the numeric port priority.
    #[must_use]
    pub const fn value(self) -> u8 {
        self.0
    }
}

impl FromStr for MstPortPriority {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let value = value
            .strip_prefix("0x")
            .map_or_else(|| value.parse(), |hex| u8::from_str_radix(hex, 16))
            .map_err(|_| "invalid MST port priority")?;
        if value > 240 {
            return Err("MST port priority exceeds 240");
        }
        Ok(Self(value))
    }
}

impl fmt::Display for MstPortPriority {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "0x{:02x}", self.0)
    }
}

impl Serialize for MstPortPriority {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for MstPortPriority {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// An `/interface/bridge/port/mst-override/print` row.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct BridgePortMstOverride {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Bridge port whose spanning-tree parameters are overridden.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub interface: Option<InterfaceName>,
    /// Multiple spanning-tree instance identifier.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub identifier: Option<u8>,
    /// Path cost for the instance.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub internal_path_cost: Option<u32>,
    /// Port priority for the instance.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub priority: Option<MstPortPriority>,
    /// Whether the entry was created dynamically.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub dynamic: Option<bool>,
    /// Whether the entry is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Administrator comment.
    pub comment: Option<String>,
}
