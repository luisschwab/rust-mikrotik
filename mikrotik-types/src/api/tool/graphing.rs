// SPDX-License-Identifier: MIT OR Apache-2.0

//! Response types for the `/tool/graphing` menu family.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::system::RouterOsDuration;

/// Response row from `/tool/graphing/resource/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct ToolGraphingResource {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Addresses allowed to view this graph.
    pub allow_address: Option<String>,
    /// Whether graph data is stored on disk.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub store_on_disk: Option<bool>,
    /// Whether the graph is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// User-supplied comment, when this release exposes it.
    pub comment: Option<String>,
}

/// Response row from `/tool/graphing/interface/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ToolGraphingInterface {
    /// `RouterOS` `.id` field.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// `RouterOS` `allow-address` field.
    #[serde(rename = "allow-address")]
    pub allow_address: Option<String>,
    /// `RouterOS` `disabled` field.
    #[serde(rename = "disabled", deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// `RouterOS` `interface` field.
    #[serde(rename = "interface")]
    pub interface: Option<String>,
    /// `RouterOS` `store-on-disk` field.
    #[serde(rename = "store-on-disk", deserialize_with = "crate::optional_bool")]
    pub store_on_disk: Option<bool>,
}

/// Response row from `/tool/graphing/queue/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ToolGraphingQueue {
    /// `RouterOS` `.id` field.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// `RouterOS` `allow-address` field.
    #[serde(rename = "allow-address")]
    pub allow_address: Option<String>,
    /// `RouterOS` `allow-target` field.
    #[serde(rename = "allow-target", deserialize_with = "crate::optional_bool")]
    pub allow_target: Option<bool>,
    /// `RouterOS` `disabled` field.
    #[serde(rename = "disabled", deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// `RouterOS` `simple-queue` field.
    #[serde(rename = "simple-queue")]
    pub simple_queue: Option<String>,
    /// `RouterOS` `store-on-disk` field.
    #[serde(rename = "store-on-disk", deserialize_with = "crate::optional_bool")]
    pub store_on_disk: Option<bool>,
}

/// Response row from `/tool/graphing/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Graphing {
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Refresh interval for graphing pages.
    pub page_refresh: Option<RouterOsDuration>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Sampling interval used by graphing storage.
    pub store_every: Option<RouterOsDuration>,
}
