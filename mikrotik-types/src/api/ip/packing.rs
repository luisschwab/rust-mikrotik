// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/ip/packing/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;

/// Per-interface packet packing or unpacking mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum IpPackingMode {
    /// Do not pack packets.
    None,
    /// Simple packet aggregation.
    Simple,
    /// Compress packet headers.
    CompressHeaders,
    /// Compress whole packets.
    CompressAll,
}

/// A `/ip/packing/print` row.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct IpPacking {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Interface whose packets are packed.
    pub interface: Option<String>,
    /// Outgoing packing mode.
    pub packing: Option<IpPackingMode>,
    /// Incoming unpacking mode.
    pub unpacking: Option<IpPackingMode>,
    /// Maximum combined packet size.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub aggregated_size: Option<u32>,
    /// Whether this row is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
}
