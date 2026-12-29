// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/ip/pool/print`, `/ip/pool/used/print`.

use alloc::string::String;
use core::net::IpAddr;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::Ipv4PoolRanges;

/// Response row from `/ip/pool/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct IpPool {
    /// Fallback pool used when this pool is exhausted.
    pub next_pool: Option<String>,
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    /// Name of this ip pool.
    pub name: Option<String>,
    /// Address ranges included in the pool.
    pub ranges: Option<Ipv4PoolRanges>,
    /// Number of addresses currently available in the pool.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub available: Option<u64>,
    /// Total number of addresses in the pool.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub total: Option<u64>,
    /// Number of addresses currently allocated from the pool.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub used: Option<u64>,
}

/// Response row from `/ip/pool/used/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct IpPoolUsed {
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Address allocated from the pool.
    pub address: Option<IpAddr>,
    /// Allocation details for this used address-pool entry.
    pub info: Option<String>,
    /// User that owns the running script job.
    pub owner: Option<String>,
    /// Address pool that owns this allocation.
    pub pool: Option<String>,
}
