// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/routing/rip/keys/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::SensitiveString;
use crate::primitives::system::RouterOsDate;
use crate::primitives::system::RouterOsTime;

/// A `/routing/rip/keys/print` row.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RoutingRipKey {
    /// Operator comment returned by v6 key rows.
    pub comment: Option<String>,
    /// Whether the v6 key is inside its activation window.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub active: Option<bool>,
    /// V6 activation date.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub from_date: Option<RouterOsDate>,
    /// V6 activation time.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub from_time: Option<RouterOsTime>,
    /// V6 expiration date.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub to_date: Option<RouterOsDate>,
    /// V6 expiration time.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub to_time: Option<RouterOsTime>,
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Authentication key chain.
    pub chain: Option<String>,
    /// Numeric key identifier.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub key_id: Option<u32>,
    /// Authentication secret, redacted in debug output and omitted from snapshots.
    #[serde(skip_serializing)]
    pub key: Option<SensitiveString>,
    /// Whether the key is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
}
