// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/routing/ospf/lsa/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;

/// A `/routing/ospf/lsa/print` row.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RoutingOspfLsa {
    /// Interface associated with a link-scoped advertisement.
    pub link: Option<String>,
    /// Advertised OSPF options.
    pub options: Option<String>,
    /// Link-state sequence number in wire notation.
    pub sequence_number: Option<String>,
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub row_id: Option<RouterOsId>,
    /// OSPF LSA identifier in `RouterOS` wire syntax.
    pub id: Option<String>,
    /// Owning OSPF instance.
    pub instance: Option<String>,
    /// Owning OSPF area.
    pub area: Option<String>,
    /// Originating router identifier.
    pub originator: Option<String>,
    /// LSA type in `RouterOS` wire syntax.
    #[serde(rename = "type")]
    pub lsa_type: Option<String>,
    /// Current age in `RouterOS` wire syntax.
    pub age: Option<String>,
    /// LSA sequence number in `RouterOS` wire syntax.
    pub sequence: Option<String>,
    /// LSA checksum in `RouterOS` wire syntax.
    pub checksum: Option<String>,
    /// Encoded LSA body.
    pub body: Option<String>,
    /// Whether the row was generated dynamically.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub dynamic: Option<bool>,
    /// Whether the local router originated this LSA.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub self_originated: Option<bool>,
}
