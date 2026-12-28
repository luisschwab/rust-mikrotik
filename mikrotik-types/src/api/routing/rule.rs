// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/routing/rule/print`, `/routing/route/rule/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::interface::InterfaceName;
use crate::primitives::ip::IpHostOrPrefix;
use crate::primitives::routing::RoutingTableName;

/// Forwarding action returned by `RouterOS` policy routing rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RoutingRuleAction {
    /// Consult the selected table and continue if lookup fails.
    Lookup,
    /// Consult only the selected routing table.
    LookupOnlyInTable,
    /// Silently discard matching packets.
    Drop,
    /// Reject matching packets as unreachable.
    Unreachable,
}

/// Response row from `/routing/rule/print` and `/routing/route/rule/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RoutingRule {
    /// `RouterOS` `.id` field.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Next row ID in the configured list order, when reported.
    #[serde(rename = ".nextid", deserialize_with = "crate::optional_from_str")]
    pub next_id: Option<RouterOsId>,
    /// User-supplied comment.
    #[serde(rename = "comment")]
    pub comment: Option<String>,
    /// Whether the rule is disabled.
    #[serde(rename = "disabled", deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// `RouterOS` `action` field.
    #[serde(rename = "action")]
    pub action: Option<RoutingRuleAction>,
    /// `RouterOS` `inactive` field.
    #[serde(rename = "inactive", deserialize_with = "crate::optional_bool")]
    pub inactive: Option<bool>,
    /// `RouterOS` `src-address` field.
    #[serde(rename = "src-address", deserialize_with = "crate::optional_from_str")]
    pub src_address: Option<IpHostOrPrefix>,
    /// Destination host or network, preserving bare-host wire notation.
    #[serde(rename = "dst-address", deserialize_with = "crate::optional_from_str")]
    pub dst_address: Option<IpHostOrPrefix>,
    /// Incoming interface matched by the rule.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub interface: Option<InterfaceName>,
    /// Suppression prefix threshold; native grammar accepts a full unsigned 32-bit value.
    #[serde(rename = "min-prefix", deserialize_with = "crate::optional_from_str")]
    pub min_prefix: Option<u32>,
    /// Routing mark naming the table matched by the rule.
    #[serde(rename = "routing-mark", deserialize_with = "crate::optional_from_str")]
    pub routing_mark: Option<RoutingTableName>,
    /// `RouterOS` `table` field.
    #[serde(rename = "table")]
    pub table: Option<String>,
}
