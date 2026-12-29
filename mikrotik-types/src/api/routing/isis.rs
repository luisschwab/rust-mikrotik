// SPDX-License-Identifier: MIT OR Apache-2.0

//! Software-configurable IS-IS and RIP key rows observed on v7 CHR.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::system::RouterOsDuration;

/// A `/routing/isis/instance/print` row.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RoutingIsisInstance {
    /// Explicit maximum level-one link-state PDU size, in bytes.
    #[serde(rename = "l1.lsp-max-size", deserialize_with = "crate::optional_from_str")]
    pub l1_lsp_max_size: Option<u16>,
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Instance name.
    pub name: Option<String>,
    /// Address family as reported by the installed package.
    pub afi: Option<String>,
    /// IS-IS area identifiers in `RouterOS` wire syntax.
    pub areas: Option<String>,
    /// IS-IS system identifier in `RouterOS` wire syntax.
    pub system_id: Option<String>,
    /// Whether the instance is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Whether the instance is operationally inactive.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub inactive: Option<bool>,
    /// Administrator comment.
    pub comment: Option<String>,
}

/// A `/routing/isis/interface-template/print` row.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RoutingIsisInterfaceTemplate {
    /// Explicit broadcast level-one routing metric override.
    #[serde(rename = "bcast.l1.metric", deserialize_with = "crate::optional_from_str")]
    pub bcast_l1_metric: Option<u32>,
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Ordering reference returned in API `.nextid` metadata, including after a move.
    #[serde(rename = ".nextid", deserialize_with = "crate::optional_from_str")]
    pub next_id: Option<RouterOsId>,
    /// Diagnostic explaining the inactive state.
    #[serde(rename = ".about")]
    pub about: Option<String>,
    /// Parent IS-IS instance.
    pub instance: Option<String>,
    /// Interface selectors in `RouterOS` wire syntax.
    pub interfaces: Option<String>,
    /// IS-IS level selection in `RouterOS` wire syntax.
    pub levels: Option<String>,
    /// Whether the template is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Whether the template is operationally inactive.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub inactive: Option<bool>,
    /// Administrator comment.
    pub comment: Option<String>,
}

/// An operational `/routing/isis/interface/print` row.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RoutingIsisInterface {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Parent IS-IS instance.
    pub instance: Option<String>,
    /// Attached interface.
    pub interface: Option<String>,
    /// Whether the row was generated from an interface template.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub dynamic: Option<bool>,
    /// Level-one CSNP interval.
    #[serde(rename = "l1.csnp-interval", deserialize_with = "crate::optional_from_str")]
    pub l1_csnp_interval: Option<RouterOsDuration>,
    /// Level-one designated-router hello interval.
    #[serde(rename = "l1.hello-dr-interval", deserialize_with = "crate::optional_from_str")]
    pub l1_hello_dr_interval: Option<RouterOsDuration>,
    /// Level-one hello interval.
    #[serde(rename = "l1.hello-interval", deserialize_with = "crate::optional_from_str")]
    pub l1_hello_interval: Option<RouterOsDuration>,
    /// Level-one hello multiplier.
    #[serde(rename = "l1.hello-multiplier", deserialize_with = "crate::optional_from_str")]
    pub l1_hello_multiplier: Option<u32>,
    /// Level-one routing metric.
    #[serde(rename = "l1.metric", deserialize_with = "crate::optional_from_str")]
    pub l1_metric: Option<u32>,
    /// Level-one designated-router election priority.
    #[serde(rename = "l1.priority", deserialize_with = "crate::optional_from_str")]
    pub l1_priority: Option<u32>,
    /// Level-one PSNP interval.
    #[serde(rename = "l1.psnp-interval", deserialize_with = "crate::optional_from_str")]
    pub l1_psnp_interval: Option<RouterOsDuration>,
}

/// A locally generated or learned `/routing/isis/lsp/print` row.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RoutingIsisLsp {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Owning IS-IS instance.
    pub instance: Option<String>,
    /// Link-state PDU identifier in `RouterOS` wire syntax.
    pub lsp_id: Option<String>,
    /// IS-IS level in `RouterOS` wire syntax.
    pub level: Option<String>,
    /// Age reported by `RouterOS`.
    pub age: Option<String>,
    /// Packet sequence in `RouterOS` wire syntax.
    pub sequence: Option<String>,
    /// Packet checksum in `RouterOS` wire syntax.
    pub checksum: Option<String>,
    /// Packet body in `RouterOS` wire syntax.
    pub body: Option<String>,
    /// Whether the LSP was generated dynamically.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub dynamic: Option<bool>,
    /// Whether the LSP is inactive.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub inactive: Option<bool>,
}
