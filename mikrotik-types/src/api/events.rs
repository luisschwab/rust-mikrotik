// SPDX-License-Identifier: MIT OR Apache-2.0

//! Typed row changes and removals emitted by binary API listeners.

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;

/// A typed notification from a `RouterOS` row listener.
///
/// The client interprets raw `.dead` metadata separately from endpoint fields,
/// so sparse removals never masquerade as ordinary configured rows. Serialized
/// events use a tagged representation distinct from the raw API word map.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
pub enum RowChange<T> {
    /// A new or changed endpoint row, strictly decoded into its endpoint model.
    Changed(T),
    /// A removed row with its original API identifier.
    Removed(RemovedRow),
}

/// The sparse `{.dead=true, .id=...}` record produced by an API row removal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemovedRow {
    /// Identifier of the removed row.
    #[serde(rename = ".id")]
    id: RouterOsId,
    /// Validated removal marker; false values are ordinary row updates.
    #[serde(rename = ".dead", deserialize_with = "removal_marker")]
    dead: bool,
}
impl RemovedRow {
    /// Return the identifier of the removed row.
    #[must_use]
    pub const fn id(&self) -> &RouterOsId {
        &self.id
    }
}

/// Require a true marker instead of silently treating an invalid flag as removal.
fn removal_marker<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
    if crate::optional_bool(deserializer)? == Some(true) {
        Ok(true)
    } else {
        Err(serde::de::Error::custom("row removal requires a true .dead marker"))
    }
}
