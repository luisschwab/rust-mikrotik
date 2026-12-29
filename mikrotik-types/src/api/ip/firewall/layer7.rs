// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/ip/firewall/layer7-protocol/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;

/// Response row from `/ip/firewall/layer7-protocol/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct FirewallLayer7Protocol {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Pattern name.
    pub name: Option<String>,
    /// Regular expression used to match payloads.
    pub regexp: Option<String>,
    /// User-supplied comment.
    pub comment: Option<String>,
}
