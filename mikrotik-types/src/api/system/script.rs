// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/system/script/job/print`, `/system/script/print`, `/system/script/environment/print`.

use alloc::string::String;
use alloc::vec::Vec;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::SensitiveBytes;
use crate::primitives::SensitiveString;
use crate::primitives::script::ScriptVariableName;
use crate::primitives::system::RouterOsDateTime;

/// Response row from `/system/script/job/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct ScriptJob {
    /// Script reported by `RouterOS`.
    pub script: Option<String>,

    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    #[serde(rename = ".nextid", deserialize_with = "crate::optional_from_str")]
    /// Next internal `RouterOS` row ID, when reported.
    pub next_id: Option<RouterOsId>,
    /// User that owns the running script job.
    pub owner: Option<String>,
    /// Parent job or object identifier.
    pub parent: Option<String>,
    #[serde(deserialize_with = "crate::comma_list")]
    /// Policy names applied to this script job.
    pub policy: Vec<String>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Start timestamp for this row.
    pub started: Option<RouterOsDateTime>,
    /// Trace information recorded for this entry.
    pub trace: Option<String>,
    #[serde(rename = "type")]
    /// Script job type.
    pub job_type: Option<String>,
}

/// Response row from `/system/script/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Script {
    /// Next row identifier reported by the API.
    #[serde(rename = ".nextid", deserialize_with = "crate::optional_from_str")]
    pub nextid: Option<RouterOsId>,

    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    /// Script name.
    pub name: Option<String>,
    /// Script owner.
    pub owner: Option<String>,
    #[serde(deserialize_with = "crate::comma_list")]
    /// Policy names applied to this script.
    pub policy: Vec<String>,
    /// Last script execution result.
    pub last_started: Option<String>,
    /// Script source may embed credentials; omit it from public snapshots.
    #[serde(skip_serializing)]
    pub source: Option<SensitiveString>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this row is invalid.
    pub invalid: Option<bool>,
    /// Whether the script may run without caller permissions.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub dont_require_permissions: Option<bool>,
    /// Number of times the script has run.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub run_count: Option<u64>,
}

/// A `/system/script/environment/print` row.
/// Values have no accompanying wire type discriminator and may contain secrets;
/// preserve their wire bytes privately rather than guessing their original script type.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ScriptEnvironment {
    /// Internal variable row identifier.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Variable name, distinct from its potentially sensitive value.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub name: Option<ScriptVariableName>,
    /// Private variable value, deliberately omitted from public snapshots.
    #[serde(skip_serializing)]
    pub value: Option<SensitiveBytes>,
}
