// SPDX-License-Identifier: MIT OR Apache-2.0

//! Package actions scheduled for the next owned `RouterOS` reboot.

use alloc::borrow::ToOwned;
use alloc::string::String;
use core::convert::Infallible;
use core::fmt;
use core::str::FromStr;

use serde::Deserialize;
use serde::Deserializer;
use serde::Serialize;
use serde::de::Error as _;

/// Pending package activation or removal, preserving future action labels.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PackageScheduledAction {
    /// Activate the installed package after reboot.
    #[serde(rename = "scheduled for enable")]
    Enable,
    /// Disable the installed package after reboot.
    #[serde(rename = "scheduled for disable")]
    Disable,
    /// Remove the installed package after reboot.
    #[serde(rename = "scheduled for uninstall")]
    Uninstall,
    /// Preserve another release's pending-action label.
    #[serde(untagged)]
    Unknown(String),
}

impl PackageScheduledAction {
    /// An explicit empty schedule is absence; nonempty future labels remain lossless.
    ///
    /// # Errors
    /// Returns an error if the schedule is not a string or null.
    pub(crate) fn deserialize_optional<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<Self>, D::Error> {
        Option::<String>::deserialize(deserializer)?
            .filter(|value| !value.is_empty())
            .map(|value| value.parse())
            .transpose()
            .map_err(D::Error::custom)
    }
}
impl FromStr for PackageScheduledAction {
    type Err = Infallible;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Ok(match value {
            "scheduled for enable" => Self::Enable,
            "scheduled for disable" => Self::Disable,
            "scheduled for uninstall" => Self::Uninstall,
            other => Self::Unknown(other.to_owned()),
        })
    }
}
impl fmt::Display for PackageScheduledAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Enable => "scheduled for enable",
            Self::Disable => "scheduled for disable",
            Self::Uninstall => "scheduled for uninstall",
            Self::Unknown(value) => value,
        })
    }
}
