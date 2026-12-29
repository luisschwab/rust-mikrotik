// SPDX-License-Identifier: MIT OR Apache-2.0

//! Response types for the `/system/default-configuration` menu family.

use serde::Deserialize;
use serde::Serialize;

use crate::primitives::SensitiveString;

/// Response row from `/system/default-configuration/caps-mode-script/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SystemDefaultConfigurationCapsModeScript {
    /// `RouterOS` `caps-mode-script` field.
    #[serde(rename = "caps-mode-script", skip_serializing)]
    pub caps_mode_script: Option<SensitiveString>,
}

/// Response row from `/system/default-configuration/custom-script/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SystemDefaultConfigurationCustomScript {
    /// `RouterOS` `custom-script` field.
    #[serde(rename = "custom-script", skip_serializing)]
    pub custom_script: Option<SensitiveString>,
}

/// Response row from `/system/default-configuration/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SystemDefaultConfiguration {
    /// `RouterOS` `caps-mode-script` field.
    #[serde(rename = "caps-mode-script", skip_serializing)]
    pub caps_mode_script: Option<SensitiveString>,
    /// `RouterOS` `custom-script` field.
    #[serde(rename = "custom-script", skip_serializing)]
    pub custom_script: Option<SensitiveString>,
    /// `RouterOS` `script` field.
    #[serde(rename = "script", skip_serializing)]
    pub script: Option<SensitiveString>,
}

/// Response row from `/system/default-configuration/script/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SystemDefaultConfigurationScript {
    /// `RouterOS` `script` field.
    #[serde(rename = "script", skip_serializing)]
    pub script: Option<SensitiveString>,
}
