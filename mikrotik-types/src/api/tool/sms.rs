// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/tool/sms/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::primitives::SensitiveString;

/// Response row from `/tool/sms/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Sms {
    /// Allowed originating telephone number syntax.
    pub allowed_number: Option<String>,
    /// Last USSD reply received from the modem.
    pub last_ussd: Option<String>,
    /// SMS command authentication secret, excluded from snapshots.
    #[serde(skip_serializing)]
    pub secret: Option<SensitiveString>,
    /// SIM unlock PIN, excluded from snapshots.
    #[serde(skip_serializing)]
    pub sim_pin: Option<SensitiveString>,

    /// Update channel selected for package updates.
    pub channel: Option<String>,
    /// Port number.
    pub port: Option<String>,
    /// Storage location used for SMS messages.
    pub sms_storage: Option<String>,
    /// Current SMS subsystem status.
    pub status: Option<String>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether SMS receiving is enabled.
    pub receive_enabled: Option<bool>,
    /// Whether received SMS messages are erased automatically.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub auto_erase: Option<bool>,
    /// Whether the SMS modem is polled for received messages.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub polling: Option<bool>,
    /// Whether sent SMS messages are removed after transmission.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub remove_sent_sms_after_send: Option<bool>,
}
