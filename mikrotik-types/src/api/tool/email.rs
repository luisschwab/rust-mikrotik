// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/tool/e-mail/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::primitives::SensitiveString;

/// Response row from `/tool/e-mail/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Email {
    /// SMTP authentication account name.
    pub user: Option<String>,
    /// SMTP authentication password, omitted from serialized snapshots.
    #[serde(skip_serializing)]
    pub password: Option<SensitiveString>,
    /// Sender address used for outgoing email.
    pub from: Option<String>,
    /// Server name or address.
    pub server: Option<String>,
    /// TLS mode used for outgoing email.
    pub tls: Option<String>,
    /// VRF name.
    pub vrf: Option<String>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Port number.
    pub port: Option<u16>,
    /// Legacy mail-server address setting.
    pub address: Option<String>,
    /// Whether the mail-server certificate is verified.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub certificate_verification: Option<bool>,
    /// Whether legacy STARTTLS negotiation is enabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub start_tls: Option<bool>,
}
