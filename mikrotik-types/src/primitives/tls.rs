// SPDX-License-Identifier: MIT OR Apache-2.0

//! TLS version selection shared by VPNs and IP services.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

/// TLS version policy as reported by the endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TlsVersion {
    /// Permit any supported version.
    #[serde(rename = "any")]
    Any,
    /// Require TLS 1.2.
    #[serde(rename = "only-1.2")]
    Only12,
    /// Preserve other policies without assuming their meaning.
    #[serde(untagged)]
    Unknown(String),
}
