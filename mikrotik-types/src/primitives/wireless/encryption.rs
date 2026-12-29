// SPDX-License-Identifier: MIT OR Apache-2.0

//! Legacy wireless private encryption algorithms.

use serde::Deserialize;
use serde::Serialize;

/// Private encryption algorithms accepted by legacy wireless access rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WirelessPrivateAlgorithm {
    /// No private key overrides the security profile.
    #[serde(rename = "none")]
    None,
    /// Forty-bit WEP.
    #[serde(rename = "40bit-wep")]
    Wep40,
    /// One hundred four-bit WEP.
    #[serde(rename = "104bit-wep")]
    Wep104,
    /// AES in CCM mode.
    #[serde(rename = "aes-ccm")]
    AesCcm,
    /// Temporal key integrity protocol.
    #[serde(rename = "tkip")]
    Tkip,
}
