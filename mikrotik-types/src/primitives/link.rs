// SPDX-License-Identifier: MIT OR Apache-2.0

//! Interface neighbor resolution and loop protection settings.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

/// How an interface resolves IPv4 neighbors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ArpMode {
    /// Resolve neighbors dynamically.
    Enabled,
    /// Disable ARP.
    Disabled,
    /// Answer requests for addresses reachable through other interfaces.
    ProxyArp,
    /// Proxy between hosts on the same interface.
    LocalProxyArp,
    /// Answer for statically configured neighbors only.
    ReplyOnly,
    /// A mode specific to another release or driver.
    #[serde(untagged)]
    Unknown(String),
}

/// Configured loop detection policy, independent of the current port state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LoopProtection {
    /// Follow the interface default.
    Default,
    /// Send loop detection probes.
    On,
    /// Disable probes.
    Off,
    /// A policy introduced by another release.
    #[serde(untagged)]
    Unknown(String),
}

/// Runtime result of loop detection on a port.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LoopProtectionStatus {
    /// Loop detection is inactive.
    Off,
    /// Loop detection is active.
    On,
    /// A loop was detected.
    LoopDetected,
    /// Preserve unrecognized status values.
    #[serde(untagged)]
    Unknown(String),
}
