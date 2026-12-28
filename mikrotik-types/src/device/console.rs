// SPDX-License-Identifier: MIT OR Apache-2.0

//! Console and serial port snapshots.

use alloc::vec::Vec;

use serde::Deserialize;
use serde::Serialize;

use super::EndpointSnapshot;
use crate::api::service::ConsoleSettings;
use crate::api::service::SerialRemoteAccess;
use crate::api::service::SpecialLogin;

/// Endpoint snapshots collected from the `/console` section.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ConsoleSnapshot {
    /// `/console/settings/print` rows.
    pub console_settings: EndpointSnapshot<Vec<ConsoleSettings>>,
}

/// Serial services collected independently from PPP interfaces.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SerialSnapshot {
    /// Serial login route configuration, retaining endpoint-local failures.
    #[serde(default)]
    pub special_logins: EndpointSnapshot<Vec<SpecialLogin>>,
    /// Serial remote-access configuration, retaining endpoint failures.
    pub remote_access: EndpointSnapshot<Vec<SerialRemoteAccess>>,
}
