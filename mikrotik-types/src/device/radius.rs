// SPDX-License-Identifier: MIT OR Apache-2.0

//! RADIUS server and incoming request settings.

use alloc::vec::Vec;

use serde::Deserialize;
use serde::Serialize;

use super::EndpointSnapshot;
use crate::api::service::RadiusIncoming;
use crate::api::service::RadiusServer;

/// Endpoint snapshots collected from the `/radius` section.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RadiusSnapshot {
    /// `/radius/print` rows.
    #[serde(default)]
    pub radius_servers: EndpointSnapshot<Vec<RadiusServer>>,
    /// `/radius/incoming/print` rows.
    pub radius_incoming: EndpointSnapshot<Vec<RadiusIncoming>>,
}
