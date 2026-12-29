// SPDX-License-Identifier: MIT OR Apache-2.0

//! SNMP agent settings and communities.

use alloc::vec::Vec;

use serde::Deserialize;
use serde::Serialize;

use super::EndpointSnapshot;
use crate::api::snmp::Snmp;
use crate::api::snmp::SnmpCommunity;

/// Endpoint snapshots collected from the `/snmp` section.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SnmpSnapshot {
    /// `/snmp/print` rows.
    pub snmp: EndpointSnapshot<Vec<Snmp>>,
    /// `/snmp/community/print` rows.
    pub snmp_communities: EndpointSnapshot<Vec<SnmpCommunity>>,
}
