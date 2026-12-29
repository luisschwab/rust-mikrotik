// SPDX-License-Identifier: MIT OR Apache-2.0

//! Concrete snmp response models for offline native replay.

use mikrotik_types::api::snmp::Snmp;
use mikrotik_types::api::snmp::SnmpCommunity;

use super::Entry;
use super::entry;

/// Return the concrete endpoint/model decoder registrations for this section.
pub(super) fn entries() -> Vec<Entry> {
    vec![
        entry::<Snmp>("/snmp/print", "snmp.snmp"),
        entry::<SnmpCommunity>("/snmp/community/print", "snmp.snmp-community"),
    ]
}
