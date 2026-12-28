// SPDX-License-Identifier: MIT OR Apache-2.0

//! Inactive owned definitions on a ready Dude server.

use super::MenuFamily;

/// Menus with captured successful name-based constructors.
pub(in crate::schema_audit::menu_batch) const fn matches(family: MenuFamily) -> bool {
    matches!(
        family,
        MenuFamily::DudeDevice
            | MenuFamily::DudeService
            | MenuFamily::DudeDeviceType
            | MenuFamily::DudeNotification
            | MenuFamily::DudeProbe
    )
}

/// Rename only the owned definition; no remote device or notification is activated.
pub(in crate::schema_audit::menu_batch) fn changes(family: MenuFamily) -> Vec<(&'static str, String)> {
    vec![(
        "name",
        format!(
            "audit-batch-{}-changed",
            family.menu().trim_start_matches('/').replace('/', "-")
        ),
    )]
}
