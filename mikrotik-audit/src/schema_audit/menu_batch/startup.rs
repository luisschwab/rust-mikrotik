// SPDX-License-Identifier: MIT OR Apache-2.0

//! Fresh v6 software prerequisites are checked before any owned row fixture is created.

use std::collections::BTreeSet;
use std::collections::VecDeque;

use mikrotik_client::Client;
use mikrotik_qemu_runner::MikrotikD;

use super::MenuFamily;
use crate::Result;
use crate::schema_audit::SchemaAuditReport;
use crate::schema_audit::inventory::CommandCoverage;
use crate::schema_audit::peers::dhcpv6::packages;

/// Package scheduling alone cannot establish command availability; require post-reboot activation.
pub(super) async fn client(
    guest: &MikrotikD,
    version: &str,
    pending: &VecDeque<(MenuFamily, BTreeSet<String>)>,
    report: &mut SchemaAuditReport,
) -> Result<(Client, Vec<CommandCoverage>)> {
    let mut entries = Vec::new();
    let client = if version.starts_with("6.") && pending.iter().any(|(family, _)| family.menu().starts_with("/ipv6/")) {
        Box::pin(packages::activate(guest, version, report, &mut entries)).await?
    } else {
        guest.client().await?
    };
    Ok((client, entries))
}
