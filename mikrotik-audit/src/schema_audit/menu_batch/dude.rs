// SPDX-License-Identifier: MIT OR Apache-2.0

//! Enable the owned v6 Dude dependency once before independent menu workers start.

use std::collections::BTreeSet;
use std::collections::VecDeque;

use mikrotik_client::Client;

use super::MenuFamily;
use super::family::software::dude;
use crate::schema_audit::SchemaAuditReport;
use crate::schema_audit::SchemaTargetFailure;
use crate::schema_audit::availability::prepare_owned_dude;

/// A failed server prerequisite remains a target failure; no family receives passing credit.
pub(super) async fn prepare(
    client: &Client,
    version: &str,
    pending: &VecDeque<(MenuFamily, BTreeSet<String>)>,
    router: &str,
    report: &mut SchemaAuditReport,
) -> bool {
    if !version.starts_with("6.") || !pending.iter().any(|(family, _)| dude::matches(*family)) {
        return true;
    }
    let mut calls = 0;
    match prepare_owned_dude(client, version, report, &mut calls).await {
        Ok(()) => true,
        Err(error) => {
            report.target_failures.push(SchemaTargetFailure {
                router_os_version: version.into(),
                router: router.into(),
                message: format!("{}: {}", error.command, error.message),
            });
            false
        }
    }
}
