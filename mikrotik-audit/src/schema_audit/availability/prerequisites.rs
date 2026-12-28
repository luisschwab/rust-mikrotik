// SPDX-License-Identifier: MIT OR Apache-2.0

//! Software prerequisites on the disposable guest, with explicit readiness evidence.

use core::time::Duration;

use mikrotik_client::Client;
use mikrotik_types::api::service::Dude;
use tokio::time::Instant;
use tokio::time::sleep;

use super::AvailabilityReport;
use super::empty_unset::call;
use super::empty_unset::mismatch;
use super::plans::ProbeKind;
use crate::schema_audit::SchemaAuditReport;
use crate::schema_audit::SchemaTargetFailure;
use crate::schema_audit::inventory::CommandCoverage;
use crate::schema_audit::inventory::CommandFailure;
use crate::schema_audit::peers::record;

/// Keep prerequisite failures beside endpoint results without crediting a failed activation.
pub(super) async fn prepare(
    client: &Client,
    version: &str,
    pending: &[(CommandCoverage, ProbeKind)],
    router: &str,
    result: &mut AvailabilityReport,
) {
    if !needs_dude(version, pending) {
        return;
    }
    let mut calls = 0;
    if let Err(error) = dude(client, version, &mut result.report, &mut calls).await {
        result.statistics.failed += 1;
        result.report.target_failures.push(SchemaTargetFailure {
            router_os_version: version.into(),
            router: router.into(),
            message: format!("{}: {}", error.command, error.message),
        });
    }
    result.statistics.probes += calls;
}

/// Only the selected v6 Dude getter cohort needs this software dependency.
pub(super) fn needs_dude(version: &str, pending: &[(CommandCoverage, ProbeKind)]) -> bool {
    version.starts_with("6.")
        && pending
            .iter()
            .any(|(entry, kind)| *kind == ProbeKind::EmptyGet && entry.command.starts_with("/dude/"))
}

/// Enabling a server is insufficient while its database is still initializing.
/// The caller owns a fresh guest and retains failed preparation beside endpoint failures.
pub(in crate::schema_audit) async fn dude(
    client: &Client,
    version: &str,
    report: &mut SchemaAuditReport,
    calls: &mut usize,
) -> Result<(), CommandFailure> {
    let before = state(client, version, report, calls).await?;
    if before.enabled == Some(false) {
        call(client, "/dude/set", &[("enabled", Some("yes"))], calls).await?;
    } else if before.enabled != Some(true) {
        return Err(mismatch("/dude/print", "Dude enabled state is absent"));
    }
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let current = state(client, version, report, calls).await?;
        if running(&current) {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(mismatch(
                "/dude/print",
                "owned Dude server did not reach its running state",
            ));
        }
        sleep(Duration::from_millis(250)).await;
    }
}

/// Read a single strictly decoded state instead of inferring readiness from an accepted setter.
async fn state(
    client: &Client,
    version: &str,
    report: &mut SchemaAuditReport,
    calls: &mut usize,
) -> Result<Dude, CommandFailure> {
    let raw = call(client, "/dude/print", &[], calls).await?;
    let rows = record::<Dude>(report, version, "/dude/print", &raw.rows)
        .map_err(|_| mismatch("/dude/print", "Dude state did not strictly decode"))?;
    let [row] = rows.as_slice() else {
        return Err(mismatch("/dude/print", "Dude state did not return exactly one row"));
    };
    Ok(row.clone())
}

/// An enabled transitional or failed server is not ready for table probes.
fn running(state: &Dude) -> bool {
    state.enabled == Some(true) && state.status.as_deref() == Some("running")
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;

    use super::*;
    use crate::schema_audit::inventory::CommandOrigin;
    use crate::schema_audit::inventory::empty_coverage;

    #[test]
    fn captured_running_dude_state_decodes_as_ready() {
        #[derive(Deserialize)]
        struct Capture {
            router_os_version: String,
            rows: Vec<Dude>,
        }
        let capture: Capture =
            serde_json::from_str(include_str!("../../../tests/fixtures/chr-dude-running-state.json")).unwrap();
        assert_eq!(capture.router_os_version, "6.49.20");
        assert_eq!(capture.rows.len(), 1);
        assert!(running(&capture.rows[0]));
    }

    #[test]
    fn readiness_requires_both_enabled_and_running() {
        for (enabled, status, expected) in [
            (Some(true), "running", true),
            (Some(false), "running", false),
            (Some(true), "applying settings: enabling", false),
            (Some(true), "stopped", false),
            (None, "running", false),
        ] {
            assert_eq!(
                running(&Dude {
                    enabled,
                    status: Some(status.into()),
                    ..Dude::default()
                }),
                expected
            );
        }
    }

    #[test]
    fn software_activation_is_scoped_to_selected_v6_dude_getters() {
        let entry = empty_coverage("/dude/device/get".into(), CommandOrigin::Discovered);
        assert!(needs_dude("6.49.22", &[(entry.clone(), ProbeKind::EmptyGet)]));
        assert!(!needs_dude("7.24.5", &[(entry.clone(), ProbeKind::EmptyGet)]));
        assert!(!needs_dude("6.49.22", &[(entry, ProbeKind::Item)]));
        assert!(!needs_dude("6.49.22", &[]));
    }
}
