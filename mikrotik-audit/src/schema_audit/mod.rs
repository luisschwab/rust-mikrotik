// SPDX-License-Identifier: MIT OR Apache-2.0

//! `RouterOS` response-field schema auditing.

pub mod availability;
mod baseline;
pub mod checkpoint;
mod command_baseline;
mod coverage;
mod directory;
pub mod execution;
mod fixture_reads;
mod grammar;
pub mod inventory;
mod lifecycle;
pub mod menu_batch;
mod model_fields;
mod model_paths;
pub mod notifications;
mod ordering;
pub mod owned_regressions;
pub mod owned_resets;
pub mod peers;
pub mod replay;
mod scalar_wire;
mod serial_grammar;
pub mod storage;
pub mod system_controls;

mod report;
pub use report::SchemaAuditReport;
pub use report::SchemaDecodeFailure;
pub use report::SchemaFieldBaseline;
pub use report::SchemaFieldObservation;
pub use report::SchemaObservation;
pub use report::SchemaTargetFailure;

#[cfg(test)]
mod guest_tests;
mod recording;
#[cfg(test)]
#[path = "../../../mikrotik-qemu-runner/tests/support/router.rs"]
mod test_router;
pub(crate) use recording::SchemaAuditRecorder;

pub mod scenario;

pub use command_baseline::CommandEvidence;
pub use command_baseline::CommandEvidenceBaseline;
pub use command_baseline::CommandEvidenceKind;
pub use command_baseline::CommandPath;
pub use coverage::SchemaCoverageFailure;
pub use coverage::SchemaCoverageFailureKind;
use mikrotik_client::Client;
use mikrotik_client::Protocol;
use mikrotik_crawler::DEFAULT_COMMAND_TIMEOUT;
use mikrotik_crawler::DEFAULT_CONNECT_TIMEOUT;
use mikrotik_crawler::builder_from_target;
use mikrotik_crawler::collect_snapshot_from;
use mikrotik_qemu_runner::RouterOsVersion;
use mikrotik_types::target::DeviceTarget;
pub use serial_grammar::inspect_serial_unset_grammars;

use self::recording::AuditedSource;
use crate::Result;
use crate::error::snapshot_error;

/// Current machine-readable field-baseline format.
const SCHEMA_BASELINE_FORMAT: u32 = 2;
/// Maximum number of devices queried concurrently during a scenario audit.
const SCHEMA_AUDIT_CONCURRENCY: usize = 4;

/// Collect a full typed snapshot through the permissive schema-audit decoder.
///
/// Unsupported optional commands remain endpoint-local snapshot failures and do
/// not prevent the remaining endpoints from being audited.
///
/// # Errors
///
/// Returns an error when the target cannot be connected, a required endpoint
/// fails, or an otherwise malformed row cannot be decoded.
pub async fn audit_target_schema(
    target: &DeviceTarget,
    router_os_version: RouterOsVersion,
) -> Result<SchemaAuditReport> {
    let builder = builder_from_target(target, Protocol::Api, DEFAULT_CONNECT_TIMEOUT);
    let client = Client::connect(builder).await?;
    let recorder = SchemaAuditRecorder::new(router_os_version.as_str());
    let target_address = target.address.to_string();
    let source = AuditedSource {
        client: &client,
        recorder: &recorder,
    };
    let _snapshot = Box::pin(collect_snapshot_from(&target_address, &source, DEFAULT_COMMAND_TIMEOUT))
        .await
        .map_err(snapshot_error)?;
    Ok(recorder.report())
}

#[cfg(test)]
mod tests;
