// SPDX-License-Identifier: MIT OR Apache-2.0

//! Per-target audit evidence collection.

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::sync::Mutex;
use std::sync::PoisonError;

use mikrotik_client::AuditedRows;
use mikrotik_client::Client;
use mikrotik_client::DecodeError;
use mikrotik_client::Error as ClientError;
use mikrotik_client::commands::PrintCommand;
use mikrotik_crawler::SnapshotSource;
use serde::de::DeserializeOwned;

use super::SchemaAuditReport;
use super::SchemaDecodeFailure;
use super::SchemaObservation;
use super::SchemaTargetFailure;
use super::model_fields;
use super::replay;

/// Interior-mutable field recorder shared by every endpoint in one target audit.
pub(crate) struct SchemaAuditRecorder {
    /// `RouterOS` version attached to every observation.
    router_os_version: String,
    /// Command/model keyed observed and ignored field unions.
    entries: Mutex<BTreeMap<(String, String), RecordedFields>>,
    /// Typed row failures found while auditing.
    decode_failures: Mutex<BTreeSet<SchemaDecodeFailure>>,
    /// Capture filesystem failures kept distinct from API transport failures.
    capture_failures: Mutex<BTreeSet<SchemaTargetFailure>>,
}

impl SchemaAuditRecorder {
    /// Build an empty recorder for one `RouterOS` version.
    pub(super) fn new(router_os_version: &str) -> Self {
        Self {
            router_os_version: router_os_version.to_owned(),
            entries: Mutex::new(BTreeMap::new()),
            decode_failures: Mutex::new(BTreeSet::new()),
            capture_failures: Mutex::new(BTreeSet::new()),
        }
    }

    /// Execute once and optionally capture raw text before any decoding failure.
    pub(crate) async fn print<T: DeserializeOwned>(
        &self,
        client: &Client,
        command: PrintCommand,
    ) -> Result<AuditedRows<T>, mikrotik_client::Error> {
        self.call(client, command.as_path(), &[]).await
    }

    /// Capture typed fixture reads through the same path as snapshot commands.
    pub(super) async fn call<T: DeserializeOwned>(
        &self,
        client: &Client,
        command: &str,
        attributes: &[(&str, Option<&str>)],
    ) -> Result<AuditedRows<T>, mikrotik_client::Error> {
        if replay::enabled::<T>(command) {
            let raw = client.call(command, attributes).await?;
            if let Err(error) = replay::capture::<T>(&self.router_os_version, command, "full-profile", &raw) {
                self.capture_failures
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(SchemaTargetFailure {
                        router_os_version: self.router_os_version.clone(),
                        router: "response-capture".into(),
                        message: format!("{command}: response capture failed: {error}"),
                    });
            }
            Client::decode_rows_audited(command, &raw)
        } else {
            client.call_audited(command, attributes).await
        }
    }

    /// Record a known field whose value could not be decoded by its model.
    pub(crate) fn record_decode_failure(&self, error: &DecodeError) {
        let mut failures = self.decode_failures.lock().unwrap_or_else(PoisonError::into_inner);
        failures.insert(SchemaDecodeFailure {
            router_os_version: self.router_os_version.clone(),
            command: error.command().to_owned(),
            model: error.model().to_owned(),
            row_index: error.row_index(),
            message: error.message().to_owned(),
        });
    }

    /// Record all raw-row field evidence from one typed print command.
    pub(crate) fn record<T: DeserializeOwned>(&self, command: PrintCommand, audited: &AuditedRows<T>) {
        self.record_command(command.as_path(), audited);
    }

    /// Record field evidence for any finite typed command, including non-print rows.
    pub(super) fn record_command<T: DeserializeOwned>(&self, command: &str, audited: &AuditedRows<T>) {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = entries
            .entry((command.to_owned(), audited.model().to_owned()))
            .or_default();
        entry.modeled_fields = model_fields::declared_fields::<T>();
        for row in audited.row_fields() {
            entry.observed_fields.extend(row.observed_fields().iter().cloned());
            entry.ignored_fields.extend(row.ignored_fields().iter().cloned());
        }
    }

    /// Snapshot the current observations in deterministic order.
    pub(super) fn report(&self) -> SchemaAuditReport {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let decode_failures = self.decode_failures.lock().unwrap_or_else(PoisonError::into_inner);
        SchemaAuditReport {
            observations: entries
                .iter()
                .map(|((command, model), fields)| SchemaObservation {
                    router_os_version: self.router_os_version.clone(),
                    command: command.clone(),
                    model: model.clone(),
                    observed_fields: fields.observed_fields.clone(),
                    ignored_fields: fields.ignored_fields.clone(),
                    modeled_fields: fields.modeled_fields.clone(),
                })
                .collect(),
            decode_failures: decode_failures.iter().cloned().collect(),
            coverage_failures: Vec::new(),
            inventories: Vec::new(),
            target_failures: self
                .capture_failures
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .iter()
                .cloned()
                .collect(),
        }
    }
}

/// Accumulated field unions for one command/model pair.
#[derive(Default)]
struct RecordedFields {
    /// Union of raw fields returned across all rows.
    observed_fields: BTreeSet<String>,
    /// Union of raw fields not consumed by the model.
    ignored_fields: BTreeSet<String>,
    /// Model-declared wire names, independent of whether any rows were returned.
    modeled_fields: BTreeSet<String>,
}

/// An audited print retains raw field evidence before projecting the typed rows.
pub(super) struct AuditedSource<'a> {
    /// Connection owned by the current audit.
    pub(super) client: &'a Client,
    /// Per-target evidence sink.
    pub(super) recorder: &'a SchemaAuditRecorder,
}

impl SnapshotSource for AuditedSource<'_> {
    async fn print<T: DeserializeOwned>(&self, command: PrintCommand) -> Result<Vec<T>, ClientError> {
        let result = self.recorder.print(self.client, command).await;
        if let Err(ClientError::Decode(error)) = &result {
            self.recorder.record_decode_failure(error);
        }
        let audited = result?;
        self.recorder.record(command, &audited);
        Ok(audited.into_rows())
    }
}

#[cfg(test)]
mod tests {
    use mikrotik_client::commands::system::System;
    use mikrotik_types::api::system::Identity;
    use mikrotik_types::api::system::Resource;

    use super::*;
    use crate::schema_audit::test_router::Exchange;
    use crate::schema_audit::test_router::Router;

    #[tokio::test]
    async fn repeated_prints_merge_fields_and_deduplicate_decode_failures() {
        let identity = "/system/identity/print";
        let resource = "/system/resource/print";
        let router = Router::start(vec![
            Exchange::reply(identity, &[&["!re", "=name=router", "=new-field=one"]]),
            Exchange::reply(identity, &[&["!re", "=name=renamed", "=another=two"]]),
            Exchange::reply(resource, &[&["!re", "=cpu-load=invalid"]]),
            Exchange::reply(resource, &[&["!re", "=cpu-load=invalid"]]),
        ])
        .await;
        let client = router.client().await;
        let recorder = SchemaAuditRecorder::new("7.25.3");
        let source = AuditedSource {
            client: &client,
            recorder: &recorder,
        };
        for name in ["router", "renamed"] {
            let rows = source
                .print::<Identity>(PrintCommand::System(System::Identity))
                .await
                .unwrap();
            assert_eq!(rows[0].name.as_deref(), Some(name));
        }
        for _ in 0..2 {
            assert!(matches!(
                source.print::<Resource>(PrintCommand::System(System::Resource)).await,
                Err(ClientError::Decode(_))
            ));
        }
        assert_eq!(router.requests().await.len(), 4);
        let report = recorder.report();
        assert_eq!(report.observations.len(), 1);
        let entry = &report.observations[0];
        assert_eq!(entry.command, identity);
        assert_eq!(entry.modeled_fields, BTreeSet::from(["name".into()]));
        assert_eq!(
            entry.ignored_fields,
            BTreeSet::from(["new-field".into(), "another".into()])
        );
        assert_eq!(
            entry.observed_fields,
            BTreeSet::from(["new-field".into(), "another".into(), "name".into()])
        );
        assert_eq!(report.decode_failures.len(), 1);
        assert_eq!(report.decode_failures[0].command, resource);
        assert_eq!(report.decode_failures[0].row_index, 0);
        assert!(report.target_failures.is_empty());
    }
}
