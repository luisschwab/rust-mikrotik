// SPDX-License-Identifier: MIT OR Apache-2.0

//! Concrete strict decoders selected once, without duplicating async operation futures.

use core::any::type_name;
use std::collections::BTreeSet;

use mikrotik_common::row::Row;
use serde::de::DeserializeOwned;

use crate::Result;
use crate::schema_audit::SchemaAuditReport;
use crate::schema_audit::inventory::CommandCoverage;
use crate::schema_audit::inventory::CommandExercise;
use crate::schema_audit::inventory::CommandOrigin;
use crate::schema_audit::inventory::empty_coverage;
use crate::schema_audit::model_fields::declared_fields;
use crate::schema_audit::peers::record;

/// Every decoder still uses the endpoint's concrete domain model.
type RowDecoder = fn(&mut SchemaAuditReport, &str, &str, &[Row]) -> Result<()>;

/// Model metadata and a strict decoder shared by all operations in one family.
pub(super) struct TypedRowModel {
    /// Concrete Rust domain model name included in evidence.
    name: &'static str,
    /// Declared Serde wire names cached for this family.
    fields: BTreeSet<String>,
    /// Strict concrete-model validation and observation recording.
    decode: RowDecoder,
}

impl TypedRowModel {
    /// Cache the endpoint's declared fields before beginning its async operations.
    pub(super) fn new<T: DeserializeOwned>() -> Self {
        Self {
            name: type_name::<T>(),
            fields: declared_fields::<T>(),
            decode: decode::<T>,
        }
    }

    /// Retain the existing strict decoding and endpoint-local failure recording.
    pub(super) fn record(
        &self,
        report: &mut SchemaAuditReport,
        version: &str,
        command: &str,
        rows: &[Row],
    ) -> Result<()> {
        (self.decode)(report, version, command, rows)
    }

    /// Attach the selected model only after its typed read succeeds.
    pub(super) fn evidence(&self, command: &str, rows: &[Row]) -> CommandCoverage {
        let mut entry = empty_coverage(command.to_owned(), CommandOrigin::Fixture);
        entry.exercise = CommandExercise::Read { rows: rows.len() };
        entry.assertions = 1;
        entry.model = Some(self.name.to_owned());
        entry.modeled_fields.clone_from(&self.fields);
        entry.observed_fields = rows.iter().flat_map(|row| row.keys().cloned()).collect();
        entry.unobserved_model_fields = self.fields.difference(&entry.observed_fields).cloned().collect();
        entry
    }
}

/// Discard decoded values only after validation and field observations succeed.
fn decode<T: DeserializeOwned>(
    report: &mut SchemaAuditReport,
    version: &str,
    command: &str,
    rows: &[Row],
) -> Result<()> {
    record::<T>(report, version, command, rows).map(|_| ())
}

#[cfg(test)]
mod tests {
    use mikrotik_types::api::ip::DhcpLease;
    use serde::Deserialize;

    use super::*;
    use crate::schema_audit::peers::evidence;

    #[derive(Deserialize)]
    struct Capture {
        command: String,
        rows: Vec<Row>,
    }

    fn captured_lease() -> Row {
        let captures: Vec<Capture> = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../mikrotik-types/tests/fixtures/chr-owned-control-row-families.json"
        )))
        .unwrap();
        captures
            .into_iter()
            .find(|capture| capture.command == "/ip/dhcp-server/lease/print" && !capture.rows.is_empty())
            .unwrap()
            .rows
            .remove(0)
    }

    #[test]
    fn shared_engine_preserves_concrete_model_observations_and_evidence() {
        let model = TypedRowModel::new::<DhcpLease>();
        let rows = [captured_lease()];
        let command = "/ip/dhcp-server/lease/print";
        let mut expected = SchemaAuditReport::default();
        record::<DhcpLease>(&mut expected, "7.24.5", command, &rows).unwrap();
        let mut actual = SchemaAuditReport::default();
        model.record(&mut actual, "7.24.5", command, &rows).unwrap();
        assert_eq!(
            serde_json::to_value(actual).unwrap(),
            serde_json::to_value(expected).unwrap()
        );
        let expected = evidence::<DhcpLease>(command, &rows, CommandExercise::Read { rows: 1 }, 1);
        assert_eq!(
            serde_json::to_value(model.evidence(command, &rows)).unwrap(),
            serde_json::to_value(expected).unwrap()
        );
    }

    #[test]
    fn shared_engine_retains_typed_failures_with_exact_endpoint_context() {
        let model = TypedRowModel::new::<DhcpLease>();
        let mut row = captured_lease();
        row.insert("address".into(), "invalid-address".into());
        let mut report = SchemaAuditReport::default();
        let command = "/ip/dhcp-server/lease/print";
        assert!(model.record(&mut report, "7.24.5", command, &[row]).is_err());
        assert!(report.observations.is_empty());
        assert_eq!(report.decode_failures.len(), 1);
        let failure = &report.decode_failures[0];
        assert_eq!(failure.command, command);
        assert_eq!(failure.router_os_version, "7.24.5");
        assert_eq!(failure.model, type_name::<DhcpLease>());
        assert_eq!(failure.row_index, 0);
    }
}
