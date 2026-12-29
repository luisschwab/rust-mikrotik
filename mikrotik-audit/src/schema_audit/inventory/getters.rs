// SPDX-License-Identifier: MIT OR Apache-2.0

//! Select fixture rows and probe scalar properties.

use core::result::Result as CoreResult;
use std::collections::BTreeMap;

use mikrotik_common::row::Row;

use super::CommandCoverage;
use super::CommandExercise;
use super::CommandFailure;
use super::CommandFailureKind;
use super::CommandOrigin;
use super::FieldSample;
use super::FixtureRequirement;
use super::PrintSample;
use super::Probe;
use super::PropertyProbeFailure;
use super::scalar;

/// Recognize only static rows whose unique keys are seeded by this manifest.
/// A shared interface alone cannot establish ownership of operational rows.
pub(super) fn audit_owned_row(menu: &str, row: &Row) -> bool {
    if !row.contains_key(".id") || row.get("dynamic").is_some_and(|value| value == "true") {
        return false;
    }
    match menu {
        "/ip/packing" | "/ip/upnp/interfaces" | "/ip/nat-pmp/interfaces" | "/tool/graphing/interface" | "/ipv6/nd" => {
            row.get("interface").is_some_and(|value| value.starts_with("audit-"))
        }
        "/tool/graphing/queue" => row.get("simple-queue").is_some_and(|value| value.starts_with("audit-")),
        "/tool/graphing/resource" => row.get("allow-address").is_some_and(|value| value == "192.0.2.0/24"),
        "/ip/traffic-flow/target" => {
            row.get("dst-address").is_some_and(|value| value == "192.0.2.2")
                && row.get("port").is_some_and(|value| value == "2055")
        }
        // RouterOS v6 accepts SOCKS access comments but omits them from printed rows.
        // Match only the two disabled access rules explicitly seeded by this manifest.
        "/ip/socks/access" => {
            row.get("dst-address")
                .is_some_and(|value| matches!(value.as_str(), "198.18.0.0/24" | "198.18.5.0/24"))
                && row.get("disabled").is_some_and(|value| value == "true")
        }
        "/certificate/crl" => {
            row.get("url")
                .is_some_and(|value| value == "http://127.0.0.1/audit.crl")
                && row.get("dynamic").is_some_and(|value| value == "false")
                && row.get("invalid").is_some_and(|value| value == "true")
                && row.get("cert").is_some_and(|value| value == "none")
        }
        "/certificate/scep-server" => {
            row.get("path").is_some_and(|value| value == "/scep/audit")
                && row
                    .get("ca-cert")
                    .is_some_and(|value| matches!(value.as_str(), "audit-ca-signed" | "audit-scep-ca-signed"))
                && row.get("disabled").is_some_and(|value| value == "true")
        }
        // Requests have no fixture name or comment; require both the seeded CA and subject.
        "/certificate/scep-server/requests" => {
            row.get("authority")
                .is_some_and(|value| matches!(value.as_str(), "audit-ca-signed" | "audit-scep-ca-signed"))
                && row.get("common-name").is_some_and(|value| {
                    matches!(
                        value.as_str(),
                        "client.scep.audit.invalid" | "approved.scep.audit.invalid"
                    )
                })
        }
        "/routing/gmp" => row.get("groups").is_some_and(|value| value == "229.1.1.1"),
        "/system/ntp/client/servers" => row.get("address").is_some_and(|value| value == "192.0.2.123"),
        _ => false,
    }
}

/// CLI metadata lists `number` for singleton settings on v6 even though their
/// printed row has no ID and the binary API getter accepts no row selector.
pub(super) fn getter_number<'a>(
    entry: &CommandCoverage,
    sample: &'a PrintSample,
    field: Option<&'a FieldSample>,
) -> CoreResult<Option<&'a str>, CommandFailureKind> {
    let id = field.and_then(|field| field.id.as_deref()).or(sample.row_id.as_deref());
    if entry.arguments.contains("number") || (entry.origin == CommandOrigin::Candidate && id.is_some()) {
        if id.is_none() && sample.singleton_row.is_none() {
            return Err(CommandFailureKind::MissingScalar);
        }
        return Ok(id);
    }
    Ok(None)
}

/// Exercise printed and metadata-advertised properties on a populated row.
/// Only printed properties can be compared with their `get` rendering.
pub(super) async fn probe_get(
    probe: &mut Probe<'_>,
    entry: &mut CommandCoverage,
    samples: &BTreeMap<String, PrintSample>,
) -> Option<CoreResult<Vec<Row>, CommandFailure>> {
    let menu = entry.command.trim_end_matches("/get");
    let Some(sample) = samples.get(menu) else {
        entry.exercise = CommandExercise::NeedsFixture(FixtureRequirement::PopulatedRow);
        return None;
    };
    let properties = sample.getter_properties(entry);
    if properties.is_empty() {
        entry.exercise = CommandExercise::NeedsFixture(FixtureRequirement::Arguments);
        return None;
    }
    let mut successful = Vec::new();
    let mut first_failure = None;
    for property in properties {
        let field = sample.fields.get(&property);
        let mut attributes = vec![("value-name", Some(property.as_str()))];
        match getter_number(entry, sample, field) {
            Ok(Some(id)) => attributes.push(("number", Some(id))),
            Ok(None) => {}
            Err(kind) => {
                entry.property_failures.push(PropertyProbeFailure { property, kind });
                continue;
            }
        }
        match probe.call(&entry.command, &attributes).await {
            Ok(rows) => {
                if rows.iter().any(|row| row.contains_key("ret")) {
                    entry.returned_properties.insert(property.clone());
                    if let Some(field) = field {
                        if rows.iter().any(|row| {
                            row.get("ret").is_some_and(|value| {
                                scalar::matches_print(&entry.command, &property, &field.value, value)
                            })
                        }) {
                            entry.verified_properties.insert(property.clone());
                        } else {
                            entry.property_failures.push(PropertyProbeFailure {
                                property: property.clone(),
                                kind: CommandFailureKind::ValueMismatch,
                            });
                        }
                    }
                    successful.extend(rows);
                } else {
                    entry.property_failures.push(PropertyProbeFailure {
                        property: property.clone(),
                        kind: CommandFailureKind::MissingScalar,
                    });
                }
            }
            Err(failure) => {
                entry.property_failures.push(PropertyProbeFailure {
                    property,
                    kind: failure.kind,
                });
                first_failure.get_or_insert(failure);
            }
        }
    }
    if successful.is_empty() {
        Some(Err(first_failure.unwrap_or_else(|| CommandFailure {
            command: entry.command.clone(),
            kind: entry
                .property_failures
                .first()
                .map_or(CommandFailureKind::MissingScalar, |failure| failure.kind),
            message: "no property returned its printed scalar value".to_owned(),
        })))
    } else {
        Some(Ok(successful))
    }
}
