// SPDX-License-Identifier: MIT OR Apache-2.0

//! Compare stable populated rows to scalar getters without retaining response values.

use core::time::Duration;

use mikrotik_client::Client;
use mikrotik_common::row::Row;
use mikrotik_types::primitives::SnifferTimestamp;
use mikrotik_types::primitives::SnifferTrafficShare;
use tokio::time::timeout;

use super::CommandCoverage;
use super::CommandExercise;
use super::CommandOrigin;
use super::empty_coverage;
use crate::schema_audit::inventory::CommandFailure;
use crate::schema_audit::inventory::CommandFailureKind;
use crate::schema_audit::inventory::PropertyProbeFailure;
use crate::schema_audit::inventory::failure;

/// Probe selected readable properties that were returned by a real populated row.
pub(super) async fn probe(client: &Client, print: &str, rows: &[Row], properties: &[&str]) -> CommandCoverage {
    let command = format!("{}/get", print.trim_end_matches("/print"));
    let mut entry = empty_coverage(command.clone(), CommandOrigin::Fixture);
    for &property in properties {
        let Some((id, printed)) = property_target(rows, property) else {
            continue;
        };
        let attributes = [("number", Some(id)), ("value-name", Some(property))];
        let result = timeout(
            Duration::from_secs(5),
            client.call_with_completion(&command, &attributes),
        )
        .await;
        match result {
            Ok(Ok(result)) => {
                verify_scalar(
                    &mut entry,
                    property,
                    printed,
                    result.completion.get("ret").map(String::as_str),
                );
            }
            Ok(Err(error)) => {
                let failure = failure(&command, &error);
                if matches!(failure.kind, CommandFailureKind::Trap | CommandFailureKind::Unsupported) {
                    entry.property_failures.push(PropertyProbeFailure {
                        property: property.to_owned(),
                        kind: failure.kind,
                    });
                } else {
                    entry.exercise = CommandExercise::Failed(failure);
                    return entry;
                }
            }
            Err(_) => {
                entry.exercise = CommandExercise::Failed(CommandFailure {
                    command,
                    kind: CommandFailureKind::Timeout,
                    message: "populated row getter exceeded five seconds".to_owned(),
                });
                return entry;
            }
        }
    }
    entry.exercise = if entry.verified_properties.is_empty() {
        CommandExercise::Failed(CommandFailure {
            command,
            kind: if entry.returned_properties.is_empty() {
                CommandFailureKind::MissingScalar
            } else {
                CommandFailureKind::ValueMismatch
            },
            message: "no populated row property returned its printed scalar".to_owned(),
        })
    } else {
        entry.assertions = entry.verified_properties.len();
        CommandExercise::Read {
            rows: entry.returned_properties.len(),
        }
    };
    entry
}

/// Nested protocol statistics expose different fields on different rows.
fn property_target<'a>(rows: &'a [Row], property: &str) -> Option<(&'a str, &'a str)> {
    rows.iter()
        .find_map(|row| Some((row.get(".id")?.as_str(), row.get(property)?.as_str())))
}

/// Retain missing or mismatched properties even if another getter succeeds.
fn verify_scalar(entry: &mut CommandCoverage, property: &str, printed: &str, scalar: Option<&str>) {
    let kind = match scalar {
        Some(scalar) => {
            entry.returned_properties.insert(property.to_owned());
            if scalar == printed || equivalent(&entry.command, property, printed, scalar) {
                entry.verified_properties.insert(property.to_owned());
                return;
            }
            CommandFailureKind::ValueMismatch
        }
        None => CommandFailureKind::MissingScalar,
    };
    entry.property_failures.push(PropertyProbeFailure {
        property: property.to_owned(),
        kind,
    });
}

/// Captured getters sometimes use a numeric encoding different from their print columns.
fn equivalent(command: &str, property: &str, printed: &str, scalar: &str) -> bool {
    match (command, property) {
        ("/interface/pppoe-client/get", "max-mtu" | "max-mru") => printed == "auto" && scalar == "0",
        ("/ppp/active/get", "session-id") => printed
            .strip_prefix("0x")
            .and_then(|value| u32::from_str_radix(value, 16).ok())
            .zip(scalar.parse::<u32>().ok())
            .is_some_and(|(printed, scalar)| printed == scalar),
        ("/tool/sniffer/packet/get", "time") => printed
            .parse::<SnifferTimestamp>()
            .ok()
            .zip(scalar.parse::<u64>().ok())
            .is_some_and(|(printed, ticks)| {
                // RouterOS 7.25 returns microseconds. Older releases report milliseconds.
                // Require an exact duration even when print drops trailing decimal zeroes.
                let elapsed = printed.as_duration();
                elapsed == Duration::from_millis(ticks) || elapsed == Duration::from_micros(ticks)
            }),
        ("/tool/sniffer/protocol/get", "share") => printed
            .parse::<SnifferTrafficShare>()
            .ok()
            .zip(
                scalar
                    .parse::<u16>()
                    .ok()
                    .and_then(|value| SnifferTrafficShare::from_basis_points(value).ok()),
            )
            .is_some_and(|(printed, scalar)| printed.as_percent() == scalar.as_percent()),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(serde::Deserialize)]
    struct GetterCapture {
        command: String,
        property: String,
        printed: String,
        scalar: String,
    }

    #[test]
    fn captured_pppoe_getters_preserve_automatic_mtu_and_session_identity() {
        let captures: Vec<GetterCapture> = serde_json::from_str(include_str!(
            "../../../../mikrotik-types/tests/fixtures/chr-pppoe-getters.json"
        ))
        .unwrap();
        assert_eq!(captures.len(), 5);
        for capture in captures {
            let mut entry = empty_coverage(capture.command.clone(), CommandOrigin::Fixture);
            verify_scalar(&mut entry, &capture.property, &capture.printed, Some(&capture.scalar));
            assert!(entry.verified_properties.contains(&capture.property));
            assert!(entry.property_failures.is_empty());
        }
        assert!(!equivalent("/interface/pppoe-client/get", "max-mtu", "auto", "1"));
        assert!(!equivalent("/interface/pppoe-client/get", "max-mtu", "1400", "0"));
        assert!(!equivalent("/unrelated/get", "max-mtu", "auto", "0"));
        assert!(!equivalent("/ppp/active/get", "session-id", "0x81000000", "2164260865"));
        assert!(!equivalent(
            "/ppp/active/get",
            "session-id",
            "0x100000000",
            "4294967296"
        ));
        assert!(!equivalent("/ppp/active/get", "session-id", "opaque", "0"));
    }

    #[test]
    fn actual_sniffer_getters_use_milliseconds_and_hundredths_of_a_percent() {
        let captures: Vec<GetterCapture> = serde_json::from_str(include_str!(
            "../../../../mikrotik-types/tests/fixtures/chr-sniffer-getters.json"
        ))
        .unwrap();
        assert_eq!(captures.len(), 8);
        for capture in captures {
            let mut entry = empty_coverage(capture.command.clone(), CommandOrigin::Fixture);
            verify_scalar(&mut entry, &capture.property, &capture.printed, Some(&capture.scalar));
            assert!(entry.verified_properties.contains(&capture.property));
            assert!(entry.property_failures.is_empty());
        }
        assert!(!equivalent("/tool/sniffer/packet/get", "time", "0.055", "56"));
        assert!(!equivalent("/tool/sniffer/protocol/get", "share", "100", "9999"));
        assert!(!equivalent("/tool/sniffer/protocol/get", "share", "100", "10001"));
        assert!(!equivalent("/unrelated/get", "time", "0.055", "55"));
    }

    #[test]
    fn sniffer_time_matches_exact_microseconds_on_7_25() {
        let command = "/tool/sniffer/packet/get";
        assert!(equivalent(command, "time", "0.267188", "267188"));
        assert!(equivalent(command, "time", "0.65913", "659130"));
        assert!(equivalent(command, "time", "1.051676", "1051676"));
        assert!(!equivalent(command, "time", "0.267188", "267189"));
        assert!(!equivalent(command, "time", "0.267188", "267"));
        assert!(!equivalent(command, "time", "0.267188", "267188000"));
    }

    #[test]
    fn nested_aggregates_use_the_row_that_actually_exposes_each_property() {
        let rows = [
            Row::from([
                (".id".to_owned(), "*800".to_owned()),
                ("protocol".to_owned(), "ip".to_owned()),
            ]),
            Row::from([
                (".id".to_owned(), "*207D0".to_owned()),
                ("port".to_owned(), "2000 (btserv)".to_owned()),
            ]),
        ];
        assert_eq!(property_target(&rows, "protocol"), Some(("*800", "ip")));
        assert_eq!(property_target(&rows, "port"), Some(("*207D0", "2000 (btserv)")));
        assert_eq!(property_target(&rows, "absent-field"), None);
    }

    #[test]
    fn partial_getter_success_does_not_discard_other_property_failures() {
        let mut entry = empty_coverage(
            "/tool/traffic-generator/stats/raw/get".to_owned(),
            CommandOrigin::Fixture,
        );
        verify_scalar(&mut entry, "tx-packet", "10", Some("10"));
        verify_scalar(&mut entry, "tx-byte", "1280", None);
        verify_scalar(&mut entry, "seq", "1", Some("2"));
        verify_scalar(&mut entry, "empty-value", "", Some(""));
        assert!(entry.verified_properties.contains("tx-packet"));
        assert!(entry.verified_properties.contains("empty-value"));
        assert!(entry.returned_properties.contains("seq"));
        assert_eq!(entry.property_failures.len(), 2);
        assert_eq!(entry.property_failures[0].kind, CommandFailureKind::MissingScalar);
        assert_eq!(entry.property_failures[1].kind, CommandFailureKind::ValueMismatch);
    }
}
