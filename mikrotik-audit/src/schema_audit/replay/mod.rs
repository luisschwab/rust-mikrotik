// SPDX-License-Identifier: MIT OR Apache-2.0

//! Sanitized native response capture and offline typed replay, without execution credit.
mod reconciliation;
pub(super) mod registry;

use core::any::type_name;
use core::future::Future;
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::io::Write as _;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Mutex;

use mikrotik_common::redaction::redact_command_row;
use mikrotik_common::row::Row;
use mikrotik_common::serde::deserialize_with_ignored;
use serde::Deserialize;
use serde::Serialize;
use serde::de::DeserializeOwned;

pub use self::reconciliation::ReconciledFields;
pub use self::reconciliation::reconcile_fields;
use super::SchemaObservation;
use super::model_fields::declared_fields;

/// Explicit opt-in sink; production collection never enables it.
static CAPTURE: Mutex<Option<PathBuf>> = Mutex::new(None);
tokio::task_local! { static CAPTURE_FIXTURE: String; }

/// Name the exact contract for captures produced by this asynchronous worker.
pub async fn capture_scope<T>(fixture: String, future: impl Future<Output = T>) -> T {
    CAPTURE_FIXTURE.scope(fixture, future).await
}

/// One sanitized response shape, never a command execution certificate.
#[derive(Clone, Serialize, Deserialize)]
pub struct ResponseCapture {
    /// Exact release returning the row.
    pub router_os_version: String,
    /// Exact response command.
    pub command: String,
    /// Fixture identity chosen by the runner.
    #[serde(default)]
    pub fixture: String,
    /// Concrete fully qualified Rust model; empty selects an unambiguous endpoint.
    #[serde(default)]
    #[serde(
        deserialize_with = "crate::schema_audit::model_paths::required",
        serialize_with = "crate::schema_audit::model_paths::write_required"
    )]
    pub model: String,
    /// Requested field projection, an empty set for the full row, or None when unknown.
    #[serde(default)]
    pub projection: Option<BTreeSet<String>>,
    /// Fields whose original values were replaced; synthetic values are not native-value evidence.
    #[serde(default, alias = "redacted_fields")]
    pub synthetic_fields: BTreeSet<String>,
    /// Sanitized wire values. This type intentionally has no value-exposing Debug.
    pub row: Row,
}

impl core::fmt::Debug for ResponseCapture {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("ResponseCapture")
            .field("command", &self.command)
            .field("version", &self.router_os_version)
            .field("fields", &self.row.keys())
            .finish_non_exhaustive()
    }
}

/// Offline failures retain endpoint and row context without claiming live coverage.
#[derive(Debug, Default, Serialize)]
pub struct ReplayReport {
    /// Number of rows successfully decoded without ignored fields.
    pub passed_rows: usize,
    /// Every failed row, including unknown endpoints and models.
    pub failures: Vec<ReplayFailure>,
    /// Sensitive fields replaced before decoding, distinct from native value proof.
    pub synthetic_fields: BTreeSet<String>,
    /// Current model declarations and consumed field names from strictly passing rows.
    /// These describe captured shapes; they confer no live command execution credit.
    pub observations: Vec<SchemaObservation>,
}

/// Concrete runtime schema selected by a successful registered strict decoder.
struct DecodedFields {
    /// Fully qualified model, including when the capture omitted its model name.
    model: &'static str,
    /// Current Serde field declarations; no synthetic values or fabricated rows.
    fields: BTreeSet<String>,
}

/// One offline model mismatch.
#[derive(Debug, Serialize)]
pub struct ReplayFailure {
    /// Release on the original capture.
    pub version: String,
    /// Exact command.
    pub command: String,
    /// Index in the capture corpus.
    pub row_index: usize,
    /// Model, ignored-field, or decoding diagnostic.
    pub message: String,
}

/// Enable sanitized JSONL capture before launching owned audit workers.
///
/// # Errors
/// Returns an unwritable destination or poisoned sink error.
pub fn enable_capture(path: PathBuf) -> io::Result<()> {
    fs::OpenOptions::new().create(true).append(true).open(&path)?;
    *CAPTURE.lock().map_err(|_| io::Error::other("capture sink poisoned"))? = Some(path);
    Ok(())
}

/// Whether a full text endpoint can be captured without changing production collection.
pub(super) fn enabled<T: DeserializeOwned>(command: &str) -> bool {
    CAPTURE.lock().is_ok_and(|sink| sink.is_some()) && capturable(command) && registry::known(command, type_name::<T>())
}

/// Capture registered finite typed responses before model decoding, including failures.
/// Unstructured file, script, scalar, and payload commands are excluded.
///
/// # Errors
/// Returns capture serialization or filesystem errors, never silently losing captures.
pub(super) fn capture<T: DeserializeOwned>(version: &str, command: &str, fixture: &str, raw: &[Row]) -> io::Result<()> {
    capture_with_projection::<T>(version, command, fixture, raw, None)
}

/// Preserve an explicitly requested field subset rather than labeling it as a full response.
///
/// # Errors
/// Returns the same serialization and filesystem errors as ordinary capture.
pub(super) fn capture_projected<T: DeserializeOwned>(
    version: &str,
    command: &str,
    fixture: &str,
    raw: &[Row],
    projection: &BTreeSet<String>,
) -> io::Result<()> {
    capture_with_projection::<T>(version, command, fixture, raw, Some(projection))
}

/// Share sanitization and private persistence for full and explicitly projected replies.
fn capture_with_projection<T: DeserializeOwned>(
    version: &str,
    command: &str,
    fixture: &str,
    raw: &[Row],
    projection: Option<&BTreeSet<String>>,
) -> io::Result<()> {
    let sink = CAPTURE.lock().map_err(|_| io::Error::other("capture sink poisoned"))?;
    let Some(path) = sink.as_ref() else {
        return Ok(());
    };
    if !capturable(command) || !registry::known(command, type_name::<T>()) {
        return Ok(());
    }
    let mut file = fs::OpenOptions::new().append(true).open(path)?;
    for row in raw {
        let capture = ResponseCapture {
            router_os_version: version.into(),
            command: command.into(),
            fixture: CAPTURE_FIXTURE
                .try_with(Clone::clone)
                .unwrap_or_else(|_| fixture.into()),
            model: type_name::<T>().into(),
            projection: projection.cloned(),
            synthetic_fields: sanitize(command, row)
                .iter()
                .filter(|(field, value)| row.get(*field) != Some(*value))
                .map(|(field, _)| field.clone())
                .collect(),
            row: sanitize(command, row),
        };
        let mut bytes = serde_json::to_vec(&capture).map_err(io::Error::other)?;
        bytes.push(b'\n');
        file.write_all(&bytes)?;
    }
    Ok(())
}

/// Read either a JSON capture array or newline-delimited capture records.
///
/// # Errors
/// Returns file read errors or malformed corpus errors.
pub fn read_captures(path: &Path) -> io::Result<Vec<ResponseCapture>> {
    let bytes = fs::read(path)?;
    if bytes.iter().copied().find(|byte| !byte.is_ascii_whitespace()) == Some(b'[') {
        return serde_json::from_slice(&bytes).map_err(io::Error::other);
    }
    bytes
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.iter().all(u8::is_ascii_whitespace))
        .map(|line| serde_json::from_slice(line).map_err(io::Error::other))
        .collect()
}

/// Replay every row independently, collecting all omissions in one offline run.
#[must_use]
pub fn replay(captures: &[ResponseCapture]) -> ReplayReport {
    let mut report = ReplayReport::default();
    let mut observations = BTreeMap::new();
    for (index, capture) in captures.iter().enumerate() {
        let row = sanitize(&capture.command, &capture.row);
        for (field, value) in &row {
            if capture.row.get(field) != Some(value)
                || value == "<redacted>"
                || capture.synthetic_fields.contains(field)
            {
                report.synthetic_fields.insert(format!("{}:{field}", capture.command));
            }
        }
        let outcome = if capturable(&capture.command) {
            registry::decode(&capture.command, &capture.model, &row)
        } else {
            Err("unstructured or sensitive-output endpoint excluded from replay".into())
        };
        match outcome {
            Ok(decoded) => {
                report.passed_rows += 1;
                let key = (
                    capture.router_os_version.clone(),
                    capture.command.clone(),
                    decoded.model.to_owned(),
                );
                let observation = observations.entry(key).or_insert_with(|| SchemaObservation {
                    router_os_version: capture.router_os_version.clone(),
                    command: capture.command.clone(),
                    model: decoded.model.into(),
                    observed_fields: BTreeSet::new(),
                    ignored_fields: BTreeSet::new(),
                    modeled_fields: decoded.fields,
                });
                observation.observed_fields.extend(capture.row.keys().cloned());
            }
            Err(message) => report.failures.push(ReplayFailure {
                version: capture.router_os_version.clone(),
                command: capture.command.clone(),
                row_index: index,
                message,
            }),
        }
    }
    report.observations = observations.into_values().collect();
    report
}

/// Only finite structured prints, the checked bonding monitor, and private QKD replies are eligible.
fn capturable(command: &str) -> bool {
    (command.ends_with("/print")
        || matches!(
            command,
            "/ping"
                | "/interface/pppoe-client/scan"
                | "/interface/bonding/monitor-slaves"
                | "/disk/format"
                | "/disk/format-drive"
                | "/disk/monitor-traffic"
                | "/disk/test"
                | "/disk/scan"
        )
        || matches!(
            command,
            "/system/keymat-provider/qkd-get-status"
                | "/system/keymat-provider/qkd-get-key"
                | "/system/keymat-provider/qkd-get-key-with-ids"
                | "/ip/ipsec/key/qkd/get-status"
                | "/ip/ipsec/key/qkd/get-key"
                | "/ip/ipsec/key/qkd/get-key-cached"
                | "/ip/ipsec/key/qkd/get-key-with-ids"
        ))
        && !matches!(
            command,
            "/file/print"
                | "/system/script/print"
                | "/system/script/environment/print"
                | "/system/scheduler/print"
                | "/system/history/print"
                | "/log/print"
                | "/tool/sniffer/packet/print"
                | "/certificate/print"
        )
}

/// Preserve names and empty representations while replacing private and executable values.
fn sanitize(command: &str, row: &Row) -> Row {
    let mut sanitized = redact_command_row(command, row);
    // Packet bodies and executable programs are never persisted, even on newly registered menus.
    for field in ["source", "on-event", "data", "contents", "undo", "redo"] {
        // Template `data` selects a generator mode; actual packet bodies stay private.
        if field == "data"
            && matches!(
                command,
                "/tool/traffic-generator/packet-template/print" | "/tool/traffic-generator/raw-packet-template/print"
            )
            && row.get(field).is_some_and(|value| {
                matches!(
                    value.as_str(),
                    "incrementing" | "random" | "specific-byte" | "uninitialized"
                )
            })
        {
            continue;
        }
        if let Some(value) = sanitized.get_mut(field) {
            "<redacted>".clone_into(value);
        }
    }
    // Empty values contain no private material and must keep their native empty representation.
    for (field, value) in row.iter().filter(|(_, value)| value.is_empty()) {
        sanitized.insert(field.clone(), value.clone());
    }
    sanitized
}

/// Decode one concrete row and report ignored fields even alongside decoding errors.
fn decode<T: DeserializeOwned>(row: &Row) -> Result<DecodedFields, String> {
    let mut ignored = BTreeSet::new();
    let result = deserialize_with_ignored::<T, _>(row, |field| {
        ignored.insert(field.to_owned());
    });
    let mut problems = Vec::new();
    if let Err(error) = result {
        problems.push(format!("{}: {error}", type_name::<T>()));
    }
    if !ignored.is_empty() {
        problems.push(format!("ignored fields: {ignored:?}"));
    }
    if problems.is_empty() {
        Ok(DecodedFields {
            model: type_name::<T>(),
            fields: declared_fields::<T>(),
        })
    } else {
        Err(problems.join("; "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qkd_operation_replay_keeps_shape_evidence_separate_from_redacted_key_values() {
        #[derive(Deserialize)]
        struct Native {
            router_os_version: String,
            command: String,
            rows: Vec<Row>,
        }
        let fixtures: Vec<Native> = serde_json::from_str(include_str!(
            "../../../../mikrotik-types/tests/fixtures/chr-qkd-key-delivery.json"
        ))
        .unwrap();
        let material = "A5".repeat(32);
        let captures: Vec<_> = fixtures
            .into_iter()
            .flat_map(|fixture| {
                fixture
                    .rows
                    .into_iter()
                    .map(|mut row| {
                        for field in ["keys", "key"] {
                            if let Some(value) = row.get_mut(field) {
                                *value = value.replace("<redacted>", &material);
                            }
                        }
                        let mut capture = capture(&fixture.command, row);
                        capture.router_os_version.clone_from(&fixture.router_os_version);
                        capture
                    })
                    .collect::<Vec<_>>()
            })
            .collect();
        let report = replay(&captures);
        assert_eq!(report.passed_rows, 5);
        assert!(report.failures.is_empty());
        assert_eq!(report.observations.len(), 5);
        assert_eq!(report.synthetic_fields.len(), 3);
        assert!(!format!("{report:?}").contains(&material));
        assert!(!serde_json::to_string(&report).unwrap().contains(&material));
        assert!(
            report
                .observations
                .iter()
                .all(|observation| observation.ignored_fields.is_empty())
        );
        assert!(!capturable("/ip/ipsec/key/qkd/export"));
    }

    #[test]
    fn template_modes_survive_sanitizing_without_allowing_packet_bodies() {
        for command in [
            "/tool/traffic-generator/packet-template/print",
            "/tool/traffic-generator/raw-packet-template/print",
        ] {
            for mode in ["incrementing", "random", "specific-byte", "uninitialized"] {
                let row = Row::from([("data".into(), mode.into())]);
                assert_eq!(sanitize(command, &row)["data"], mode);
            }
            let body = Row::from([("data".into(), "private-packet-body".into())]);
            assert_eq!(sanitize(command, &body)["data"], "<redacted>");
        }
        let row = Row::from([("data".into(), "random".into())]);
        assert_eq!(sanitize("/tool/sniffer/packet/print", &row)["data"], "<redacted>");
    }

    fn capture(command: &str, row: Row) -> ResponseCapture {
        ResponseCapture {
            router_os_version: "7.24.5".into(),
            command: command.into(),
            fixture: "owned".into(),
            model: String::new(),
            projection: None,
            synthetic_fields: BTreeSet::new(),
            row,
        }
    }

    #[test]
    fn legacy_capsman_effective_settings_replay_as_controller_interface_rows() {
        let mut row = capture(
            "/caps-man/actual-interface-configuration/print",
            Row::from([
                ("name".into(), "audit-legacy-caps-interface".into()),
                ("channel.frequency".into(), "5180".into()),
                ("disabled".into(), "true".into()),
            ]),
        );
        row.router_os_version = "6.49.24".into();
        let result = replay(&[row]);
        assert_eq!(result.passed_rows, 1);
        assert!(result.observations[0].model.ends_with("::CapsManInterface"));
    }

    #[test]
    fn all_seventeen_native_projected_gaps_replay_without_ignored_fields() {
        let captures: Vec<ResponseCapture> = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../mikrotik-types/tests/fixtures/chr-full-profile-projected-field-gaps.json"
        )))
        .unwrap();
        let result = replay(&captures);
        assert_eq!(result.passed_rows, 17, "{:?}", result.failures);
        assert!(result.failures.is_empty());
    }

    #[test]
    fn replay_collects_unknown_endpoints_ignored_fields_and_malformed_values() {
        let captures = [
            capture(
                "/ip/dhcp-client/print",
                Row::from([("caps-managers".into(), "192.0.2.1".into())]),
            ),
            capture("/port/print", Row::from([("unknown-field".into(), "yes".into())])),
            capture(
                "/ip/dhcp-client/print",
                Row::from([("caps-managers".into(), "invalid-address".into())]),
            ),
            capture("/unknown/print", Row::new()),
        ];
        let result = replay(&captures);
        assert_eq!(result.passed_rows, 1);
        assert_eq!(result.failures.len(), 3);
        assert_eq!(result.observations.len(), 1);
        let observed = &result.observations[0];
        assert_eq!(observed.command, "/ip/dhcp-client/print");
        assert!(observed.model.ends_with("::DhcpClient"));
        assert!(observed.modeled_fields.contains("caps-managers"));
        assert_eq!(observed.observed_fields, BTreeSet::from(["caps-managers".into()]));
        assert!(observed.ignored_fields.is_empty());
        assert!(result.failures[0].message.contains("unknown-field"));
        assert!(result.failures[2].message.contains("unknown endpoint"));
    }

    #[test]
    fn private_fields_and_unstructured_commands_never_expose_original_values() {
        let capture = capture(
            "/interface/vrrp/print",
            Row::from([
                ("password".into(), "private-test-token".into()),
                ("on-master".into(), "private-program-token".into()),
            ]),
        );
        let sanitized = sanitize(&capture.command, &capture.row);
        assert!(!serde_json::to_string(&sanitized).unwrap().contains("private-"));
        assert!(!format!("{capture:?}").contains("private-"));
        let result = replay(&[capture]);
        assert_eq!(result.passed_rows, 1);
        assert_eq!(result.synthetic_fields.len(), 2);
        assert!(!serde_json::to_string(&result).unwrap().contains("private-test-token"));
        assert!(
            !serde_json::to_string(&result)
                .unwrap()
                .contains("private-program-token")
        );
        assert!(!capturable("/system/script/get"));
        assert!(!capturable("/file/print"));
        assert!(capturable("/interface/bonding/monitor-slaves"));
        assert!(!capturable("/interface/bonding/monitor"));
    }
}
