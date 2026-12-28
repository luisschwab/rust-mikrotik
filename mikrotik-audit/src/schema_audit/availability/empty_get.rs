// SPDX-License-Identifier: MIT OR Apache-2.0

//! Empty getters need exact property metadata, a negative control, and fresh table checks.

use core::result::Result as CoreResult;
use std::collections::BTreeSet;

use mikrotik_client::Client;
use mikrotik_client::RawCallResult;
use mikrotik_types::api::console::ConsoleCompletion;
use mikrotik_types::api::console::ConsoleSyntax;

use super::ABSENT_ID;
use super::ProbeOutcome;
use super::empty_unset::call;
use super::empty_unset::expected_rejection;
use super::empty_unset::mismatch;
use crate::schema_audit::SchemaAuditReport;
use crate::schema_audit::inventory::CommandCoverage;
use crate::schema_audit::inventory::CommandExercise;
use crate::schema_audit::inventory::CommandFailure;
use crate::schema_audit::inventory::CommandFailureKind;
use crate::schema_audit::inventory::LocalPropertyGrammar;
use crate::schema_audit::peers::record;

/// A nonempty collection stays fixture work; transport and contract failures remain explicit.
pub(super) async fn probe(
    client: &Client,
    version: &str,
    entry: &mut CommandCoverage,
    report: &mut SchemaAuditReport,
    calls: &mut usize,
    serial_properties: Option<&LocalPropertyGrammar>,
) -> ProbeOutcome {
    match check(client, version, entry, report, calls, serial_properties).await {
        Ok(()) => ProbeOutcome::Completed,
        Err(error) if error.kind == CommandFailureKind::Unsupported && error.command == entry.command => {
            entry.exercise = CommandExercise::Unavailable(error);
            ProbeOutcome::Completed
        }
        Err(error) => {
            let failed_session = matches!(
                error.kind,
                CommandFailureKind::Transport | CommandFailureKind::Timeout | CommandFailureKind::Authentication
            );
            entry.exercise = CommandExercise::Failed(error);
            if failed_session {
                ProbeOutcome::SessionFailure
            } else {
                ProbeOutcome::InvalidResult
            }
        }
    }
}

/// No field values or mutations are inferred from successful empty completions.
async fn check(
    client: &Client,
    version: &str,
    entry: &mut CommandCoverage,
    report: &mut SchemaAuditReport,
    calls: &mut usize,
    serial_properties: Option<&LocalPropertyGrammar>,
) -> CoreResult<(), CommandFailure> {
    let menu = entry
        .command
        .strip_suffix("/get")
        .ok_or_else(|| mismatch(&entry.command, "get suffix missing"))?;
    let print = format!("{menu}/print");
    let before = call(client, &print, &[], calls).await?;
    if !before.rows.is_empty() {
        return Ok(());
    }
    let properties = properties(client, version, menu, report, calls, serial_properties).await?;
    if properties.is_empty() {
        return Ok(());
    }
    match call(
        client,
        &entry.command,
        &[
            ("number", Some(ABSENT_ID)),
            ("value-name", Some("__audit_absent_property__")),
        ],
        calls,
    )
    .await
    {
        Err(error) if expected_rejection(&error) => {}
        Err(error) => return Err(error),
        Ok(_) => return Err(mismatch(&entry.command, "unknown getter property was not rejected")),
    }
    for property in &properties {
        let raw = call(
            client,
            &entry.command,
            &[("number", Some(ABSENT_ID)), ("value-name", Some(property))],
            calls,
        )
        .await
        .map_err(|error| property_failure(property, error))?;
        if !expected_completion(&entry.command, property, &raw) {
            return Err(mismatch(
                &entry.command,
                &format!("absent-row getter for `{property}` returned data from an empty collection"),
            ));
        }
    }
    let after = call(client, &print, &[], calls).await?;
    if !after.rows.is_empty() {
        return Err(mismatch(
            &entry.command,
            "getter control changed the empty owned collection",
        ));
    }
    entry.assertions += 4 + properties.len();
    entry.readable_properties.extend(properties);
    entry.exercise = CommandExercise::Read { rows: 0 };
    Ok(())
}

/// Syntax explains field meanings; completions expose alternatives omitted by abbreviated grammar.
async fn properties(
    client: &Client,
    version: &str,
    menu: &str,
    report: &mut SchemaAuditReport,
    calls: &mut usize,
    serial_properties: Option<&LocalPropertyGrammar>,
) -> CoreResult<BTreeSet<String>, CommandFailure> {
    if version.starts_with("6.") {
        match serial_properties {
            Some(LocalPropertyGrammar::Fields(fields)) => Ok(fields.clone()),
            Some(LocalPropertyGrammar::Failed(message)) => Err(CommandFailure {
                command: format!("{menu}/get"),
                kind: CommandFailureKind::Decoding,
                message: format!("local getter property grammar: {message}"),
            }),
            None => Err(mismatch(
                &format!("{menu}/get"),
                "local getter property grammar missing",
            )),
        }
    } else {
        let path = format!("{},get,value-name", menu.trim_start_matches('/').replace('/', ","));
        let raw = call(
            client,
            "/console/inspect",
            &[("request", Some("syntax")), ("path", Some(&path))],
            calls,
        )
        .await?;
        let syntax = record::<ConsoleSyntax>(report, version, "/console/inspect", &raw.rows)
            .map_err(|_| mismatch("/console/inspect", "getter grammar did not strictly decode"))?;
        let raw = call(
            client,
            "/console/inspect",
            &[("request", Some("completion")), ("path", Some(&path))],
            calls,
        )
        .await?;
        let completions = record::<ConsoleCompletion>(report, version, "/console/inspect", &raw.rows)
            .map_err(|_| mismatch("/console/inspect", "getter completions did not strictly decode"))?;
        let mut fields = advertised_properties(&syntax);
        fields.extend(completion_properties(&completions));
        Ok(fields)
    }
}

/// Include the failing public property name while retaining the original error category.
fn property_failure(property: &str, mut error: CommandFailure) -> CommandFailure {
    error.message = format!("getter `{property}`: {}", error.message);
    error
}

/// Only literal alternatives from a correctly shaped local definition or explanation are usable.
fn advertised_properties(syntax: &[ConsoleSyntax]) -> BTreeSet<String> {
    if !syntax.iter().any(|entry| {
        entry.kind.as_deref() == Some("syntax")
            && entry.symbol_type.as_deref() == Some("definition")
            && entry.nested == Some(0)
            && entry.nonorm == Some(false)
            && entry.symbol.as_deref() == Some("ValueName")
    }) {
        return BTreeSet::new();
    }
    let mut fields = BTreeSet::new();
    for entry in syntax {
        if entry.kind.as_deref() != Some("syntax") || entry.nonorm != Some(false) {
            continue;
        }
        if entry.symbol_type.as_deref() == Some("definition") && entry.nested == Some(1) {
            fields.extend(
                entry
                    .text
                    .as_deref()
                    .unwrap_or_default()
                    .split('|')
                    .map(str::trim)
                    .filter(|field| literal_property(field))
                    .map(str::to_owned),
            );
        } else if entry.symbol_type.as_deref() == Some("explanation") && entry.nested == Some(2) {
            fields.extend(
                entry
                    .symbol
                    .as_deref()
                    .filter(|field| literal_property(field))
                    .map(str::to_owned),
            );
        }
    }
    fields
}

/// Only displayed literal alternatives at this argument's exact replacement offset are fields.
fn completion_properties(completions: &[ConsoleCompletion]) -> BTreeSet<String> {
    completions
        .iter()
        .filter(|entry| {
            entry.kind.as_deref() == Some("completion")
                && entry.style.as_deref() == Some("none")
                && entry.show == Some(true)
                && entry.offset == Some(0)
                && entry.preference.is_some_and(|rank| rank >= 0)
        })
        .filter_map(|entry| {
            entry
                .completion
                .as_deref()
                .filter(|field| literal_property(field))
                .map(str::to_owned)
        })
        .collect()
}

/// Reject ellipses, placeholders, argument expressions, and incomplete help tokens.
fn literal_property(value: &str) -> bool {
    value.bytes().next().is_some_and(|byte| byte.is_ascii_alphabetic())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'/'))
}

/// Recognize an empty scalar without dropping explicit empty completion attributes.
fn empty_completion(raw: &RawCallResult) -> bool {
    raw.rows.is_empty() && raw.completion.get("ret").is_none_or(String::is_empty)
}

/// These captured getters expose the disabled property's false default even without a row.
/// Restrict this contract to the observed menus and property; other populated results fail.
fn expected_completion(command: &str, property: &str, raw: &RawCallResult) -> bool {
    if empty_completion(raw) {
        return true;
    }
    property == "disabled"
        && matches!(
            command,
            "/interface/wifi/network/radio/get"
                | "/certificate/scep-server/get"
                | "/ip/cloud/back-to-home-file/get"
                | "/ip/cloud/back-to-home-user/get"
                | "/ip/media/get"
                | "/routing/igmp-proxy/mfc/get"
                | "/caps-man/actual-interface-configuration/get"
                | "/caps-man/interface/get"
                | "/interface/bridge/port-controller/port/get"
                | "/interface/dot1x/client/get"
                | "/interface/vpls/bgp-vpls/get"
                | "/interface/vpls/cisco-bgp-vpls/get"
                | "/interface/wireless/get"
                | "/interface/wireless/access-list/get"
                | "/interface/wireless/channels/get"
                | "/interface/wireless/connect-list/get"
                | "/interface/wireless/nstreme-dual/get"
                | "/interface/wireless/wds/get"
                | "/routing/ospf/virtual-link/get"
                | "/system/ups/get"
                | "/tool/sigwatch/get"
                | "/tool/traffic-generator/port/get"
                | "/tool/traffic-generator/stream/get"
                | "/dude/ros/address/get"
                | "/dude/ros/arp/get"
                | "/dude/ros/interface/get"
                | "/dude/ros/lease/get"
                | "/dude/ros/queue/get"
                | "/dude/ros/route/get"
        )
        && raw.rows.is_empty()
        && raw.completion.get("ret").is_some_and(|value| value == "false")
}

#[cfg(test)]
mod tests {
    use core::num::NonZeroUsize;
    use std::path::PathBuf;

    use mikrotik_common::row::Row;
    use mikrotik_qemu_runner::ROUTEROS_VERSIONS;
    use mikrotik_qemu_runner::ScenarioConfig;
    use serde::Deserialize;

    use super::super::audit_empty_get_schema;
    use super::*;
    use crate::schema_audit::inventory::CommandInventory;
    use crate::schema_audit::inventory::CommandOrigin;
    use crate::schema_audit::inventory::DiscoveryStatus;
    use crate::schema_audit::inventory::empty_coverage;

    #[test]
    fn getter_failure_retains_command_and_category_with_property_context() {
        let error = property_failure(
            "value",
            CommandFailure {
                command: "/dude/ros/health/get".into(),
                kind: CommandFailureKind::Trap,
                message: "ambiguous property".into(),
            },
        );
        assert_eq!(error.command, "/dude/ros/health/get");
        assert_eq!(error.kind, CommandFailureKind::Trap);
        assert_eq!(error.message, "getter `value`: ambiguous property");
    }

    #[test]
    fn captured_scep_disabled_default_is_not_general_populated_scalar_permission() {
        let capture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../tests/fixtures/chr-v7-scep-absent-disabled-contract.json"
        ))
        .unwrap();
        assert_eq!(capture["version"], "7.24.5");
        let raw = RawCallResult {
            rows: serde_json::from_value(capture["rows"].clone()).unwrap(),
            completion: serde_json::from_value(capture["completion"].clone()).unwrap(),
        };
        assert!(expected_completion(
            capture["command"].as_str().unwrap(),
            capture["property"].as_str().unwrap(),
            &raw
        ));
        assert!(!expected_completion("/certificate/scep-server/get", "ca-cert", &raw));
    }

    #[test]
    fn complete_v7_metadata_includes_fields_omitted_by_abbreviated_syntax() {
        let captures: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../mikrotik-types/tests/fixtures/chr-console-completion.json"
        ))
        .unwrap();
        for capture in captures
            .as_array()
            .unwrap()
            .iter()
            .filter(|capture| capture["request"] == "completion")
        {
            let rows: Vec<ConsoleCompletion> = capture["rows"]
                .as_array()
                .unwrap()
                .iter()
                .map(|row| mikrotik_types::deserialize(&serde_json::from_value(row.clone()).unwrap()).unwrap())
                .collect();
            let fields = completion_properties(&rows);
            match capture["path"].as_str().unwrap() {
                "console,inspect" => assert!(fields.is_empty()),
                "certificate,scep-server,get,value-name" => {
                    assert_eq!(fields.len(), 7);
                    assert!(fields.contains("request-lifetime"));
                }
                "interface,wifi,network,radio,get,value-name" => {
                    assert_eq!(fields.len(), 24);
                    assert!(fields.contains("security.authentication-types"));
                }
                "mpls,forwarding-table,get,value-name" => {
                    assert_eq!(fields.len(), 12);
                    assert!(fields.contains("vrf"));
                }
                path => panic!("unexpected captured metadata path {path}"),
            }
            assert!(!fields.contains("<value>"));
            assert!(!fields.contains("*"));
            assert!(!fields.contains("["));
        }
    }

    #[test]
    fn captured_v6_disabled_defaults_are_exact_scalar_contracts() {
        #[derive(Deserialize)]
        struct Capture {
            version: String,
            command: String,
            property: String,
            rows: Vec<Row>,
            completion: Row,
        }
        let captures: Vec<Capture> = serde_json::from_str(include_str!(
            "../../../tests/fixtures/chr-v6-absent-disabled-contracts.json"
        ))
        .unwrap();
        assert_eq!(captures.len(), 23);
        for capture in captures {
            assert_eq!(capture.version, "6.49.22");
            assert_eq!(capture.property, "disabled");
            let mut raw = RawCallResult {
                rows: capture.rows,
                completion: capture.completion,
            };
            assert!(expected_completion(&capture.command, &capture.property, &raw));
            assert!(!expected_completion(&capture.command, "other-property", &raw));
            raw.completion.insert("ret".into(), "true".into());
            assert!(!expected_completion(&capture.command, &capture.property, &raw));
            raw.completion.insert("ret".into(), "false".into());
            raw.rows.push(Row::new());
            assert!(!expected_completion(&capture.command, &capture.property, &raw));
        }
    }

    #[test]
    fn absent_row_default_is_restricted_to_captured_disabled_getters() {
        let mut raw = RawCallResult {
            rows: Vec::new(),
            completion: Row::new(),
        };
        raw.completion.insert("ret".into(), "false".into());
        assert!(expected_completion("/ip/media/get", "disabled", &raw));
        assert!(!expected_completion("/ip/media/get", "active", &raw));
        assert!(!expected_completion("/ip/pool/get", "disabled", &raw));
        raw.completion.insert("ret".into(), "true".into());
        assert!(!expected_completion("/ip/media/get", "disabled", &raw));
        raw.completion.insert("ret".into(), "false".into());
        raw.rows.push(Row::new());
        assert!(!expected_completion("/ip/media/get", "disabled", &raw));
    }

    #[test]
    fn abbreviated_metadata_supplies_only_explicit_literal_properties() {
        let root = ConsoleSyntax {
            kind: Some("syntax".into()),
            symbol_type: Some("definition".into()),
            nested: Some(0),
            nonorm: Some(false),
            symbol: Some("ValueName".into()),
            ..ConsoleSyntax::default()
        };
        let alternatives = ConsoleSyntax {
            kind: Some("syntax".into()),
            symbol_type: Some("definition".into()),
            nested: Some(1),
            nonorm: Some(false),
            text: Some("about | address | ... | <property>".into()),
            ..ConsoleSyntax::default()
        };
        let explanation = ConsoleSyntax {
            kind: Some("syntax".into()),
            symbol_type: Some("explanation".into()),
            nested: Some(2),
            nonorm: Some(false),
            symbol: Some("comment".into()),
            ..ConsoleSyntax::default()
        };
        assert_eq!(
            advertised_properties(&[root, alternatives.clone(), explanation]),
            BTreeSet::from(["about".into(), "address".into(), "comment".into()])
        );
        assert!(advertised_properties(&[alternatives]).is_empty());
        assert!(advertised_properties(&[]).is_empty());
    }

    #[test]
    fn populated_rows_and_completion_values_cannot_close_an_empty_read() {
        let mut raw = RawCallResult {
            rows: Vec::new(),
            completion: Row::new(),
        };
        assert!(empty_completion(&raw));
        raw.completion.insert("ret".into(), "unexpected".into());
        assert!(!empty_completion(&raw));
        raw.completion.insert("ret".into(), String::new());
        assert!(empty_completion(&raw));
        raw.rows.push(Row::from([(".id".into(), "*1".into())]));
        assert!(!empty_completion(&raw));
    }

    #[derive(Deserialize)]
    struct SavedContract {
        router_os_version: String,
        commands: BTreeSet<String>,
    }

    fn saved_contracts() -> Vec<SavedContract> {
        serde_json::from_str(include_str!("../../../tests/fixtures/chr-empty-get-contracts.json")).unwrap()
    }

    #[test]
    fn saved_empty_get_contracts_belong_to_catalog_releases_and_keep_populated_properties_separate() {
        let contracts = saved_contracts();
        let versions: BTreeSet<_> = contracts.iter().map(|contract| &contract.router_os_version).collect();
        assert_eq!(versions.len(), contracts.len());
        assert!(!contracts.is_empty());
        for contract in contracts {
            assert!(
                ROUTEROS_VERSIONS
                    .iter()
                    .any(|version| version.as_str() == contract.router_os_version)
            );
            assert!(!contract.commands.is_empty());
            assert!(
                contract
                    .commands
                    .iter()
                    .all(|command| command.starts_with('/') && command.ends_with("/get"))
            );
        }
    }

    /// Fresh empty tables and grammar must reproduce each saved release's complete positive contract.
    #[tokio::test]
    #[ignore = "Boots local CHRs for every saved empty-get release; run explicitly"]
    async fn saved_empty_get_contracts_repeat_on_every_recorded_release() {
        let template = ScenarioConfig::read(
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../mikrotik-qemu-runner/scenarios/menu-batch.toml"),
        )
        .unwrap();
        for expected in saved_contracts() {
            let version = ROUTEROS_VERSIONS
                .iter()
                .find(|version| version.as_str() == expected.router_os_version)
                .unwrap();
            let mut config = template.clone();
            config.devices[0].version = *version;
            let prior = SchemaAuditReport {
                inventories: vec![CommandInventory {
                    router: config.devices[0].name.clone(),
                    router_os_version: expected.router_os_version.clone(),
                    discovery: DiscoveryStatus::Unsupported,
                    discovery_failures: Vec::new(),
                    commands: expected
                        .commands
                        .iter()
                        .map(|command| {
                            let mut entry = empty_coverage(command.clone(), CommandOrigin::Fixture);
                            entry.arguments.extend(["number".into(), "value-name".into()]);
                            entry
                        })
                        .collect(),
                }],
                ..SchemaAuditReport::default()
            };
            let result = audit_empty_get_schema(&config, &prior, NonZeroUsize::new(4).unwrap())
                .await
                .unwrap();
            assert!(
                result.report.is_clean(),
                "{}: {}",
                expected.router_os_version,
                result.report.format_problems()
            );
            let actual: BTreeSet<_> = result
                .report
                .inventories
                .iter()
                .flat_map(|inventory| &inventory.commands)
                .map(|entry| {
                    assert!(
                        matches!(entry.exercise, CommandExercise::Read { rows: 0 }) && entry.assertions >= 4,
                        "{}: {}: {:?}",
                        expected.router_os_version,
                        entry.command,
                        entry.exercise
                    );
                    assert!(entry.returned_properties.is_empty() && entry.verified_properties.is_empty());
                    entry.command.clone()
                })
                .collect();
            assert_eq!(actual, expected.commands, "{}", expected.router_os_version);
        }
    }
}
