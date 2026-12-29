// SPDX-License-Identifier: MIT OR Apache-2.0

//! Stable positive evidence for versioned command regression checks.

use std::collections::BTreeMap;
use std::collections::BTreeSet;

use mikrotik_common::redaction::is_sensitive_key;
use serde::Deserialize;
use serde::Serialize;

use super::SchemaAuditReport;
use super::inventory::CommandExercise;

/// Format of the command evidence baseline.
const COMMAND_BASELINE_FORMAT: u32 = 4;

/// Command paths and getter properties previously exercised on each version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandEvidenceBaseline {
    /// Baseline format version.
    pub format: u32,
    /// Positive observations sorted by version and command.
    #[serde(with = "super::baseline")]
    pub entries: Vec<CommandEvidence>,
}

/// One version/command's positive evidence, without router response values.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct CommandEvidence {
    /// Exact `RouterOS` version.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub router_os_version: String,
    /// Exact binary API path.
    pub command: String,
    /// `get` properties that returned a scalar value.
    pub returned_properties: BTreeSet<String>,
    /// `get` properties whose scalar exactly matched the printed wire value.
    pub verified_properties: BTreeSet<String>,
    /// `set` arguments whose existing fixture value was accepted and read back.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub verified_arguments: BTreeSet<String>,
    /// Command execution forms that completed successfully.
    pub kinds: BTreeSet<CommandEvidenceKind>,
}

/// A borrowed absolute API command split into its menu and operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommandPath<'a> {
    /// Absolute menu path, empty for root commands.
    pub menu: &'a str,
    /// Last path segment, such as `print` or `set`.
    pub operation: &'a str,
}

impl CommandEvidence {
    /// Parse the recorded path without discarding malformed historical evidence.
    #[must_use]
    pub fn command_path(&self) -> Option<CommandPath<'_>> {
        let path = self.command.strip_prefix('/')?;
        if path.split('/').any(str::is_empty) || path.contains(char::is_whitespace) {
            return None;
        }
        let (menu, operation) = self.command.rsplit_once('/')?;
        Some(CommandPath { menu, operation })
    }
}

/// A positive command execution result whose presence can be checked later.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum CommandEvidenceKind {
    /// A finite read completed, including an empty successful response.
    FiniteRead,
    /// A configured scenario command completed.
    FixtureCall,
    /// A configured response assertion passed.
    FixtureAssertion,
    /// A bounded stream returned a sample.
    MonitorSample,
    /// A bounded mutation probe completed on a disposable fixture.
    MutationProbe,
    /// A follow-up read confirmed the probed mutation's expected state.
    MutationAssertion,
    /// An expected trap and its unchanged fixture state were both checked.
    RejectionAssertion,
    /// An accepted command completed with checked unchanged rows and scalar state.
    NoOpAssertion,
}

impl CommandEvidenceKind {
    /// Human-readable name used in missing-evidence diagnostics.
    const fn label(self) -> &'static str {
        match self {
            Self::FiniteRead => "finite read",
            Self::FixtureCall => "fixture call",
            Self::FixtureAssertion => "fixture assertion",
            Self::MonitorSample => "monitor sample",
            Self::MutationProbe => "mutation probe",
            Self::MutationAssertion => "mutation assertion",
            Self::RejectionAssertion => "checked rejection",
            Self::NoOpAssertion => "checked no-op",
        }
    }
}

/// Rows created by incidental traffic or a running script may vanish between
/// runs. Keep their observations in the report without making them invariants.
fn has_transient_row(command: &str) -> bool {
    matches!(
        command,
        "/ip/firewall/connection/get" | "/ipv6/firewall/connection/get" | "/system/script/job/get"
    )
}

/// Isolated v6 version guests have no live peer fixture for these monitors.
/// Keep incidental samples in the report without treating them as repeatable.
fn stable_monitor_sample(version: &str, command: &str) -> bool {
    if !version.starts_with("6.") {
        return true;
    }
    !matches!(
        command,
        "/interface/l2tp-server/monitor"
            | "/interface/ovpn-server/monitor"
            | "/interface/ppp-client/monitor"
            | "/interface/ppp-server/monitor"
            | "/interface/pppoe-server/monitor"
            | "/interface/pptp-server/monitor"
            | "/interface/sstp-server/monitor"
            | "/interface/vpls/monitor"
            | "/radius/monitor"
    )
}

/// A configured address-list timeout counts down between set and readback.
fn stable_verified_argument(command: &str, argument: &str) -> bool {
    !is_sensitive_key(argument) && !(command == "/ip/firewall/address-list/set" && argument == "timeout")
}

/// These two sniffer settings sometimes disappear from both `print` and `get`
/// on 6.49.21 despite the same configured fixture succeeding in other runs.
fn stable_get_property(version: &str, command: &str, property: &str) -> bool {
    if command == "/port/get" && property == "used-by" {
        // A serial port acquires or loses its user as local console sessions
        // come and go; the field disappeared on a repeat 6.49.21 CHR run.
        return false;
    }
    if command == "/system/resource/cpu/get" && matches!(property, "disk" | "irq" | "load") {
        // These counters can disappear from `get` while remaining visible in
        // `print`, even on the same CHR release and CPU model.
        return false;
    }
    !(version == "6.49.21"
        && command == "/tool/sniffer/get"
        && matches!(property, "filter-interface" | "filter-ip-protocol"))
}

/// Counters and neighbor reachability can happen to match a print snapshot
/// once, then change before the next getter. Compare stable fields exactly.
fn stable_verified_property(command: &str, property: &str) -> bool {
    match command {
        "/interface/get" => !matches!(property, "rx-byte" | "rx-packet" | "tx-byte" | "tx-packet"),
        "/system/history/get" => property != "policy",
        // The wall clock can advance between the separate print and get calls.
        "/system/clock/get" => !matches!(property, "date" | "time"),
        "/system/resource/cpu/get" => !matches!(property, "disk" | "irq" | "load"),
        "/system/resource/get" => !matches!(
            property,
            "cpu-load" | "free-hdd-space" | "free-memory" | "uptime" | "write-sect-since-reboot" | "write-sect-total"
        ),
        "/ip/dns/get" => property != "cache-used",
        "/routing/stats/process/get" => false,
        "/routing/isis/lsp/get" => property != "age",
        "/ip/firewall/connection/tracking/get" => !property.starts_with("total-"),
        // Neighbor reachability can change between the print and get calls.
        "/ipv6/neighbor/get" => property != "status",
        _ => true,
    }
}

impl SchemaAuditReport {
    /// Extract positive command evidence from every inventory in this report.
    #[must_use]
    pub fn command_evidence_baseline(&self) -> CommandEvidenceBaseline {
        let mut entries = BTreeMap::<(String, String), CommandEvidence>::new();
        for inventory in &self.inventories {
            for command in &inventory.commands {
                if has_transient_row(&command.command) {
                    continue;
                }
                let mut kinds = BTreeSet::new();
                if matches!(command.exercise, CommandExercise::Read { .. }) {
                    kinds.insert(CommandEvidenceKind::FiniteRead);
                }
                if command.bootstrap_calls > 0 {
                    kinds.insert(CommandEvidenceKind::FixtureCall);
                }
                if command.assertions > 0 {
                    kinds.insert(CommandEvidenceKind::FixtureAssertion);
                }
                if matches!(command.exercise, CommandExercise::CheckedRejection { assertions: 1.. }) {
                    kinds.insert(CommandEvidenceKind::RejectionAssertion);
                }
                if matches!(command.exercise, CommandExercise::CheckedNoOp { assertions: 1.. }) {
                    kinds.insert(CommandEvidenceKind::NoOpAssertion);
                }
                if matches!(command.exercise, CommandExercise::Sampled { .. })
                    && stable_monitor_sample(&inventory.router_os_version, &command.command)
                {
                    kinds.insert(CommandEvidenceKind::MonitorSample);
                }
                if let CommandExercise::ProbedMutation { assertions } = &command.exercise {
                    kinds.insert(CommandEvidenceKind::MutationProbe);
                    if *assertions > 0 {
                        kinds.insert(CommandEvidenceKind::MutationAssertion);
                    }
                }
                if command.returned_properties.is_empty()
                    && command.verified_properties.is_empty()
                    && command.verified_arguments.is_empty()
                    && kinds.is_empty()
                {
                    continue;
                }
                let key = (inventory.router_os_version.clone(), command.command.clone());
                let entry = entries.entry(key).or_insert_with(|| CommandEvidence {
                    router_os_version: inventory.router_os_version.clone(),
                    command: command.command.clone(),
                    returned_properties: BTreeSet::new(),
                    verified_properties: BTreeSet::new(),
                    verified_arguments: BTreeSet::new(),
                    kinds: BTreeSet::new(),
                });
                entry.returned_properties.extend(
                    command
                        .returned_properties
                        .iter()
                        .filter(|property| {
                            stable_get_property(&inventory.router_os_version, &command.command, property)
                        })
                        .cloned(),
                );
                entry.verified_properties.extend(
                    command
                        .verified_properties
                        .iter()
                        .filter(|property| {
                            stable_get_property(&inventory.router_os_version, &command.command, property)
                                && stable_verified_property(&command.command, property)
                        })
                        .cloned(),
                );
                entry.verified_arguments.extend(
                    command
                        .verified_arguments
                        .iter()
                        .filter(|argument| stable_verified_argument(&command.command, argument))
                        .cloned(),
                );
                entry.kinds.extend(kinds);
            }
        }
        CommandEvidenceBaseline {
            format: COMMAND_BASELINE_FORMAT,
            entries: entries.into_values().collect(),
        }
    }
}

impl CommandEvidenceBaseline {
    /// Add prior positive evidence when refreshing a baseline from a run that
    /// may have lost transient configured rows. A refresh must never erase a
    /// regression requirement merely because the current guest missed it.
    /// Returns false when the baseline formats differ.
    #[must_use]
    pub fn retain_prior(&mut self, prior: &Self) -> bool {
        if self.format != prior.format {
            return false;
        }
        let mut merged = self
            .entries
            .drain(..)
            .map(|entry| ((entry.router_os_version.clone(), entry.command.clone()), entry))
            .collect::<BTreeMap<_, _>>();
        for old in &prior.entries {
            if has_transient_row(&old.command) {
                continue;
            }
            let has_stable_argument = old
                .verified_arguments
                .iter()
                .any(|argument| stable_verified_argument(&old.command, argument));
            let has_stable_kind = old.kinds.iter().any(|kind| {
                *kind != CommandEvidenceKind::MonitorSample
                    || stable_monitor_sample(&old.router_os_version, &old.command)
            });
            if old.returned_properties.is_empty()
                && old.verified_properties.is_empty()
                && !has_stable_argument
                && !has_stable_kind
            {
                continue;
            }
            let key = (old.router_os_version.clone(), old.command.clone());
            let entry = merged.entry(key).or_insert_with(|| CommandEvidence {
                router_os_version: old.router_os_version.clone(),
                command: old.command.clone(),
                returned_properties: BTreeSet::new(),
                verified_properties: BTreeSet::new(),
                verified_arguments: BTreeSet::new(),
                kinds: BTreeSet::new(),
            });
            entry
                .returned_properties
                .extend(old.returned_properties.iter().cloned());
            entry
                .verified_properties
                .extend(old.verified_properties.iter().cloned());
            entry.verified_arguments.extend(
                old.verified_arguments
                    .iter()
                    .filter(|argument| stable_verified_argument(&old.command, argument))
                    .cloned(),
            );
            entry.kinds.extend(old.kinds.iter().copied().filter(|kind| {
                *kind != CommandEvidenceKind::MonitorSample
                    || stable_monitor_sample(&old.router_os_version, &old.command)
            }));
        }
        self.entries = merged.into_values().collect();
        true
    }

    /// Report positive evidence missing from a rerun of the versions it contains.
    #[must_use]
    pub fn missing_from(&self, actual: &Self) -> Vec<String> {
        if self.format != actual.format {
            return vec![format!("command baseline format {} != {}", self.format, actual.format)];
        }
        let versions = actual
            .entries
            .iter()
            .map(|entry| entry.router_os_version.as_str())
            .collect::<BTreeSet<_>>();
        let by_key = actual
            .entries
            .iter()
            .map(|entry| ((entry.router_os_version.as_str(), entry.command.as_str()), entry))
            .collect::<BTreeMap<_, _>>();
        let mut missing = Vec::new();
        for expected in &self.entries {
            if has_transient_row(&expected.command) {
                continue;
            }
            if !versions.contains(expected.router_os_version.as_str()) {
                continue;
            }
            let key = (expected.router_os_version.as_str(), expected.command.as_str());
            let current = by_key.get(&key);
            for property in &expected.returned_properties {
                if !stable_get_property(&expected.router_os_version, &expected.command, property) {
                    continue;
                }
                if !current.is_some_and(|entry| entry.returned_properties.contains(property)) {
                    missing.push(format!(
                        "RouterOS {} | {} | get {property}",
                        expected.router_os_version, expected.command
                    ));
                }
            }
            for property in &expected.verified_properties {
                if !stable_get_property(&expected.router_os_version, &expected.command, property) {
                    continue;
                }
                if !stable_verified_property(&expected.command, property) {
                    continue;
                }
                if !current.is_some_and(|entry| entry.verified_properties.contains(property)) {
                    missing.push(format!(
                        "RouterOS {} | {} | verified get {property}",
                        expected.router_os_version, expected.command
                    ));
                }
            }
            for argument in &expected.verified_arguments {
                if !stable_verified_argument(&expected.command, argument) {
                    continue;
                }
                if !current.is_some_and(|entry| entry.verified_arguments.contains(argument)) {
                    missing.push(format!(
                        "RouterOS {} | {} | verified set {argument}",
                        expected.router_os_version, expected.command
                    ));
                }
            }
            for kind in &expected.kinds {
                if *kind == CommandEvidenceKind::MonitorSample
                    && !stable_monitor_sample(&expected.router_os_version, &expected.command)
                {
                    continue;
                }
                let observed_directly = current.is_some_and(|entry| entry.kinds.contains(kind));
                // A scenario mutation followed by an asserted print is stronger
                // evidence than the older generic no-op mutation probe. Keep
                // accepting that evidence when a fixture replaces the probe.
                let fixture_mutation =
                    current.is_some_and(|entry| entry.kinds.contains(&CommandEvidenceKind::FixtureCall));
                let fixture_readback = expected.command_path().is_some_and(|path| {
                    let print = format!("{}/print", path.menu);
                    by_key
                        .get(&(expected.router_os_version.as_str(), print.as_str()))
                        .is_some_and(|entry| entry.kinds.contains(&CommandEvidenceKind::FixtureAssertion))
                });
                let observed_by_fixture = match kind {
                    CommandEvidenceKind::MutationProbe => fixture_mutation,
                    CommandEvidenceKind::MutationAssertion => fixture_mutation && fixture_readback,
                    _ => false,
                };
                if !observed_directly && !observed_by_fixture {
                    missing.push(format!(
                        "RouterOS {} | {} | {}",
                        expected.router_os_version,
                        expected.command,
                        kind.label()
                    ));
                }
            }
        }
        missing
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema_audit::inventory::CommandInventory;
    use crate::schema_audit::inventory::CommandOrigin;
    use crate::schema_audit::inventory::DiscoveryStatus;
    use crate::schema_audit::inventory::empty_coverage;

    #[test]
    fn command_paths_preserve_root_commands_and_reject_empty_segments() {
        let mut entry = CommandEvidence {
            router_os_version: "7.24.8".into(),
            command: "/ip/address/print".into(),
            returned_properties: BTreeSet::new(),
            verified_properties: BTreeSet::new(),
            verified_arguments: BTreeSet::new(),
            kinds: BTreeSet::new(),
        };
        assert_eq!(
            entry.command_path(),
            Some(CommandPath {
                menu: "/ip/address",
                operation: "print"
            })
        );
        entry.command = "/login".into();
        assert_eq!(entry.command_path().unwrap().menu, "");
        for invalid in ["print", "/ip//print", "/ip/", "/ip/address print"] {
            entry.command = invalid.into();
            assert!(entry.command_path().is_none());
        }
    }

    #[test]
    fn only_observed_conditional_sniffer_properties_are_exempt() {
        let mut expected = CommandEvidenceBaseline {
            format: COMMAND_BASELINE_FORMAT,
            entries: vec![CommandEvidence {
                router_os_version: "6.49.21".to_owned(),
                command: "/tool/sniffer/get".to_owned(),
                returned_properties: BTreeSet::from(["filter-interface".to_owned()]),
                verified_properties: BTreeSet::from(["filter-ip-protocol".to_owned()]),
                verified_arguments: BTreeSet::new(),
                kinds: BTreeSet::new(),
            }],
        };
        let mut actual = expected.clone();
        actual.entries[0].returned_properties.clear();
        actual.entries[0].verified_properties.clear();
        assert!(expected.missing_from(&actual).is_empty());
        expected.entries[0].router_os_version = "6.49.20".to_owned();
        actual.entries[0].router_os_version = "6.49.20".to_owned();
        assert_eq!(expected.missing_from(&actual).len(), 2);
    }

    #[test]
    fn changing_neighbor_status_keeps_scalar_evidence_without_flaky_exact_match() {
        let expected = CommandEvidenceBaseline {
            format: COMMAND_BASELINE_FORMAT,
            entries: vec![CommandEvidence {
                router_os_version: "7.20.7".to_owned(),
                command: "/ipv6/neighbor/get".to_owned(),
                returned_properties: BTreeSet::from(["status".to_owned()]),
                verified_properties: BTreeSet::from(["status".to_owned()]),
                verified_arguments: BTreeSet::new(),
                kinds: BTreeSet::from([CommandEvidenceKind::FiniteRead]),
            }],
        };
        let mut actual = expected.clone();
        actual.entries[0].verified_properties.clear();
        assert!(expected.missing_from(&actual).is_empty());
        actual.entries[0].returned_properties.clear();
        assert_eq!(
            expected.missing_from(&actual),
            vec!["RouterOS 7.20.7 | /ipv6/neighbor/get | get status"]
        );
    }

    #[test]
    fn baseline_requires_existing_read_fixture_scalar_and_stream_evidence_without_values() {
        let mut command = empty_coverage("/system/identity/get".to_owned(), CommandOrigin::Discovered);
        command.returned_properties.insert("name".to_owned());
        command.verified_properties.insert("name".to_owned());
        command.exercise = CommandExercise::Read { rows: 1 };
        let report = SchemaAuditReport {
            inventories: vec![CommandInventory {
                router: "fixture".to_owned(),
                router_os_version: "7.23.1".to_owned(),
                discovery: DiscoveryStatus::Complete,
                discovery_failures: Vec::new(),
                commands: vec![command],
            }],
            ..SchemaAuditReport::default()
        };
        let expected = report.command_evidence_baseline();
        assert!(expected.missing_from(&expected).is_empty());
        assert!(!serde_json::to_string(&expected).unwrap().contains("private-value"));
        let mut actual = expected.clone();
        actual.entries[0].verified_properties.clear();
        assert_eq!(
            expected.missing_from(&actual),
            vec!["RouterOS 7.23.1 | /system/identity/get | verified get name"]
        );
        let mut actual = expected.clone();
        actual.entries[0].returned_properties.clear();
        assert_eq!(
            expected.missing_from(&actual),
            vec!["RouterOS 7.23.1 | /system/identity/get | get name"]
        );
        actual.entries[0].kinds.remove(&CommandEvidenceKind::FiniteRead);
        assert_eq!(
            expected.missing_from(&actual),
            vec![
                "RouterOS 7.23.1 | /system/identity/get | get name",
                "RouterOS 7.23.1 | /system/identity/get | finite read"
            ]
        );
        assert!(
            expected
                .missing_from(&CommandEvidenceBaseline {
                    entries: Vec::new(),
                    ..actual
                })
                .is_empty()
        );
        let monitor = CommandEvidence {
            router_os_version: "7.23.1".to_owned(),
            command: "/system/resource/monitor".to_owned(),
            returned_properties: BTreeSet::new(),
            verified_properties: BTreeSet::new(),
            verified_arguments: BTreeSet::new(),
            kinds: BTreeSet::from([CommandEvidenceKind::MonitorSample]),
        };
        let mut expected = expected;
        expected.entries.push(monitor);
        let mut actual = expected.clone();
        actual.entries[1].kinds.remove(&CommandEvidenceKind::MonitorSample);
        assert_eq!(
            expected.missing_from(&actual),
            vec!["RouterOS 7.23.1 | /system/resource/monitor | monitor sample"]
        );
        expected.entries[0].kinds.insert(CommandEvidenceKind::FixtureCall);
        expected.entries[0].kinds.insert(CommandEvidenceKind::FixtureAssertion);
        let mut actual = expected.clone();
        actual.entries[0].kinds.remove(&CommandEvidenceKind::FixtureCall);
        actual.entries[0].kinds.remove(&CommandEvidenceKind::FixtureAssertion);
        assert_eq!(
            expected.missing_from(&actual),
            vec![
                "RouterOS 7.23.1 | /system/identity/get | fixture call",
                "RouterOS 7.23.1 | /system/identity/get | fixture assertion"
            ]
        );

        let mut transient = report;
        transient.inventories[0].commands[0].command = "/ip/firewall/connection/get".to_owned();
        assert!(transient.command_evidence_baseline().entries.is_empty());
        transient.inventories[0].commands[0].command = "/ipv6/firewall/connection/get".to_owned();
        assert!(transient.command_evidence_baseline().entries.is_empty());

        let entry = &mut transient.inventories[0].commands[0];
        entry.command = "/system/resource/get".to_owned();
        entry.returned_properties = BTreeSet::from(["uptime".to_owned(), "version".to_owned()]);
        entry.verified_properties = entry.returned_properties.clone();
        let returned = entry.returned_properties.clone();
        let evidence = transient.command_evidence_baseline();
        assert_eq!(evidence.entries[0].returned_properties, returned);
        assert_eq!(
            evidence.entries[0].verified_properties,
            BTreeSet::from(["version".to_owned()])
        );
    }

    #[test]
    fn cpu_getter_requires_only_stable_exact_matches() {
        for property in ["disk", "irq", "load"] {
            assert!(!stable_get_property("6.49.13", "/system/resource/cpu/get", property));
            assert!(!stable_verified_property("/system/resource/cpu/get", property));
        }
        assert!(stable_get_property("6.49.13", "/system/resource/cpu/get", "cpu"));
        assert!(stable_verified_property("/system/resource/cpu/get", "cpu"));
    }

    #[test]
    fn serial_port_user_is_not_repeatable_getter_evidence() {
        assert!(!stable_get_property("6.49.21", "/port/get", "used-by"));
        assert!(stable_get_property("6.49.21", "/port/get", "name"));
    }

    #[test]
    fn isis_lsp_age_is_not_a_repeatable_exact_getter_match() {
        assert!(!stable_verified_property("/routing/isis/lsp/get", "age"));
        assert!(stable_verified_property("/routing/isis/lsp/get", "lsp-id"));
        assert!(!stable_verified_property("/system/clock/get", "time"));
        assert!(!stable_verified_property("/system/clock/get", "date"));
        assert!(stable_verified_property("/system/clock/get", "time-zone-name"));
    }

    #[test]
    fn a_checked_no_op_has_separate_evidence_and_zero_assertions_do_not_count() {
        let mut command = empty_coverage("/system/script/environment/comment".into(), CommandOrigin::Fixture);
        command.exercise = CommandExercise::CheckedNoOp { assertions: 0 };
        let mut report = SchemaAuditReport {
            inventories: vec![CommandInventory {
                router: "owned".into(),
                router_os_version: "7.24.5".into(),
                discovery: DiscoveryStatus::Complete,
                discovery_failures: Vec::new(),
                commands: vec![command],
            }],
            ..SchemaAuditReport::default()
        };
        assert!(report.command_evidence_baseline().entries.is_empty());
        report.inventories[0].commands[0].exercise = CommandExercise::CheckedNoOp { assertions: 5 };
        let baseline = report.command_evidence_baseline();
        assert_eq!(baseline.entries.len(), 1);
        assert!(baseline.entries[0].kinds.contains(&CommandEvidenceKind::NoOpAssertion));
        assert!(
            !baseline.entries[0]
                .kinds
                .contains(&CommandEvidenceKind::MutationAssertion)
        );
        assert!(!baseline.entries[0].kinds.contains(&CommandEvidenceKind::MutationProbe));
    }

    #[test]
    fn mutation_probe_and_postcondition_are_separate_baseline_evidence() {
        let mut command = empty_coverage("/interface/bridge/filter/comment".to_owned(), CommandOrigin::Discovered);
        command.exercise = CommandExercise::ProbedMutation { assertions: 1 };
        let report = SchemaAuditReport {
            inventories: vec![CommandInventory {
                router: "fixture".to_owned(),
                router_os_version: "7.24.5".to_owned(),
                discovery: DiscoveryStatus::Complete,
                discovery_failures: Vec::new(),
                commands: vec![command],
            }],
            ..SchemaAuditReport::default()
        };
        let expected = report.command_evidence_baseline();
        let evidence = &expected.entries[0].kinds;
        assert!(evidence.contains(&CommandEvidenceKind::MutationProbe));
        assert!(evidence.contains(&CommandEvidenceKind::MutationAssertion));
        let mut actual = expected.clone();
        actual.entries[0].kinds.remove(&CommandEvidenceKind::MutationAssertion);
        assert_eq!(
            expected.missing_from(&actual),
            vec!["RouterOS 7.24.5 | /interface/bridge/filter/comment | mutation assertion"]
        );
    }

    #[test]
    fn verified_set_argument_is_checked_without_retaining_its_value() {
        let mut command = empty_coverage("/interface/bridge/set".to_owned(), CommandOrigin::Discovered);
        command.verified_arguments.insert("comment".to_owned());
        let report = SchemaAuditReport {
            inventories: vec![CommandInventory {
                router: "fixture".to_owned(),
                router_os_version: "6.49.22".to_owned(),
                discovery: DiscoveryStatus::Complete,
                discovery_failures: Vec::new(),
                commands: vec![command],
            }],
            ..SchemaAuditReport::default()
        };
        let expected = report.command_evidence_baseline();
        let mut actual = expected.clone();
        actual.entries[0].verified_arguments.clear();
        assert_eq!(
            expected.missing_from(&actual),
            vec!["RouterOS 6.49.22 | /interface/bridge/set | verified set comment"]
        );
        assert!(!serde_json::to_string(&expected).unwrap().contains("fixture-value"));
    }

    #[test]
    fn secret_arguments_are_not_kept_as_mutation_evidence() {
        let mut command = empty_coverage("/caps-man/security/set".to_owned(), CommandOrigin::Discovered);
        command.verified_arguments = BTreeSet::from(["comment".to_owned(), "passphrase".to_owned()]);
        let report = SchemaAuditReport {
            inventories: vec![CommandInventory {
                router: "fixture".to_owned(),
                router_os_version: "6.49.22".to_owned(),
                discovery: DiscoveryStatus::Complete,
                discovery_failures: Vec::new(),
                commands: vec![command],
            }],
            ..SchemaAuditReport::default()
        };
        let evidence = report.command_evidence_baseline();
        assert_eq!(
            evidence.entries[0].verified_arguments,
            BTreeSet::from(["comment".to_owned()])
        );

        let mut refreshed = CommandEvidenceBaseline {
            format: COMMAND_BASELINE_FORMAT,
            entries: Vec::new(),
        };
        assert!(refreshed.retain_prior(&CommandEvidenceBaseline {
            format: COMMAND_BASELINE_FORMAT,
            entries: vec![CommandEvidence {
                verified_arguments: BTreeSet::from(["passphrase".to_owned()]),
                ..evidence.entries[0].clone()
            }],
        }));
        assert!(refreshed.entries.is_empty());
        assert!(refreshed.missing_from(&evidence).is_empty());
    }

    #[test]
    fn conditional_peer_and_countdown_evidence_does_not_regress_a_saved_baseline() {
        let entry = |command: &str| CommandEvidence {
            router_os_version: "6.49.22".to_owned(),
            command: command.to_owned(),
            returned_properties: BTreeSet::new(),
            verified_properties: BTreeSet::new(),
            verified_arguments: BTreeSet::new(),
            kinds: BTreeSet::new(),
        };
        let mut peer = entry("/interface/ovpn-server/monitor");
        peer.kinds.insert(CommandEvidenceKind::MonitorSample);
        let mut countdown = entry("/ip/firewall/address-list/set");
        countdown.verified_arguments.insert("timeout".to_owned());
        let mut counters = entry("/interface/get");
        counters.verified_properties.insert("rx-byte".to_owned());
        let mut history = entry("/system/history/get");
        history.verified_properties.insert("policy".to_owned());
        let mut stable = entry("/interface/bridge/set");
        stable.verified_arguments.insert("comment".to_owned());
        let expected = CommandEvidenceBaseline {
            format: COMMAND_BASELINE_FORMAT,
            entries: vec![peer, countdown, counters, history, stable],
        };
        let mut actual = expected.clone();
        for entry in &mut actual.entries {
            entry.kinds.clear();
            entry.verified_arguments.clear();
            entry.verified_properties.clear();
        }
        assert_eq!(
            expected.missing_from(&actual),
            vec!["RouterOS 6.49.22 | /interface/bridge/set | verified set comment"]
        );
        assert!(actual.retain_prior(&expected));
        let by_command = |command| actual.entries.iter().find(|entry| entry.command == command).unwrap();
        assert!(by_command("/interface/ovpn-server/monitor").kinds.is_empty());
        assert!(!stable_monitor_sample("6.49.22", "/radius/monitor"));
        assert!(stable_monitor_sample("7.24.5", "/radius/monitor"));
        assert!(
            by_command("/ip/firewall/address-list/set")
                .verified_arguments
                .is_empty()
        );
        assert!(
            by_command("/interface/bridge/set")
                .verified_arguments
                .contains("comment")
        );
        let mut refreshed = CommandEvidenceBaseline {
            format: COMMAND_BASELINE_FORMAT,
            entries: Vec::new(),
        };
        assert!(refreshed.retain_prior(&expected));
        assert!(
            !refreshed
                .entries
                .iter()
                .any(|entry| entry.command == "/interface/ovpn-server/monitor")
        );
        assert!(
            !refreshed
                .entries
                .iter()
                .any(|entry| entry.command == "/ip/firewall/address-list/set")
        );
    }

    #[test]
    fn fixture_mutation_with_same_menu_readback_preserves_probe_evidence() {
        let command = "/ip/firewall/filter/set".to_owned();
        let version = "6.49.22".to_owned();
        let entry = |command: String, kinds| CommandEvidence {
            router_os_version: version.clone(),
            command,
            returned_properties: BTreeSet::new(),
            verified_properties: BTreeSet::new(),
            verified_arguments: BTreeSet::new(),
            kinds,
        };
        let expected = CommandEvidenceBaseline {
            format: COMMAND_BASELINE_FORMAT,
            entries: vec![entry(
                command.clone(),
                BTreeSet::from([
                    CommandEvidenceKind::MutationProbe,
                    CommandEvidenceKind::MutationAssertion,
                ]),
            )],
        };
        let mut actual = CommandEvidenceBaseline {
            format: COMMAND_BASELINE_FORMAT,
            entries: vec![
                entry(command, BTreeSet::from([CommandEvidenceKind::FixtureCall])),
                entry(
                    "/ip/firewall/filter/print".to_owned(),
                    BTreeSet::from([CommandEvidenceKind::FixtureAssertion]),
                ),
            ],
        };
        assert!(expected.missing_from(&actual).is_empty());
        actual.entries[1].kinds.clear();
        assert_eq!(
            expected.missing_from(&actual),
            vec!["RouterOS 6.49.22 | /ip/firewall/filter/set | mutation assertion"]
        );
        actual.entries[0].kinds.clear();
        assert_eq!(expected.missing_from(&actual).len(), 2);
    }

    #[test]
    fn refresh_keeps_old_evidence_and_adds_new_evidence() {
        let evidence = |command: &str, kind| CommandEvidence {
            router_os_version: "7.24.5".to_owned(),
            command: command.to_owned(),
            returned_properties: BTreeSet::new(),
            verified_properties: BTreeSet::new(),
            verified_arguments: BTreeSet::new(),
            kinds: BTreeSet::from([kind]),
        };
        let prior = CommandEvidenceBaseline {
            format: COMMAND_BASELINE_FORMAT,
            entries: vec![
                evidence("/ip/route/enable", CommandEvidenceKind::FixtureCall),
                evidence("/radius/print", CommandEvidenceKind::FiniteRead),
                evidence("/ipv6/firewall/connection/get", CommandEvidenceKind::FiniteRead),
            ],
        };
        let mut current = CommandEvidenceBaseline {
            format: COMMAND_BASELINE_FORMAT,
            entries: vec![
                evidence("/ip/route/enable", CommandEvidenceKind::MutationAssertion),
                evidence("/ipv6/dhcp-relay/reset-counters", CommandEvidenceKind::MutationProbe),
            ],
        };
        assert!(current.retain_prior(&prior));
        assert_eq!(current.entries.len(), 3);
        let transient_only = CommandEvidenceBaseline {
            format: COMMAND_BASELINE_FORMAT,
            entries: vec![evidence(
                "/ipv6/firewall/connection/get",
                CommandEvidenceKind::FiniteRead,
            )],
        };
        assert!(transient_only.missing_from(&current).is_empty());
        assert!(current.missing_from(&prior).len() >= 2);
        let route = current
            .entries
            .iter()
            .find(|entry| entry.command == "/ip/route/enable")
            .unwrap();
        assert_eq!(
            route.kinds,
            BTreeSet::from([CommandEvidenceKind::FixtureCall, CommandEvidenceKind::MutationAssertion])
        );
        assert!(prior.missing_from(&current).is_empty());
    }
}
