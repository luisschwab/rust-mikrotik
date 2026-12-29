// SPDX-License-Identifier: MIT OR Apache-2.0

//! Classify fixture requirements and command results.

use core::result::Result as CoreResult;
use std::collections::BTreeSet;

use mikrotik_common::row::Row;

use super::CommandCoverage;
use super::CommandExercise;
use super::CommandFailure;
use super::CommandFailureKind;
use super::CommandOrigin;
use super::FixtureRequirement;

/// Explain why generic execution cannot establish useful evidence for a command.
pub(super) fn fixture_requirement(command: &str) -> FixtureRequirement {
    // CHR can still answer metadata-style reads for menus backed by absent
    // peripherals. Probe those commands, while keeping their row-dependent
    // getters and hardware actions outside the software completion gate.
    if command.ends_with("/find") || command.ends_with("/export") || command.ends_with("/print") {
        return FixtureRequirement::Arguments;
    }
    if command == "/interface/wireless/align/monitor"
        || command == "/system/health/settings/detect-fans"
        || (command.starts_with("/interface/lte/")
            && !command.starts_with("/interface/lte/apn/")
            && !command.starts_with("/interface/lte/settings/"))
        || (command.starts_with("/interface/wifi/radio/") && !command.starts_with("/interface/wifi/radio/settings/"))
        || (command.starts_with("/interface/wireless/align/") && command != "/interface/wireless/align/get")
        || [
            "/interface/ethernet/switch/",
            "/interface/wifi/registration-table/",
            "/interface/wireless/registration-table/",
            "/system/routerboard/mode-button/",
            "/system/routerboard/reset-button/",
            "/system/routerboard/wps-button/",
            "/system/routerboard/bios/",
            "/system/routerboard/usb/",
        ]
        .into_iter()
        .any(|prefix| command.starts_with(prefix))
        || (command.starts_with("/system/leds/") && !command.starts_with("/system/leds/settings/"))
    {
        // These menus require physical devices absent from portable CHR guests.
        return FixtureRequirement::Hardware;
    }
    let leaf = command.rsplit('/').next().unwrap_or(command);
    match leaf {
        "reboot"
        | "shutdown"
        | "reset-configuration"
        | "format"
        | "format-drive"
        | "install"
        | "upgrade"
        | "downgrade" => FixtureRequirement::Lifecycle,
        "ping" | "traceroute" | "bandwidth-test" | "speed-test" | "fetch" | "scan" => FixtureRequirement::PeerOrTraffic,
        "monitor" | "listen" | "terminal" | "watch" => FixtureRequirement::InteractiveOrStreaming,
        "beep" | "blink" => FixtureRequirement::Hardware,
        "get" | "find" | "export" | "print" => FixtureRequirement::Arguments,
        _ => FixtureRequirement::Configuration,
    }
}

/// Retain names and counts, never raw field values, from one read probe.
pub(super) fn record_read(entry: &mut CommandCoverage, response: CoreResult<Vec<Row>, CommandFailure>) {
    entry.observed_fields.clear();
    match response {
        Ok(rows) => {
            entry.observed_fields = rows.iter().flat_map(|row| row.keys().cloned()).collect();
            entry.exercise = CommandExercise::Read { rows: rows.len() };
        }
        Err(failure) => {
            entry.exercise = if (entry.origin == CommandOrigin::Candidate
                && failure.kind == CommandFailureKind::Unsupported)
                || (entry.command.ends_with("/recursive-print")
                    && failure.kind == CommandFailureKind::Unsupported
                    && failure
                        .message
                        .contains("no such command or directory (recursive-print)"))
                || (entry.command.starts_with("/system/backup/cloud/")
                    && failure.message.contains("Cloud services not supported on CHR"))
                || (matches!(
                    entry.command.as_str(),
                    "/system/routerboard/mode-button/print"
                        | "/system/routerboard/reset-button/print"
                        | "/system/routerboard/wps-button/print"
                ) && failure.kind == CommandFailureKind::Trap
                    && failure.message.contains("contact MikroTik support"))
            {
                CommandExercise::Unavailable(failure)
            } else {
                CommandExercise::Failed(failure)
            };
        }
    }
    entry.unmodeled_properties = entry
        .readable_properties
        .difference(&entry.modeled_fields)
        .cloned()
        .collect();
    entry.unobserved_model_fields = entry
        .modeled_fields
        .difference(&entry.observed_fields)
        .cloned()
        .collect();
}

/// Initialize a command without inventing execution or field evidence.
pub(in crate::schema_audit) fn empty_coverage(command: String, origin: CommandOrigin) -> CommandCoverage {
    // `edit` launches the terminal's text editor. Both v6 and v7 CHR return a
    // message-less trap for `/system/note/edit` over the binary API; `set`
    // covers the equivalent configuration operation without a TTY.
    let exercise = if command.ends_with("/edit") {
        CommandExercise::ConsoleOnly
    } else {
        CommandExercise::NeedsFixture(fixture_requirement(&command))
    };
    CommandCoverage {
        exercise,
        command,
        origin,
        bootstrap_calls: 0,
        assertions: 0,
        arguments: BTreeSet::new(),
        readable_properties: BTreeSet::new(),
        unsettable_properties: BTreeSet::new(),
        model: None,
        modeled_fields: BTreeSet::new(),
        observed_fields: BTreeSet::new(),
        returned_properties: BTreeSet::new(),
        verified_properties: BTreeSet::new(),
        verified_arguments: BTreeSet::new(),
        rejected_arguments: BTreeSet::new(),
        argument_failures: Vec::new(),
        property_failures: Vec::new(),
        unmodeled_properties: BTreeSet::new(),
        unobserved_model_fields: BTreeSet::new(),
    }
}
