// SPDX-License-Identifier: MIT OR Apache-2.0

//! Verify pure root value helpers through the binary API.

use std::collections::BTreeMap;

use mikrotik_common::row::Row;
use mikrotik_qemu_runner::Error as QemuError;
use mikrotik_qemu_runner::audit::RootTrapCommand;
use mikrotik_qemu_runner::audit::audit_root_trap;

use super::CommandCoverage;
use super::CommandExercise;
use super::CommandFailure;
use super::CommandFailureKind;
use super::FixtureRequirement;
use super::PROBE_TIMEOUT;
use super::Probe;
use super::connect_probe_client;
use super::failure;

/// Scripting value helpers are exposed in the CLI tree, but may be absent from
/// the binary API. Fixed value operands cannot alter router configuration;
/// unsupported commands, probe failures, and scalar postconditions remain distinct.
pub(super) async fn probe_pure_root_commands(probe: &mut Probe<'_>, commands: &mut BTreeMap<String, CommandCoverage>) {
    for path in pure_root_probe_paths(commands) {
        let Some(entry) = commands.get_mut(path) else {
            continue;
        };
        let root_trap = match path {
            "/return" => Some(RootTrapCommand::Return),
            "/error" => Some(RootTrapCommand::Error),
            _ => None,
        };
        if let Some(command) = root_trap {
            entry.exercise = probe_literal_trap(probe, command).await;
            if matches!(entry.exercise, CommandExercise::CheckedRejection { .. }) {
                entry.assertions += 6;
                entry.verified_arguments.insert(command.argument().into());
            }
            continue;
        }
        let (attributes, expected) = pure_root_operands(path);
        match probe.call(path, attributes).await {
            Err(failure) if failure.kind == CommandFailureKind::Unsupported => {
                entry.exercise = CommandExercise::Unavailable(failure);
            }
            Ok(rows) if rows.iter().any(|row| row.contains_key("ret")) => {
                entry.exercise = if pure_root_scalar_matches(&rows, expected) {
                    CommandExercise::Read { rows: rows.len() }
                } else {
                    CommandExercise::Failed(CommandFailure {
                        command: path.to_owned(),
                        kind: CommandFailureKind::ValueMismatch,
                        message: "value helper returned an unexpected scalar for its fixed operand".to_owned(),
                    })
                };
            }
            Ok(rows) if path == "/nothing" => entry.exercise = CommandExercise::Read { rows: rows.len() },
            Ok(_) => {
                entry.exercise = CommandExercise::Failed(CommandFailure {
                    command: path.to_owned(),
                    kind: CommandFailureKind::MissingScalar,
                    message: "value helper completed without a scalar result".to_owned(),
                });
            }
            Err(failure) => entry.exercise = CommandExercise::Failed(failure),
        }
    }
}

/// Initial catalog discovery shares the actual literal-trap fixture rather than expecting a scalar.
async fn probe_literal_trap(probe: &mut Probe<'_>, command: RootTrapCommand) -> CommandExercise {
    if probe.client.is_none() {
        match connect_probe_client(probe.target, PROBE_TIMEOUT).await {
            Ok(client) => probe.client = Some(client),
            Err(error) => return CommandExercise::Failed(failure(command.path(), &error)),
        }
    }
    let Some(client) = probe.client.clone() else {
        return CommandExercise::Failed(CommandFailure {
            command: command.path().into(),
            kind: CommandFailureKind::Transport,
            message: "root trap probe has no connection".into(),
        });
    };
    let mut calls = 0;
    match Box::pin(audit_root_trap(&client, "owned-root-probe", command, &mut calls)).await {
        Ok(()) => CommandExercise::CheckedRejection { assertions: 6 },
        Err(QemuError::Client(error)) => {
            let failed = failure(error.command().unwrap_or(command.path()), &error);
            if matches!(failed.kind, CommandFailureKind::Timeout | CommandFailureKind::Transport) {
                probe.client = None;
            }
            CommandExercise::Failed(failed)
        }
        Err(_) => CommandExercise::Failed(CommandFailure {
            command: command.path().into(),
            kind: CommandFailureKind::ValueMismatch,
            message: "literal root trap or unchanged typed state did not match".into(),
        }),
    }
}

/// Check a known helper result while allowing nondeterministic helpers to return any scalar.
fn pure_root_scalar_matches(rows: &[Row], expected: Option<&str>) -> bool {
    rows.iter().any(|row| {
        row.get("ret")
            .is_some_and(|returned| expected.is_none_or(|value| returned == value))
    })
}

/// Fixed inputs give deterministic readback checks without relying on guest state.
fn pure_root_operands(path: &str) -> (&'static [(&'static str, Option<&'static str>)], Option<&'static str>) {
    match path {
        "/return" => (&[("value", Some("audit"))], Some("audit")),
        "/error" => (&[("message", Some("audit-expected-error"))], None),
        "/do" => (&[("command", Some(":return \"audit\""))], Some("audit")),
        "/if" => (
            &[
                ("condition", Some("true")),
                ("do", Some(":return \"audit\"")),
                ("else", Some(":return \"other\"")),
            ],
            Some("audit"),
        ),
        "/for" => (
            &[
                ("counter", Some("__audit_root_index")),
                ("from", Some("1")),
                ("to", Some("1")),
                ("do", Some(":return \"audit\"")),
            ],
            Some("audit"),
        ),
        "/foreach" => (
            &[
                ("counter", Some("__audit_root_item")),
                ("in", Some("audit")),
                ("do", Some(":return \"audit\"")),
            ],
            Some("audit"),
        ),
        "/while" => (
            &[("condition", Some("false")), ("do", Some(":return \"audit\""))],
            Some(""),
        ),
        "/grep" => (
            &[
                ("script", Some(":put audit")),
                ("pattern", Some("audit")),
                ("as-array", Some("true")),
            ],
            Some("audit"),
        ),
        "/put" => (&[("message", Some("audit"))], Some("audit")),
        "/parse" => (&[("value", Some(":return \"audit\""))], Some("(code)")),
        "/jobname" => (&[], Some("")),
        "/len" => (&[("value", Some("audit"))], Some("5")),
        "/typeof" => (&[("value", Some("audit"))], Some("str")),
        "/tobool" => (&[("value", Some("true"))], Some("true")),
        "/tonum" => (&[("value", Some("42"))], Some("42")),
        "/tostr" => (&[("value", Some("audit"))], Some("audit")),
        "/toip" => (&[("value", Some("192.0.2.1"))], Some("192.0.2.1")),
        "/toip6" => (&[("value", Some("2001:db8::1"))], Some("2001:db8::1")),
        "/totime" => (&[("value", Some("1s"))], Some("00:00:01")),
        "/tonsec" => (&[("value", Some("1s"))], Some("1000000000")),
        "/tocrlf" => (&[("input", Some("audit\nfixture"))], Some("audit\r\nfixture")),
        "/tolf" => (&[("input", Some("audit\r\nfixture"))], Some("audit\nfixture")),
        "/toarray" => (&[("value", Some("audit,fixture"))], Some("audit;fixture")),
        "/toid" => (&[("value", Some("*1"))], Some("*1")),
        "/pick" => (
            &[("counter", Some("audit")), ("begin", Some("1")), ("end", Some("3"))],
            Some("ud"),
        ),
        "/range" => (&[("from", Some("1")), ("to", Some("3"))], Some("1;2;3")),
        "/rndnum" => (&[("from", Some("1")), ("to", Some("1"))], Some("1")),
        "/rndstr" => (&[("from", Some("a")), ("length", Some("4"))], Some("aaaa")),
        "/convert" => (
            &[("from", Some("raw")), ("to", Some("hex")), ("value", Some("audit"))],
            Some("6175646974"),
        ),
        "/deserialize" => (
            &[("from", Some("json")), ("value", Some("{\"audit\":1}"))],
            Some("audit=1"),
        ),
        "/serialize" => (&[("to", Some("json")), ("value", Some("audit"))], Some("\"audit\"")),
        _ => (&[], None),
    }
}

/// Root helper commands with deterministic or explicitly checked finite results.
const PATHS: &[&str] = &[
    "/return",
    "/error",
    "/do",
    "/if",
    "/for",
    "/foreach",
    "/while",
    "/convert",
    "/deserialize",
    "/grep",
    "/jobname",
    "/len",
    "/nothing",
    "/pick",
    "/parse",
    "/put",
    "/range",
    "/rndnum",
    "/rndstr",
    "/serialize",
    "/timestamp",
    "/toarray",
    "/tobool",
    "/tocrlf",
    "/toid",
    "/toip",
    "/toip6",
    "/tolf",
    "/tonsec",
    "/tonum",
    "/tostr",
    "/totime",
    "/typeof",
];

/// Fixed operands and scalar contract shared by incremental availability probes.
pub(in crate::schema_audit) struct RootValueFixture {
    /// Constant public operands, never user configuration or credentials.
    pub(in crate::schema_audit) attributes: &'static [(&'static str, Option<&'static str>)],
    /// Known scalar, or any present scalar for a nondeterministic value helper.
    pub(in crate::schema_audit) expected: Option<&'static str>,
}

/// Reject stateful commands before exposing their fixed-input probe metadata.
pub(in crate::schema_audit) fn root_value_fixture(command: &str) -> Option<RootValueFixture> {
    if !PATHS.contains(&command) {
        return None;
    }
    let (attributes, expected) = pure_root_operands(command);
    Some(RootValueFixture { attributes, expected })
}

/// Limit fixed-input probes to root-level value functions without state changes.
fn pure_root_probe_paths(commands: &BTreeMap<String, CommandCoverage>) -> Vec<&'static str> {
    PATHS
        .iter()
        .copied()
        .filter(|path| {
            commands.get(*path).is_some_and(|entry| {
                entry.bootstrap_calls == 0
                    && matches!(
                        entry.exercise,
                        CommandExercise::NeedsFixture(FixtureRequirement::Configuration)
                    )
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema_audit::inventory::CommandOrigin;
    use crate::schema_audit::inventory::empty_coverage;

    #[test]
    fn pure_root_probe_excludes_stateful_and_already_exercised_commands() {
        let mut commands = BTreeMap::new();
        for path in ["/len", "/totime", "/password"] {
            commands.insert(
                path.to_owned(),
                empty_coverage(path.to_owned(), CommandOrigin::Discovered),
            );
        }
        commands.get_mut("/totime").unwrap().bootstrap_calls = 1;
        assert_eq!(pure_root_probe_paths(&commands), vec!["/len"]);
    }

    #[test]
    fn pure_root_results_require_the_expected_scalar() {
        let rows = [Row::from([("ret".to_owned(), "5".to_owned())])];
        assert!(pure_root_scalar_matches(&rows, Some("5")));
        assert!(!pure_root_scalar_matches(&rows, Some("4")));
        assert!(pure_root_scalar_matches(&rows, None));
        assert!(!pure_root_scalar_matches(&[], None));
        assert!(!pure_root_scalar_matches(&[Row::new()], Some("5")));
        let empty = [Row::from([("ret".to_owned(), String::new())])];
        assert!(pure_root_scalar_matches(&empty, Some("")));
        assert!(!pure_root_scalar_matches(&[Row::new()], Some("")));
    }
}
