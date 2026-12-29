// SPDX-License-Identifier: MIT OR Apache-2.0

//! Distinguish an absent menu component from an absent print verb.

use super::inventory::CommandFailure;
use super::inventory::CommandFailureKind;

/// Native traps name the first unresolved component. An absent leaf command
/// does not establish the absence of its containing directory.
pub(super) fn absent_menu(print: &str, failure: &CommandFailure) -> Option<String> {
    if failure.kind != CommandFailureKind::Unsupported {
        return None;
    }
    let menu = print.strip_suffix("/print")?;
    let (_, suffix) = failure.message.split_once("no such command or directory (")?;
    let (component, _) = suffix.split_once(')')?;
    if component.is_empty() || component == "print" || !menu.split('/').any(|part| part == component) {
        return None;
    }
    Some(menu.to_owned())
}

#[cfg(test)]
mod tests {
    use mikrotik_common::row::Row;
    use serde::Deserialize;

    use super::*;

    #[derive(Deserialize)]
    struct Capture {
        router_os_version: String,
        command: String,
        traps: Vec<Row>,
    }

    #[test]
    fn native_directory_controls_require_the_named_missing_component() {
        let captures: Vec<Capture> =
            serde_json::from_str(include_str!("../../tests/fixtures/chr-directory-absence-controls.json")).unwrap();
        let mut absent = 0;
        for capture in captures {
            for trap in capture.traps {
                let failure = CommandFailure {
                    command: capture.command.clone(),
                    kind: CommandFailureKind::Unsupported,
                    message: trap.get("message").cloned().unwrap_or_default(),
                };
                let menu = absent_menu(&capture.command, &failure);
                if capture.command.contains("__audit_absent_directory__") && failure.message.contains("directory (") {
                    assert_eq!(menu.as_deref(), Some("/system/__audit_absent_directory__"));
                    absent += 1;
                } else if capture.router_os_version.starts_with('7')
                    && matches!(
                        capture.command.as_str(),
                        "/interface/wireless/print" | "/system/ups/print" | "/system/upgrade/print"
                    )
                    && failure.message.contains("directory (")
                {
                    assert!(menu.is_some());
                    absent += 1;
                } else {
                    assert!(menu.is_none());
                }
            }
        }
        assert_eq!(absent, 5);
    }

    #[test]
    fn a_missing_print_verb_or_unspecified_error_never_proves_a_missing_menu() {
        for message in [
            "no such command or directory (print)",
            "no such command or directory",
            "no such command prefix",
            "no such command or directory (another-menu)",
        ] {
            let failure = CommandFailure {
                command: "/owned/print".into(),
                kind: CommandFailureKind::Unsupported,
                message: message.into(),
            };
            assert!(absent_menu(&failure.command, &failure).is_none());
        }
    }
}
