// SPDX-License-Identifier: MIT OR Apache-2.0

//! Valid owned job selectors expose native vendor failures without claiming mutation success.

use mikrotik_client::Client;
use mikrotik_client::Error as ClientError;
use mikrotik_types::api::system::ScriptJob;

use super::find;
use super::stable;
use crate::Error;
use crate::Result;
use crate::owned_calls::assertion;
use crate::owned_calls::call;
use crate::owned_calls::read;

/// Exact captured native failure; argument and selector errors cannot satisfy this contract.
const NATIVE_FAILURE: &str = "error - contact MikroTik support and send a supout file (3)";

/// Test both positively owned IDs, retaining the peer and reusing the same connection after every trap.
pub(super) async fn audit(client: &Client, router: &str, ids: &[String], owned: &[ScriptJob]) -> Result<bool> {
    let mut reset_unavailable = false;
    for command in [
        "/system/script/job/comment",
        "/system/script/job/set",
        "/system/script/job/reset",
    ] {
        for (id, marker) in ids.iter().zip(["audit-job-first", "audit-job-peer"]) {
            let mut attributes = vec![("numbers", Some(id.as_str()))];
            if command != "/system/script/job/reset" {
                attributes.push(("comment", Some(marker)));
            }
            match call(client, command, &attributes).await {
                Err(Error::Client(error)) if native_failure(&error, command) => {}
                Err(Error::Client(ClientError::UnsupportedCommand { command: actual, .. }))
                    if actual == "/system/script/job/reset" && command == actual =>
                {
                    reset_unavailable = true;
                }
                Err(error) => return Err(error),
                Ok(_) => {
                    return Err(assertion(
                        router,
                        command,
                        "captured native rejection changed; audit the new behavior",
                    ));
                }
            }
            let (rows, _) = read::<ScriptJob>(client, "/system/script/job/print").await?;
            for (id, before) in ids.iter().zip(owned) {
                if !find(&rows, id).is_some_and(|after| stable(after) == stable(before)) {
                    return Err(assertion(
                        router,
                        command,
                        "native rejection changed an owned job or its independent peer",
                    ));
                }
            }
        }
    }
    Ok(reset_unavailable)
}

/// Permission, argument, wrong-command, and categorized traps remain unexpected failures.
fn native_failure(error: &ClientError, command: &str) -> bool {
    matches!(error, ClientError::Trap { command: actual, category: None, message }
        if actual == command && message == NATIVE_FAILURE)
}

#[cfg(test)]
mod tests {
    use mikrotik_types::Row;

    use super::*;

    #[test]
    fn captures_bind_native_rejections_to_positive_unchanged_owned_jobs() {
        let captures: serde_json::Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/chr-owned-job-native-rejections.json"
        ))
        .unwrap();
        for version in ["7.24.5", "6.49.22"] {
            let mut ids = Vec::new();
            let mut owned = Vec::new();
            let mut pending = false;
            let mut checked = 0;
            for capture in captures
                .as_array()
                .unwrap()
                .iter()
                .filter(|capture| capture["version"] == version)
            {
                let command = capture["command"].as_str().unwrap();
                if command == "/execute" {
                    ids.push(capture["completion"]["ret"].as_str().unwrap().to_owned());
                } else if [
                    "/system/script/job/comment",
                    "/system/script/job/set",
                    "/system/script/job/reset",
                ]
                .contains(&command)
                {
                    let message = capture["traps"][0]["message"].as_str().unwrap();
                    if version == "6.49.22" && command == "/system/script/job/reset" {
                        assert_eq!(message, "no such command");
                    } else {
                        let error = ClientError::Trap {
                            command: command.into(),
                            category: None,
                            message: message.into(),
                        };
                        assert!(native_failure(&error, command));
                        assert!(!native_failure(&error, "/wrong/command"));
                        assert!(!native_failure(
                            &ClientError::Trap {
                                command: command.into(),
                                category: None,
                                message: "no such item".into()
                            },
                            command
                        ));
                    }
                    pending = true;
                } else if command == "/system/script/job/print" && (pending || owned.is_empty() && ids.len() == 2) {
                    let rows: Vec<Row> = serde_json::from_value(capture["rows"].clone()).unwrap();
                    let jobs: Vec<ScriptJob> = Client::decode_rows(command, &rows).unwrap();
                    let selected: Vec<_> = ids.iter().map(|id| stable(find(&jobs, id).unwrap())).collect();
                    if owned.is_empty() {
                        owned = selected;
                    } else {
                        assert_eq!(selected, owned);
                        checked += 1;
                        pending = false;
                    }
                }
            }
            assert_eq!(ids.len(), 2);
            assert_ne!(ids[0], ids[1]);
            assert_eq!(checked, 3);
            assert!(!pending);
        }
    }
}
