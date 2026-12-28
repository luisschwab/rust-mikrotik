// SPDX-License-Identifier: MIT OR Apache-2.0

//! Classify runtime metadata transitions separately from explicitly verified no-ops.

use mikrotik_client::Client;
use mikrotik_client::Error as ClientError;
use mikrotik_types::api::ip::IpsecActivePeer;
use mikrotik_types::api::ip::IpsecInstalledSa;
use mikrotik_types::primitives::IpsecPeerState;
use tokio::time::timeout;

use super::CALL_DEADLINE;
use super::call;
use super::mismatch;
use super::readback;
use crate::Error;
use crate::Result;
use crate::schema_audit::SchemaAuditReport;
use crate::schema_audit::SchemaTargetFailure;
use crate::schema_audit::inventory::CommandCoverage;
use crate::schema_audit::inventory::CommandExercise;
use crate::schema_audit::inventory::CommandFailure;
use crate::schema_audit::inventory::CommandFailureKind;
use crate::schema_audit::inventory::CommandOrigin;
use crate::schema_audit::inventory::empty_coverage;
use crate::schema_audit::inventory::failure;
use crate::schema_audit::peers::evidence;

/// Attempt documented comment operations against the actual live peer ID.
/// An ignored comment is never credited as a successful write or verified argument.
pub(super) async fn exercise(
    client: &Client,
    version: &str,
    report: &mut SchemaAuditReport,
    commands: &mut Vec<CommandCoverage>,
) -> Result<()> {
    for (path, comment) in [
        ("/ip/ipsec/active-peers/comment", Some("owned-peer-comment")),
        ("/ip/ipsec/active-peers/set", Some("owned-peer-set-comment")),
        ("/ip/ipsec/active-peers/reset", None),
    ] {
        let before = readback::read(client, version, report).await?;
        let peer = sole_peer(&before.peers, path)?;
        let id = peer
            .row_id
            .as_ref()
            .ok_or_else(|| mismatch(path, "owned peer has no ID"))?
            .as_str();
        // A scalar failure is independent of the mutation, but transport failures stop this cohort.
        match scalar(client, id).await {
            Ok(value) if value == peer.comment.as_deref().unwrap_or("") => {}
            Ok(_) => failed(
                version,
                report,
                commands,
                "/ip/ipsec/active-peers/get",
                &mismatch(
                    "/ip/ipsec/active-peers/get",
                    "comment getter disagrees with the populated peer row",
                ),
            ),
            Err(error @ Error::Client(ClientError::Trap { .. })) => {
                failed(version, report, commands, "/ip/ipsec/active-peers/get", &error);
            }
            Err(error @ Error::StateMismatch { .. }) => {
                failed(version, report, commands, "/ip/ipsec/active-peers/get", &error);
            }
            Err(error) => return Err(error),
        }
        let mut attributes = vec![("numbers", Some(id))];
        if let Some(comment) = comment {
            attributes.push(("comment", Some(comment)));
        }
        let raw = match call(client, path, &attributes).await {
            Ok(raw) => raw,
            Err(Error::Client(error @ ClientError::UnsupportedCommand { .. })) => {
                let mut entry = empty_coverage(path.into(), CommandOrigin::Fixture);
                entry.exercise = CommandExercise::Unavailable(failure(path, &error));
                commands.push(entry);
                continue;
            }
            Err(error @ Error::Client(ClientError::Trap { .. })) => {
                failed(version, report, commands, path, &error);
                let after = readback::read(client, version, report).await?;
                unchanged(&before, &after, path)?;
                continue;
            }
            Err(error) => return Err(error),
        };
        if !raw.is_empty() {
            return Err(mismatch(path, "metadata operation returned unexpected data rows"));
        }
        let after = readback::read(client, version, report).await?;
        let updated = sole_peer(&after.peers, path)?;
        unchanged(&before, &after, path)?;
        let getter = scalar(client, id).await?;
        let printed = updated.comment.as_deref().unwrap_or("");
        if getter != printed {
            return Err(mismatch(path, "comment getter disagrees with the populated peer row"));
        }
        let wanted = comment.unwrap_or("");
        let original = peer.comment.as_deref().unwrap_or("");
        let transitioned = printed == wanted && original != wanted;
        let exercise = if transitioned {
            CommandExercise::ProbedMutation { assertions: 6 }
        } else if printed == original {
            CommandExercise::CheckedNoOp { assertions: 6 }
        } else {
            return Err(mismatch(path, "metadata operation produced an unexpected comment"));
        };
        let mut entry = evidence::<IpsecActivePeer>(path, &raw, exercise, 6);
        if transitioned {
            entry.verified_arguments.insert("numbers".into());
            if comment.is_some() {
                entry.verified_arguments.insert("comment".into());
            }
        }
        commands.push(entry);
    }
    Ok(())
}

/// Retain the exact native trap without turning it into a successful negative contract.
fn failed(
    version: &str,
    report: &mut SchemaAuditReport,
    commands: &mut Vec<CommandCoverage>,
    path: &str,
    error: &Error,
) {
    let detail = match error {
        Error::Client(error) => failure(path, error),
        _ => CommandFailure {
            command: path.into(),
            kind: CommandFailureKind::ValueMismatch,
            message: error.to_string(),
        },
    };
    let mut entry = empty_coverage(path.into(), CommandOrigin::Fixture);
    entry.exercise = CommandExercise::Failed(detail);
    commands.push(entry);
    report.target_failures.push(SchemaTargetFailure {
        router_os_version: version.into(),
        router: "peer-server".into(),
        message: error.to_string(),
    });
}

/// Revalidate the live session and every stable association field after each attempt.
fn unchanged(before: &readback::State, after: &readback::State, path: &str) -> Result<()> {
    if !same_session(sole_peer(&before.peers, path)?, sole_peer(&after.peers, path)?)
        || !same_associations(&before.sas, &after.sas)
    {
        return Err(mismatch(
            path,
            "metadata attempt changed unrelated session or association state",
        ));
    }
    Ok(())
}

/// Lifetimes and traffic counters may advance; association IDs, algorithms and private keys may not change.
fn same_associations(before: &[IpsecInstalledSa], after: &[IpsecInstalledSa]) -> bool {
    !before.is_empty()
        && before.len() == after.len()
        && before.iter().all(|old| {
            old.id.is_some()
                && after.iter().find(|new| new.id == old.id).is_some_and(|new| {
                    let mut old = old.clone();
                    let mut new = new.clone();
                    for association in [&mut old, &mut new] {
                        association.expires_in = None;
                        association.current_bytes = None;
                        association.current_packets = None;
                    }
                    old == new
                })
        })
}

/// Never allow a caller-supplied index or empty peer table to stand in for live ownership.
fn sole_peer<'a>(peers: &'a [IpsecActivePeer], command: &str) -> Result<&'a IpsecActivePeer> {
    let [peer] = peers else {
        return Err(mismatch(command, "owned peer inventory is missing or ambiguous"));
    };
    if !peer.state.as_ref().is_some_and(IpsecPeerState::is_established) {
        return Err(mismatch(command, "metadata requires an established owned peer"));
    }
    Ok(peer)
}

/// Counter/time changes are expected; every persisted session identity must remain intact.
fn same_session(before: &IpsecActivePeer, after: &IpsecActivePeer) -> bool {
    before.row_id == after.row_id
        && before.id == after.id
        && before.dynamic_address == after.dynamic_address
        && before.local_address == after.local_address
        && before.remote_address == after.remote_address
        && before.spii == after.spii
        && before.spir == after.spir
        && before.side == after.side
        && before.state == after.state
        && before.port == after.port
        && before.responder == after.responder
        && before.natt_peer == after.natt_peer
        && before.ppk == after.ppk
}

/// Require an actual scalar, including an explicitly empty comment; absent ret is a failure.
async fn scalar(client: &Client, id: &str) -> Result<String> {
    let command = "/ip/ipsec/active-peers/get";
    let raw = timeout(
        CALL_DEADLINE,
        client.call_with_completion(command, &[("number", Some(id)), ("value-name", Some("comment"))]),
    )
    .await
    .map_err(|_| Error::CommandTimeout {
        command: command.into(),
        duration: CALL_DEADLINE,
    })?
    .map_err(Error::Client)?;
    raw.completion
        .get("ret")
        .cloned()
        .ok_or_else(|| mismatch(command, "comment getter has no scalar completion"))
}

#[cfg(test)]
mod tests {
    use core::slice::from_ref;

    use mikrotik_types::api::ip::IpsecInstalledSa;
    use mikrotik_types::primitives::SensitiveString;

    use super::same_associations;

    #[test]
    fn metadata_preserves_association_identity_and_keys_while_counters_advance() {
        let old = IpsecInstalledSa {
            id: Some("*1".parse().unwrap()),
            spi: Some("abcd".parse().unwrap()),
            enc_key: Some(SensitiveString::new("private-fixture-key".into())),
            current_bytes: Some(10),
            ..IpsecInstalledSa::default()
        };
        let mut new = old.clone();
        new.current_bytes = Some(20);
        assert!(same_associations(from_ref(&old), from_ref(&new)));
        new.enc_key = Some(SensitiveString::new("changed-private-key".into()));
        assert!(!same_associations(from_ref(&old), from_ref(&new)));
        new = old.clone();
        new.spi = Some("dcba".parse().unwrap());
        assert!(!same_associations(&[old], &[new]));
        assert!(!same_associations(&[], &[]));
    }
}
