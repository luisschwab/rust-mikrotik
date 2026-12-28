// SPDX-License-Identifier: MIT OR Apache-2.0

//! Finite member monitoring must identify the owned bond and preserve configuration.

use mikrotik_common::row::Row;
use mikrotik_types::api::interface::BondingSlaveMonitor;

use super::Context;
use super::find;
use super::operations::change;
use crate::schema_audit::inventory::CommandExercise;
use crate::schema_audit::inventory::CommandFailure;
use crate::schema_audit::inventory::CommandFailureKind;
use crate::schema_audit::peers::evidence;
use crate::schema_audit::peers::record;

/// Menu-local verb used for exact failure context.
const OPERATION: &str = "monitor-slaves";
/// Registered finite monitor endpoint.
const COMMAND: &str = "/interface/bonding/monitor-slaves";

/// Check both actual native mode shapes twice and restore the original owned bond.
pub(super) async fn exercise(context: &mut Context<'_>, owned: &[String]) -> Result<(), CommandFailure> {
    let before = context.read().await?;
    let target = find(&before, &owned[0]).ok_or_else(|| context.mismatch(OPERATION, "owned bond is absent"))?;
    let original: Vec<_> = ["mode", "disabled"]
        .into_iter()
        .map(|field| {
            target
                .get(field)
                .cloned()
                .map(|value| (field, value))
                .ok_or_else(|| context.mismatch(OPERATION, "original bond configuration is absent"))
        })
        .collect::<Result<_, _>>()?;
    let result = sample_modes(context, owned).await;
    let restoration = async {
        change(context, &owned[0], &original).await?;
        if !configuration_unchanged(&before, &context.read().await?, owned) {
            return Err(context.mismatch(OPERATION, "monitor contract did not restore both owned configurations"));
        }
        Ok(())
    }
    .await;
    match (result, restoration) {
        (Err(first), Err(second)) => {
            context.failed(second);
            Err(first)
        }
        (Err(error), _) | (_, Err(error)) => Err(error),
        (Ok(raw), Ok(())) => {
            let mut entry =
                evidence::<BondingSlaveMonitor>(COMMAND, &raw, CommandExercise::Sampled { rows: raw.len() }, 14);
            entry.verified_arguments.extend(["bond".into(), "once".into()]);
            context.commands.insert(COMMAND.into(), entry);
            Ok(())
        }
    }
}

/// An empty or unrelated member reply cannot resolve a monitor command.
async fn sample_modes(context: &mut Context<'_>, owned: &[String]) -> Result<Vec<Row>, CommandFailure> {
    let mut samples = Vec::new();
    for mode in ["active-backup", "802.3ad"] {
        change(context, &owned[0], &[("mode", mode.into()), ("disabled", "no".into())]).await?;
        let before = context.read().await?;
        for _ in 0..2 {
            let raw = context
                .call(OPERATION, &[("bond", owned[0].clone()), ("once", "yes".into())])
                .await?
                .rows;
            let rows = record::<BondingSlaveMonitor>(&mut context.report, context.version, COMMAND, &raw).map_err(
                |error| CommandFailure {
                    command: COMMAND.into(),
                    kind: CommandFailureKind::Decoding,
                    message: error.to_string(),
                },
            )?;
            if !members_match(&rows, "ether2", mode) || !configuration_unchanged(&before, &context.read().await?, owned)
            {
                return Err(context.mismatch(
                    OPERATION,
                    "owned member state or preserved bond configuration did not match",
                ));
            }
            samples.extend(raw);
        }
    }
    Ok(samples)
}

/// Compare configured fields; asynchronous running status is independent of monitoring.
fn configuration_unchanged(before: &[Row], after: &[Row], owned: &[String]) -> bool {
    owned.iter().all(|id| {
        let (Some(before), Some(after)) = (find(before, id), find(after, id)) else {
            return false;
        };
        [
            "name",
            "slaves",
            "mode",
            "disabled",
            "comment",
            "forced-mac-address",
            "mtu",
        ]
        .into_iter()
        .all(|field| before.get(field) == after.get(field))
    })
}

/// Disconnected local members expose a LACP key and flags only in LACP mode.
fn members_match(rows: &[BondingSlaveMonitor], port: &str, mode: &str) -> bool {
    let [row] = rows else { return false };
    row.section == Some(0)
        && row.port.as_ref().is_some_and(|name| name.as_str() == port)
        && if mode == "802.3ad" {
            row.key.is_some() && row.flags.is_some()
        } else {
            row.key.is_none() && row.flags.is_none()
        }
}

#[cfg(test)]
mod tests {
    use core::slice::from_ref;

    use super::*;

    #[test]
    fn empty_unrelated_and_wrong_mode_members_fail_the_postcondition() {
        let row: BondingSlaveMonitor =
            serde_json::from_value(serde_json::json!({".section":"0", "port":"ether2"})).unwrap();
        assert!(members_match(from_ref(&row), "ether2", "active-backup"));
        assert!(!members_match(&[], "ether2", "active-backup"));
        assert!(!members_match(from_ref(&row), "ether3", "active-backup"));
        assert!(!members_match(&[row], "ether2", "802.3ad"));
    }
}
