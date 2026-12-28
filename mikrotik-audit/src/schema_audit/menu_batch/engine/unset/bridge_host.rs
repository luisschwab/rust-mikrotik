// SPDX-License-Identifier: MIT OR Apache-2.0

//! Legacy static host VLAN clearing preserves a positively configured nondefault VID.

use mikrotik_common::row::Row;

use super::Context;
use super::change;
use super::find;
use super::serial_grammar;
use crate::schema_audit::inventory::CommandExercise;
use crate::schema_audit::inventory::CommandFailure;
use crate::schema_audit::menu_batch::resource_grammar::SerialUnsetGrammar;

/// A positive setter control distinguishes ignored clearing from an unobservable field.
const PROBE_VID: u16 = 4092;

/// Repeated native clears must preserve every row and keep the scalar getter nondefault.
pub(super) async fn exercise(context: &mut Context<'_>, owned: &[String]) -> Result<(), CommandFailure> {
    if serial_grammar(context) != SerialUnsetGrammar::Property("vid") {
        return Err(context.mismatch("unset", "static host VID clearing grammar was not observed"));
    }
    let before = context.read().await?;
    if !owned_state(&before, owned) {
        return Err(context.mismatch("unset", "two disabled static hosts with nondefault VLANs are required"));
    }
    let mut expected = before;
    let target = expected
        .iter_mut()
        .find(|row| row.get(".id") == Some(&owned[0]))
        .ok_or_else(|| context.mismatch("unset", "owned static host disappeared"))?;
    if target.get("vid").and_then(|value| value.parse::<u16>().ok()) == Some(PROBE_VID) {
        return Err(context.mismatch("set", "positive VID setter control starts at the probe value"));
    }
    target.insert("vid".into(), PROBE_VID.to_string());
    change(context, &owned[0], &[("vid", PROBE_VID.to_string())]).await?;
    let before = context.read().await?;
    if !unchanged_rows(&expected, &before) {
        return Err(context.mismatch("set", "VID setter changed another column or its independent peer"));
    }
    verify_getter(context, &owned[0]).await?;
    for _ in 0..2 {
        let reply = context
            .call("unset", &[("numbers", owned[0].clone()), ("value-name", "vid".into())])
            .await?;
        if !reply.rows.is_empty() || !reply.completion.is_empty() {
            return Err(context.mismatch("unset", "ignored VID clearing returned an unexpected response"));
        }
        let after = context.read().await?;
        if !unchanged_rows(&before, &after) {
            return Err(context.mismatch("unset", "VID clearing changed the target, its peer, or the inventory"));
        }
        verify_getter(context, &owned[0]).await?;
    }
    let entry = context.entry("unset");
    entry.assertions += 10;
    entry.exercise = CommandExercise::CheckedNoOp {
        assertions: entry.assertions,
    };
    // The setter and getter have separate evidence; clearing receives no writable argument credit.
    Ok(())
}

/// The actual scalar must remain observable, excluding missing and malformed getter values.
async fn verify_getter(context: &mut Context<'_>, id: &str) -> Result<(), CommandFailure> {
    let reply = context
        .call("get", &[("number", id.into()), ("value-name", "vid".into())])
        .await?;
    if reply.completion.get("ret").and_then(|value| value.parse::<u16>().ok()) != Some(PROBE_VID) {
        return Err(context.mismatch("get", "static host VID getter did not preserve its configured value"));
    }
    let entry = context.entry("get");
    entry.assertions += 1;
    entry.returned_properties.insert("vid".into());
    entry.verified_properties.insert("vid".into());
    entry.exercise = CommandExercise::Read { rows: entry.assertions };
    Ok(())
}

/// Row identity and explicit static disabled state prevent empty-table no-op credit.
fn owned_state(rows: &[Row], owned: &[String]) -> bool {
    owned.len() == 2
        && owned[0] != owned[1]
        && owned.iter().all(|id| {
            find(rows, id).is_some_and(|row| {
                row.get("disabled").map(String::as_str) == Some("true")
                    && row.get("dynamic").map(String::as_str) == Some("false")
                    && row
                        .get("vid")
                        .and_then(|value| value.parse::<u16>().ok())
                        .is_some_and(|vid| vid > 0)
            })
        })
}

/// Reordering is harmless; every native column and every row remains part of the comparison.
fn unchanged_rows(before: &[Row], after: &[Row]) -> bool {
    let mut before = before.to_vec();
    let mut after = after.to_vec();
    before.sort();
    after.sort();
    before == after
}

#[cfg(test)]
mod tests {
    use mikrotik_common::serde::deserialize_with_ignored;
    use mikrotik_types::api::interface::BridgeHost;

    use super::*;

    #[test]
    fn native_static_hosts_require_owned_nondefault_state_and_full_row_preservation() {
        let rows: Vec<Row> = serde_json::from_str(include_str!(
            "../../../../../tests/fixtures/chr-static-host-unset-state.json"
        ))
        .unwrap();
        let owned: Vec<String> = rows.iter().map(|row| row[".id"].clone()).collect();
        for row in &rows {
            let mut ignored = Vec::new();
            let typed: BridgeHost = deserialize_with_ignored(row, |field| ignored.push(field.to_string())).unwrap();
            assert!(ignored.is_empty());
            assert_eq!(typed.disabled, Some(true));
            assert_eq!(typed.dynamic, Some(false));
            assert!(typed.vid.is_some_and(|vid| vid > 0));
        }
        assert!(owned_state(&rows, &owned));
        assert!(!owned_state(&[], &owned));
        assert!(!owned_state(&rows, &[owned[0].clone(), owned[0].clone()]));
        assert!(!owned_state(&rows[..1], &owned));
        let mut reversed = rows.clone();
        reversed.reverse();
        assert!(unchanged_rows(&rows, &reversed));
        for (field, value) in [("vid", "0"), ("dynamic", "true"), ("disabled", "false")] {
            let mut changed = rows.clone();
            changed[0].insert(field.into(), value.into());
            assert!(!owned_state(&changed, &owned));
            assert!(!unchanged_rows(&rows, &changed));
        }
        let mut changed = rows.clone();
        changed[1].insert("invalid".into(), "false".into());
        assert!(!unchanged_rows(&rows, &changed));
        changed = rows.clone();
        changed[0].insert("unknown-field".into(), "unexpected".into());
        assert!(!unchanged_rows(&rows, &changed));
        assert!(!unchanged_rows(&rows, &rows[..1]));
    }
}
