// SPDX-License-Identifier: MIT OR Apache-2.0

//! Kid-control state changes preserve every other field and independent owned profile.

use mikrotik_common::row::Row;

use super::Context;
use super::find;
use crate::schema_audit::inventory::CommandFailure;

/// Establish the opposite state before each command, then assert a genuine transition.
pub(super) async fn exercise(
    context: &mut Context<'_>,
    operation: &str,
    owned: &[String],
) -> Result<(), CommandFailure> {
    let [target, peer, ..] = owned else {
        return Err(context.mismatch(operation, "pause requires two owned profiles"));
    };
    let opposite = if operation == "pause" { "resume" } else { "pause" };
    let expected = operation == "pause";
    context.call(opposite, &[("numbers", target.clone())]).await?;
    let before = context.read().await?;
    let result = context.call(operation, &[("numbers", target.clone())]).await?;
    let after = context.read().await?;
    if !result.rows.is_empty() || !result.completion.is_empty() || !transition(&before, &after, target, peer, expected)
    {
        return Err(context.mismatch(
            operation,
            "selected pause state or independent configuration did not match",
        ));
    }
    context.mutation(operation, 5, ["numbers"]);
    Ok(())
}

/// Compare complete strictly decoded rows, allowing only the selected pause flag to differ.
fn transition(before: &[Row], after: &[Row], target: &str, peer: &str, expected: bool) -> bool {
    let (Some(before_target), Some(after_target), Some(before_peer), Some(after_peer)) = (
        find(before, target),
        find(after, target),
        find(before, peer),
        find(after, peer),
    ) else {
        return false;
    };
    if target == peer
        || before.len() != after.len()
        || before_peer != after_peer
        || before_target.get("paused").map(String::as_str) != Some(if expected { "false" } else { "true" })
    {
        return false;
    }
    let mut changed = before_target.clone();
    changed.insert("paused".into(), expected.to_string());
    &changed == after_target
}

#[cfg(test)]
mod tests {
    use mikrotik_common::serde::deserialize_with_ignored;
    use mikrotik_types::api::ip::KidControl;
    use serde::Deserialize;

    use super::*;

    #[derive(Deserialize)]
    struct Capture {
        command: String,
        rows: Vec<Row>,
    }

    #[test]
    fn native_pause_and_resume_change_only_the_selected_profile() {
        let captures: Vec<Capture> =
            serde_json::from_str(include_str!("../../../../tests/fixtures/chr-kid-control-pause.json")).unwrap();
        for calls in captures.as_chunks::<3>().0 {
            assert!(calls.iter().all(|call| call.command == "/ip/kid-control/print"));
            for row in calls.iter().flat_map(|call| &call.rows) {
                let mut ignored = Vec::new();
                let _: KidControl = deserialize_with_ignored(row, |field| ignored.push(field.to_owned())).unwrap();
                assert!(ignored.is_empty());
            }
            let target = calls[0].rows[0][".id"].as_str();
            let peer = calls[0].rows[1][".id"].as_str();
            assert!(transition(&calls[0].rows, &calls[1].rows, target, peer, true));
            assert!(transition(&calls[1].rows, &calls[2].rows, target, peer, false));
            assert!(!transition(&calls[0].rows, &calls[0].rows, target, peer, true));
            let mut wrong = calls[1].rows.clone();
            wrong[1].insert("paused".into(), "true".into());
            assert!(!transition(&calls[0].rows, &wrong, target, peer, true));
            let mut wrong = calls[1].rows.clone();
            wrong[0].insert("disabled".into(), "false".into());
            assert!(!transition(&calls[0].rows, &wrong, target, peer, true));
        }
        assert_eq!(captures.len(), 6);
    }
}
