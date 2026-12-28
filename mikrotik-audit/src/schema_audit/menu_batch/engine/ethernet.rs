// SPDX-License-Identifier: MIT OR Apache-2.0

//! Virtual MAC reset requires a changed target and an unchanged management peer.

use mikrotik_common::row::Row;

use super::Context;
use super::find;
use crate::schema_audit::inventory::CommandExercise;
use crate::schema_audit::inventory::CommandFailure;

/// Check restoration or the captured no-op driver behavior with two distinct override requests.
pub(super) async fn reset_mac(context: &mut Context<'_>, owned: &[String]) -> Result<(), CommandFailure> {
    let before = context.read().await?;
    let target = find(&before, &owned[0])
        .ok_or_else(|| context.mismatch("reset-mac-address", "owned virtual target is absent"))?;
    let original = target
        .get("mac-address")
        .cloned()
        .ok_or_else(|| context.mismatch("reset-mac-address", "original virtual MAC is absent"))?;
    let exercise = transitions(context, owned, &before, &original).await;
    let cleanup = async {
        context
            .call("set", &[("numbers", owned[0].clone()), ("mac-address", original)])
            .await?;
        let after = context.read().await?;
        for id in owned {
            if find(&after, id) != find(&before, id) {
                return Err(context.mismatch(
                    "reset-mac-address",
                    "original target or independent management peer was not restored",
                ));
            }
        }
        Ok(())
    }
    .await;
    match (exercise, cleanup) {
        (Err(first), Err(second)) => {
            context.failed(second);
            Err(first)
        }
        (Err(error), _) | (_, Err(error)) => Err(error),
        (Ok(()), Ok(())) => Ok(()),
    }
}

/// Compare complete target and peer inventories after both override/reset pairs.
async fn transitions(
    context: &mut Context<'_>,
    owned: &[String],
    before: &[Row],
    original: &str,
) -> Result<(), CommandFailure> {
    let mut ignored = None;
    for marker in ["02:00:00:00:00:61", "02:00:00:00:00:62"] {
        if marker.eq_ignore_ascii_case(original) {
            return Err(context.mismatch("reset-mac-address", "original MAC collides with an override marker"));
        }
        context
            .call("set", &[("numbers", owned[0].clone()), ("mac-address", marker.into())])
            .await?;
        let changed = context.read().await?;
        let actual = find(&changed, &owned[0])
            .and_then(|row| row.get("mac-address"))
            .ok_or_else(|| context.mismatch("reset-mac-address", "owned MAC disappeared"))?;
        let no_op = actual.eq_ignore_ascii_case(original);
        if (!no_op && !actual.eq_ignore_ascii_case(marker))
            || find(&changed, &owned[1]) != find(before, &owned[1])
            || (no_op && find(&changed, &owned[0]) != find(before, &owned[0]))
            || ignored.is_some_and(|previous| previous != no_op)
        {
            return Err(context.mismatch(
                "reset-mac-address",
                "override changed unrelated state or has inconsistent target behavior",
            ));
        }
        ignored = Some(no_op);
        let reply = context
            .call("reset-mac-address", &[("numbers", owned[0].clone())])
            .await?;
        if !reply.rows.is_empty() || !reply.completion.is_empty() {
            return Err(context.mismatch("reset-mac-address", "driver reset returned an unexpected result"));
        }
        let restored = context.read().await?;
        for id in owned {
            if find(&restored, id) != find(before, id) {
                return Err(context.mismatch(
                    "reset-mac-address",
                    "driver reset did not restore the target MAC and preserve its independent peer",
                ));
            }
        }
    }
    if ignored == Some(true) {
        let entry = context.entry("reset-mac-address");
        entry.assertions += 8;
        entry.exercise = CommandExercise::CheckedNoOp {
            assertions: entry.assertions,
        };
    } else {
        context.mutation("reset-mac-address", 6, ["numbers"]);
    }
    Ok(())
}
