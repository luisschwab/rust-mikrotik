// SPDX-License-Identifier: MIT OR Apache-2.0

//! Wi-Fi profile flags can be readable through getters before print exposes them.

use mikrotik_common::row::Row;

use super::Context;
use super::find;
use crate::schema_audit::inventory::CommandExercise;
use crate::schema_audit::inventory::CommandFailure;

/// Force an opposite state, check the transition and peer, then restore the original flag.
pub(super) async fn exercise(
    context: &mut Context<'_>,
    operation: &str,
    owned: &[String],
) -> Result<(), CommandFailure> {
    let [target, peer, ..] = owned else {
        return Err(context.mismatch(operation, "profile toggle requires two owned rows"));
    };
    let before = context.read().await?;
    let original = disabled(context, target).await?;
    let peer_flag = disabled(context, peer).await?;
    let expected = operation == "disable";
    let result = transition(context, operation, target, peer, peer_flag, &before, expected).await;
    let cleanup = async {
        let restore = if original { "disable" } else { "enable" };
        context.call(restore, &[("numbers", target.clone())]).await?;
        if disabled(context, target).await? != original
            || disabled(context, peer).await? != peer_flag
            || !unchanged_properties(&before, &context.read().await?, target)
        {
            return Err(context.mismatch(operation, "profile toggle did not restore its target and peer"));
        }
        Ok(())
    }
    .await;
    match (result, cleanup) {
        (Err(first), Err(second)) => {
            context.failed(second);
            Err(first)
        }
        (Err(error), _) | (_, Err(error)) => Err(error),
        (Ok(()), Ok(())) => {
            context.mutation(operation, 6, ["numbers"]);
            Ok(())
        }
    }
}

/// An accepted request must change its getter and preserve the independent profile.
async fn transition(
    context: &mut Context<'_>,
    operation: &str,
    target: &str,
    peer: &str,
    peer_flag: bool,
    before: &[Row],
    expected: bool,
) -> Result<(), CommandFailure> {
    let opposite = if expected { "enable" } else { "disable" };
    context.call(opposite, &[("numbers", target.into())]).await?;
    if disabled(context, target).await? == expected {
        return Err(context.mismatch(operation, "profile did not enter the opposite disabled state"));
    }
    if !unchanged_properties(before, &context.read().await?, target) {
        return Err(context.mismatch(
            operation,
            "opposite flag preparation changed unrelated profile properties",
        ));
    }
    let reply = context.call(operation, &[("numbers", target.into())]).await?;
    if !reply.rows.is_empty() || !reply.completion.is_empty() {
        return Err(context.mismatch(operation, "profile toggle returned an unexpected response"));
    }
    let after = context.read().await?;
    if disabled(context, target).await? != expected
        || disabled(context, peer).await? != peer_flag
        || find(&after, peer) != find(before, peer)
        || !unchanged_properties(before, &after, target)
    {
        return Err(context.mismatch(operation, "profile toggle did not change its flag or preserve its peer"));
    }
    Ok(())
}

/// Only the target's disabled column may change, including native omission versus false.
/// The caller independently verifies its scalar flag; all other rows remain exact.
fn unchanged_properties(before: &[Row], after: &[Row], target: &str) -> bool {
    if find(before, target).is_none() || find(after, target).is_none() {
        return false;
    }
    let normalize = |rows: &[Row]| {
        rows.iter()
            .cloned()
            .map(|mut row| {
                if row.get(".id").map(String::as_str) == Some(target) {
                    row.remove("disabled");
                }
                row
            })
            .collect::<Vec<_>>()
    };
    normalize(before) == normalize(after)
}

/// Reject missing, malformed and nonboolean scalar flags instead of assuming defaults.
async fn disabled(context: &mut Context<'_>, id: &str) -> Result<bool, CommandFailure> {
    let reply = context
        .call("get", &[("number", id.into()), ("value-name", "disabled".into())])
        .await?;
    if !reply.rows.is_empty() || reply.completion.len() != 1 {
        return Err(context.mismatch("get", "profile disabled getter returned an unexpected response"));
    }
    let value = match reply.completion.get("ret").map(String::as_str) {
        Some("true" | "yes") => true,
        Some("false" | "no") => false,
        _ => return Err(context.mismatch("get", "profile disabled getter returned no boolean flag")),
    };
    let entry = context.entry("get");
    entry.assertions += 1;
    entry.verified_properties.insert("disabled".into());
    entry.exercise = CommandExercise::Read { rows: 1 };
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toggles_cannot_rename_or_remove_their_target() {
        let row = |name: &str, flag: &str| {
            Row::from([
                (".id".into(), "*1".into()),
                ("name".into(), name.into()),
                ("disabled".into(), flag.into()),
            ])
        };
        let before = [row("owned", "false")];
        assert!(unchanged_properties(&before, &[row("owned", "true")], "*1"));
        assert!(!unchanged_properties(&before, &[row("renamed", "true")], "*1"));
        assert!(!unchanged_properties(&before, &[], "*1"));
        assert!(!unchanged_properties(&[], &before, "*1"));
        let mut omitted = row("owned", "false");
        omitted.remove("disabled");
        assert!(unchanged_properties(&[omitted], &before, "*1"));
        let mut peer = row("peer", "false");
        peer.insert(".id".into(), "*2".into());
        let mut changed_peer = peer.clone();
        changed_peer.insert("disabled".into(), "true".into());
        assert!(!unchanged_properties(
            &[before[0].clone(), peer],
            &[row("owned", "true"), changed_peer],
            "*1"
        ));
    }
}
