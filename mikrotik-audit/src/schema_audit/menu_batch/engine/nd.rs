// SPDX-License-Identifier: MIT OR Apache-2.0

//! Exercise explicit NAT64 advertisements without emitting packets from owned disabled rows.

use super::Context;
use super::find;
use super::operations::change;
use crate::schema_audit::inventory::CommandExercise;
use crate::schema_audit::inventory::CommandFailure;
use crate::schema_audit::menu_batch::MenuFamily;
use crate::schema_audit::scalar_wire::nd_prefix_list_matches;

/// Check every documented prefix size, a prefix list, scalar rendering, and independent row invariance.
pub(super) async fn exercise(context: &mut Context<'_>, owned: &[String]) -> Result<(), CommandFailure> {
    if context.family != MenuFamily::Ipv6Nd || !context.version.starts_with("7.") {
        return Ok(());
    }
    let before = context.read().await?;
    let id = &owned[0];
    let original = find(&before, id)
        .ok_or_else(|| context.mismatch("set", "owned ND row is missing"))?
        .get("pref64")
        .cloned();
    for value in [
        "2001:db8::/32",
        "2001:db8:100::/40",
        "2001:db8:100::/48",
        "2001:db8:100:200::/56",
        "2001:db8:100:200::/64",
        "64:ff9b::/96",
        "64:ff9b::/96,2001:db8:100:200::/64",
    ] {
        change(context, id, &[("pref64", value.into())]).await?;
        let rows = context.read().await?;
        let mut expected = before.clone();
        let first = expected
            .iter_mut()
            .find(|row| row.get(".id") == Some(id))
            .ok_or_else(|| context.mismatch("set", "owned ND row disappeared"))?;
        first.insert("pref64".into(), value.into());
        if rows != expected {
            return Err(context.mismatch("set", "PREF64 changed an independent row or another field"));
        }
        let reply = context
            .call("get", &[("number", id.clone()), ("value-name", "pref64".into())])
            .await?;
        if !reply.rows.is_empty()
            || !reply
                .completion
                .get("ret")
                .is_some_and(|scalar| nd_prefix_list_matches("/ipv6/nd/get", "pref64", scalar, value))
        {
            return Err(context.mismatch("get", "PREF64 getter differs from its configured prefix list"));
        }
        let getter = context.entry("get");
        getter.returned_properties.insert("pref64".into());
        getter.verified_properties.insert("pref64".into());
        getter.assertions += 2;
        getter.exercise = CommandExercise::Read { rows: 1 };
    }
    if ["7.23", "7.24", "7.25"]
        .iter()
        .any(|release| context.version.starts_with(release))
    {
        context
            .call("unset", &[("numbers", id.clone()), ("value-name", "pref64".into())])
            .await?;
        let rows = context.read().await?;
        let mut expected = before.clone();
        expected
            .iter_mut()
            .find(|row| row.get(".id") == Some(id))
            .ok_or_else(|| context.mismatch("unset", "owned ND row disappeared"))?
            .remove("pref64");
        if rows != expected {
            return Err(context.mismatch("unset", "PREF64 was not cleared without changing other fields"));
        }
        context.mutation("unset", 2, ["numbers", "value-name"]);
    }
    context
        .call(
            "set",
            &[("numbers", id.clone()), ("pref64", original.unwrap_or_default())],
        )
        .await?;
    if context.read().await? != before {
        return Err(context.mismatch("set", "PREF64 and the complete ND inventory were not restored"));
    }
    context.mutation("set", 2, ["numbers", "pref64"]);
    Ok(())
}
