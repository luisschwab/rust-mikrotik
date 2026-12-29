// SPDX-License-Identifier: MIT OR Apache-2.0

//! Wi-Fi reset clears local configuration without accepting row-field overrides.

use super::super::Context;
use super::super::find;
use super::super::matches_fields;
use super::super::operations::change;
use crate::schema_audit::inventory::CommandFailure;

/// Retain unbound radio identity, force a new SSID, then prove reset clears it.
pub(super) async fn exercise(context: &mut Context<'_>, owned: &[String]) -> Result<(), CommandFailure> {
    let id = &owned[0];
    let baseline_args = [("numbers", id.clone())];
    // Passing name/radio-mac as reset overrides invokes a different selector
    // dialect on the head release. The numbers-only reset preserves both.
    context.call("reset", &baseline_args).await?;
    let baseline = context.read().await?;
    let baseline_ssid = find(&baseline, id)
        .and_then(|row| row.get("configuration.ssid"))
        .cloned();
    let changed = "audit-batch-reset-nondefault";
    if baseline_ssid.as_deref() == Some(changed) {
        return Err(context.mismatch("reset", "Wi-Fi SSID fixture equals its reset default"));
    }
    change(context, id, &[("configuration.ssid", changed.into())]).await?;
    context.call("reset", &baseline_args).await?;
    let after = context.read().await?;
    if !find(&after, id).is_some_and(|row| row.get("configuration.ssid") == baseline_ssid.as_ref()) {
        return Err(context.mismatch("reset", "Wi-Fi local SSID did not return to the observed reset default"));
    }
    for (index, id) in owned.iter().enumerate() {
        let identity: Vec<_> = context
            .attributes(index)
            .into_iter()
            .filter(|(field, _)| matches!(*field, "name" | "radio-mac"))
            .collect();
        if !matches_fields(context.family, &after, id, &identity) {
            return Err(context.mismatch("reset", "Wi-Fi reset changed an owned interface or radio identity"));
        }
    }
    if find(&baseline, &owned[1])
        .zip(find(&after, &owned[1]))
        .is_none_or(|(before, after)| before != after)
    {
        return Err(context.mismatch("reset", "Wi-Fi reset changed the independent peer row"));
    }
    context.mutation("reset", 4, ["numbers"]);
    Ok(())
}
