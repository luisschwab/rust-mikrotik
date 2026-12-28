// SPDX-License-Identifier: MIT OR Apache-2.0

//! License ID regeneration is restricted to an actual fresh free-license CHR.

use mikrotik_types::api::system::License;
use mikrotik_types::api::system::Resource;

use super::Context;
use super::call;
use super::mismatch;
use crate::Result;

/// Paid or trial licenses never satisfy the disposable fixture precondition.
pub(super) async fn exercise(context: &mut Context<'_>) -> Result<()> {
    let before = context.read::<License>("/system/license/print").await?;
    let resources = context.read::<Resource>("/system/resource/print").await?;
    let [resource] = resources.as_slice() else {
        return Err(mismatch(
            "/system/license/generate-new-id",
            "resource is not a singleton",
        ));
    };
    let [license] = before.as_slice() else {
        return Err(mismatch(
            "/system/license/generate-new-id",
            "license is not a singleton",
        ));
    };
    if !resource
        .board_name
        .as_deref()
        .is_some_and(|board| board == "CHR" || board.starts_with("CHR "))
        || !free(license)
    {
        return Err(mismatch(
            "/system/license/generate-new-id",
            "fresh free-license CHR precondition not met",
        ));
    }
    call(&context.client, "/system/license/generate-new-id", &[]).await?;
    let after = context.read::<License>("/system/license/print").await?;
    let [after] = after.as_slice() else {
        return Err(mismatch(
            "/system/license/generate-new-id",
            "post-operation license is not a singleton",
        ));
    };
    if !regenerated(license, after) {
        return Err(mismatch(
            "/system/license/generate-new-id",
            "system ID did not change while preserving the free license",
        ));
    }
    context.verified("/system/license/generate-new-id", 3, &[]);
    Ok(())
}

/// Both the free level and an actual nonempty system ID are mandatory.
fn free(license: &License) -> bool {
    license.level.as_deref() == Some("free") && license.system_id.as_ref().is_some_and(|id| !id.is_empty())
}

/// An empty or unchanged ID cannot establish regeneration.
fn regenerated(before: &License, after: &License) -> bool {
    if !free(before) || !free(after) || before.system_id == after.system_id {
        return false;
    }
    let mut after = after.clone();
    after.system_id.clone_from(&before.system_id);
    &after == before
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_changed_nonempty_ids_on_free_licenses_satisfy_regeneration() {
        let before = License {
            level: Some("free".into()),
            system_id: Some("old-owned-id".into()),
            ..License::default()
        };
        let mut after = before.clone();
        assert!(!regenerated(&before, &after));
        after.system_id = Some("new-owned-id".into());
        assert!(regenerated(&before, &after));
        after.level = Some("p1".into());
        assert!(!regenerated(&before, &after));
        after.level = Some("free".into());
        after.system_id = None;
        assert!(!regenerated(&before, &after));
    }
}
