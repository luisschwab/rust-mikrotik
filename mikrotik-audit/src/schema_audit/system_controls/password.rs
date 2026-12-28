// SPDX-License-Identifier: MIT OR Apache-2.0

//! A password acknowledgement counts only after both old and new logins prove the change.

use mikrotik_types::api::user::User;
use mikrotik_types::target::DeviceTarget;

use super::Context;
use super::call;
use super::connect;
use super::mismatch;
use crate::Error;
use crate::Result;

/// Fixed private fixture input is never printed or included in evidence.
const PASSWORD: &str = "audit-owned-password-transition";
/// Native current-account password operation.
const COMMAND: &str = "/password";

/// Restore credentials after every outcome, including failed login assertions.
pub(super) async fn exercise(context: &mut Context<'_>) -> Result<()> {
    let before = context.read::<User>("/user/print").await?;
    let old = context.target.credentials.password.as_deref().unwrap_or("");
    let original = context.client.clone();
    call(
        &original,
        COMMAND,
        &[
            ("old-password", Some(old)),
            ("new-password", Some(PASSWORD)),
            ("confirm-new-password", Some(PASSWORD)),
        ],
    )
    .await?;
    let mut changed_target = context.target.clone();
    changed_target.credentials.password = Some(PASSWORD.into());
    let primary = verify(context, &changed_target, &before).await;
    let cleanup = restore(context, &changed_target, &before).await;
    match (primary, cleanup) {
        (Ok(()), Ok(())) => {
            context.verified(COMMAND, 5, &["old-password", "new-password", "confirm-new-password"]);
            Ok(())
        }
        (Err(first), Err(second)) => {
            context.retain(COMMAND, &first);
            Err(second)
        }
        (Err(error), _) | (_, Err(error)) => Err(error),
    }
}

/// Authentication rejection must be genuine; transport failures cannot stand in for it.
async fn verify(context: &mut Context<'_>, changed: &DeviceTarget, before: &[User]) -> Result<()> {
    match connect(&context.target).await {
        Err(Error::Client(error)) if error.is_authentication_failure() => {}
        Err(error) => return Err(error),
        Ok(_) => return Err(mismatch(COMMAND, "old credentials still authenticate after change")),
    }
    context.client = connect(changed).await?;
    let after = context.read::<User>("/user/print").await?;
    if !same_accounts(before, &after) {
        return Err(mismatch(COMMAND, "password change modified account identity or policy"));
    }
    Ok(())
}

/// The original authenticated session can restore state even if a new-login assertion failed.
async fn restore(context: &mut Context<'_>, changed: &DeviceTarget, before: &[User]) -> Result<()> {
    let client = context.client.clone();
    let old = context.target.credentials.password.as_deref().unwrap_or("");
    call(
        &client,
        COMMAND,
        &[
            ("old-password", Some(PASSWORD)),
            ("new-password", Some(old)),
            ("confirm-new-password", Some(old)),
        ],
    )
    .await?;
    context.client = connect(&context.target).await?;
    if !same_accounts(before, &context.read::<User>("/user/print").await?) {
        return Err(mismatch(
            COMMAND,
            "restored credentials changed account identity or policy",
        ));
    }
    match connect(changed).await {
        Err(Error::Client(error)) if error.is_authentication_failure() => Ok(()),
        Err(error) => Err(error),
        Ok(_) => Err(mismatch(
            COMMAND,
            "fixture credentials still authenticate after restoration",
        )),
    }
}

/// A first password clears forced expiry; login timestamps may advance.
/// Account identity, policy and every other decoded property must survive.
fn same_accounts(before: &[User], after: &[User]) -> bool {
    if before.len() != after.len() {
        return false;
    }
    before.iter().zip(after).all(|(before, after)| {
        let mut before = before.clone();
        let mut after = after.clone();
        if before.expired == Some(true) {
            before.expired = Some(false);
        }
        before.last_logged_in = None;
        after.last_logged_in = None;
        before == after
    })
}

#[cfg(test)]
mod tests {
    use core::slice;

    use super::*;

    #[test]
    fn login_activity_cannot_hide_changed_account_policy_or_identity() {
        let before: User =
            serde_json::from_value(serde_json::json!({".id":"*1", "name":"admin", "group":"full", "disabled":"false"}))
                .unwrap();
        let mut after = before.clone();
        assert!(same_accounts(slice::from_ref(&before), slice::from_ref(&after)));
        let mut expired = before.clone();
        expired.expired = Some(true);
        after.expired = Some(false);
        assert!(same_accounts(&[expired.clone()], slice::from_ref(&after)));
        assert!(!same_accounts(&[expired.clone()], &[expired]));
        after.expired = before.expired;
        after.group = Some("read".into());
        assert!(!same_accounts(slice::from_ref(&before), &[after]));
        assert!(!same_accounts(&[before], &[]));
    }
}
