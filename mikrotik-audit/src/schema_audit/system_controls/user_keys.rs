// SPDX-License-Identifier: MIT OR Apache-2.0

//! Populate native public/private user-key tables while preserving independent ownership.

use core::time::Duration;

use mikrotik_client::RawCallResult;
use mikrotik_types::api::user::SshKey;
use mikrotik_types::api::user::SshPrivateKey;
use mikrotik_types::api::user::User;
use tokio::time::timeout;

use super::super::peers::record;
use super::Context;
use super::call;
use super::mismatch;
use super::ssh;
use crate::Error;
use crate::Result;

/// Public and private tables require separate native selectors and cleanup.
const MENUS: [&str; 2] = ["/user/ssh-keys", "/user/ssh-keys/private"];
/// Names are proven absent before either owned account is created.
const USERS: [&str; 2] = ["audit-key-primary", "audit-key-peer"];
/// Private account input never enters logs, captures or errors.
const PASSWORD: &str = "audit-private-key-fixture-password";
/// Key subsystem initialization may outlast ordinary reads under software emulation.
const DEADLINE: Duration = Duration::from_secs(60);

/// Preserve every baseline account and key row, including on decoding failure.
pub(super) async fn exercise(context: &mut Context<'_>) -> Result<()> {
    let accounts = context.read::<User>("/user/print").await?;
    let files = context.files().await?;
    if accounts.iter().any(owned_user) || files.iter().any(ssh::owned) {
        return Err(mismatch(MENUS[0], "reserved user-key identities already exist"));
    }
    let mut baseline_keys = Vec::new();
    for menu in MENUS {
        baseline_keys.push(keys(context, menu).await?);
    }
    let pairs = ssh::prepare_key_files(context).await;
    let mut completed = Vec::new();
    let primary = match pairs {
        Ok(pairs) => populate(context, &pairs, &mut completed).await,
        Err(error) => Err(error),
    };
    let accounts_cleanup = async {
        remove_accounts(context, &accounts).await?;
        for (menu, before) in MENUS.iter().zip(&baseline_keys) {
            if keys(context, menu).await? != *before {
                return Err(mismatch(
                    &format!("{menu}/remove"),
                    "account cleanup left changed key inventory",
                ));
            }
        }
        Ok(())
    }
    .await;
    let files_cleanup = ssh::cleanup(context, &files).await;
    if accounts_cleanup.is_ok() && files_cleanup.is_ok() {
        if !completed.is_empty() {
            context.verified("/user/expire-password", 3, &["numbers"]);
        }
        for menu in completed {
            context.verified(&format!("{menu}/import"), 3, &["user"]);
            context.verified(&format!("{menu}/remove"), 4, &["numbers"]);
        }
    }
    match (primary, accounts_cleanup, files_cleanup) {
        (Ok(()), Ok(()), Ok(())) => Ok(()),
        (first, second, third) => {
            let mut failures = [first.err(), second.err(), third.err()].into_iter().flatten();
            let Some(first) = failures.next() else {
                return Err(mismatch(MENUS[0], "missing user-key failure"));
            };
            for error in failures {
                context.retain(MENUS[0], &error);
            }
            Err(first)
        }
    }
}

/// Separate native pairs and owners prevent one import from substituting for another.
async fn populate(
    context: &mut Context<'_>,
    pairs: &[ssh::OwnedKeyFiles; 2],
    completed: &mut Vec<&'static str>,
) -> Result<()> {
    for user in USERS {
        call(
            &context.client,
            "/user/add",
            &[
                ("name", Some(user)),
                ("group", Some("full")),
                ("password", Some(PASSWORD)),
                ("disabled", Some("yes")),
            ],
        )
        .await?;
    }
    expire(context).await?;
    for menu in MENUS {
        let before = keys(context, menu).await?;
        let command = format!("{menu}/import");
        for (user, pair) in USERS.iter().zip(pairs) {
            let argument = if menu.ends_with("/private") {
                "private-key-file"
            } else {
                "public-key-file"
            };
            let filename = if menu.ends_with("/private") {
                &pair.private
            } else {
                &pair.public
            };
            let mut attrs = vec![(argument, Some(filename.as_str())), ("user", Some(*user))];
            // Legacy private import requires both native halves, unlike v7.
            if menu.ends_with("/private") && context.version.starts_with("6.") {
                attrs.push(("public-key-file", Some(pair.public.as_str())));
            }
            bounded(context, &command, &attrs).await?;
        }
        let imported = keys(context, menu).await?;
        for user in USERS {
            owned_key(&imported, user, &command)?;
        }
        let unchanged: Vec<_> = imported.iter().filter(|key| !owned_key_user(key)).cloned().collect();
        if unchanged != before {
            return Err(mismatch(&command, "import changed baseline keys"));
        }
        let primary = owned_key(&imported, USERS[0], &command)?
            .id
            .as_ref()
            .ok_or_else(|| mismatch(&command, "primary key has no native ID"))?
            .to_string();
        let peer = owned_key(&imported, USERS[1], &command)?.clone();
        let remove = format!("{menu}/remove");
        bounded(context, &remove, &[("numbers", Some(&primary))]).await?;
        let after = keys(context, menu).await?;
        if after.iter().any(|row| row.user.as_deref() == Some(USERS[0]))
            || owned_key(&after, USERS[1], &remove)? != &peer
        {
            return Err(mismatch(
                &remove,
                "primary removal did not preserve the exact independent peer",
            ));
        }
        let id = peer
            .id
            .as_ref()
            .ok_or_else(|| mismatch(&remove, "peer key has no native ID"))?
            .to_string();
        bounded(context, &remove, &[("numbers", Some(&id))]).await?;
        if keys(context, menu).await? != before {
            return Err(mismatch(&remove, "key deletion did not restore complete baseline"));
        }
        completed.push(menu);
    }
    Ok(())
}

/// Expiring one owned account must change only its expiry flag and preserve its peer.
async fn expire(context: &mut Context<'_>) -> Result<()> {
    let command = "/user/expire-password";
    let before = context.read::<User>("/user/print").await?;
    let primary = before
        .iter()
        .find(|row| row.name.as_deref() == Some(USERS[0]))
        .ok_or_else(|| mismatch(command, "owned expiry account missing"))?;
    if primary.expired != Some(false) {
        return Err(mismatch(
            command,
            "owned account did not start with an unexpired password",
        ));
    }
    let id = primary
        .id
        .as_ref()
        .ok_or_else(|| mismatch(command, "expiry account has no ID"))?
        .to_string();
    call(&context.client, command, &[("numbers", Some(&id))]).await?;
    let after = context.read::<User>("/user/print").await?;
    if !expired_only(&before, &after, &id) {
        return Err(mismatch(
            command,
            "expiry did not change only the selected account flag",
        ));
    }
    Ok(())
}

/// Whole typed inventories reject ignored selectors, missing rows and unrelated changes.
fn expired_only(before: &[User], after: &[User], id: &str) -> bool {
    let mut expected = before.to_vec();
    let Some(primary) = expected
        .iter_mut()
        .find(|row| row.id.as_ref().is_some_and(|actual| actual.as_str() == id))
    else {
        return false;
    };
    if primary.expired != Some(false) {
        return false;
    }
    primary.expired = Some(true);
    after == expected
}

/// Strictly decode metadata; private key material is never requested for capture.
async fn keys(context: &mut Context<'_>, menu: &str) -> Result<Vec<SshKey>> {
    let command = format!("{menu}/print");
    let raw = bounded(context, &command, &[]).await?;
    if menu.ends_with("/private") {
        let rows = record::<SshPrivateKey>(&mut context.report, context.version, &command, &raw.rows)?;
        Ok(rows
            .into_iter()
            .map(|key| SshKey {
                id: key.id,
                user: key.user,
                key_type: key.key_type,
                dsa: key.dsa,
                rsa: key.rsa,
                bits: key.bits,
                key_owner: key.key_owner,
                info: key.info,
                fingerprint: None,
                key: None,
            })
            .collect())
    } else {
        record::<SshKey>(&mut context.report, context.version, &command, &raw.rows)
    }
}

/// Require a unique actual key association with a native ID.
fn owned_key<'a>(keys: &'a [SshKey], user: &str, command: &str) -> Result<&'a SshKey> {
    let mut found = keys.iter().filter(|key| key.user.as_deref() == Some(user));
    let key = found
        .next()
        .ok_or_else(|| mismatch(command, "owned key association missing"))?;
    if found.next().is_some() || key.id.is_none() {
        return Err(mismatch(command, "owned key association is ambiguous or lacks an ID"));
    }
    Ok(key)
}

/// Limit key ownership to users proven absent before setup.
fn owned_key_user(key: &SshKey) -> bool {
    key.user.as_deref().is_some_and(|user| USERS.contains(&user))
}

/// Limit account ownership to names proven absent before setup.
fn owned_user(user: &User) -> bool {
    user.name.as_deref().is_some_and(|name| USERS.contains(&name))
}

/// Owned account deletion also clears any keys surviving a failed import/readback.
async fn remove_accounts(context: &mut Context<'_>, before: &[User]) -> Result<()> {
    let users = context.read::<User>("/user/print").await?;
    for user in users.iter().filter(|user| owned_user(user)) {
        let id = user
            .id
            .as_ref()
            .ok_or_else(|| mismatch("/user/remove", "owned account has no native ID"))?
            .to_string();
        call(&context.client, "/user/remove", &[("numbers", Some(&id))]).await?;
    }
    if context.read::<User>("/user/print").await? != before {
        return Err(mismatch("/user/remove", "account cleanup changed baseline users"));
    }
    Ok(())
}

/// Bound native key operations separately while retaining their exact command path.
async fn bounded(context: &Context<'_>, command: &str, attrs: &[(&str, Option<&str>)]) -> Result<RawCallResult> {
    timeout(DEADLINE, context.client.call_with_completion(command, attrs))
        .await
        .map_err(|_| Error::CommandTimeout {
            command: command.into(),
            duration: DEADLINE,
        })?
        .map_err(Error::Client)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_key_payload_is_decoded_but_never_logged_or_serialized() {
        let key: SshKey = serde_json::from_str(r#"{"key":"fixture-payload","key-type":"ed25519"}"#).unwrap();
        assert!(key.key.is_some());
        assert!(!format!("{key:?}").contains("fixture-payload"));
        assert!(serde_json::to_value(&key).unwrap().get("key").is_none());
    }

    #[test]
    fn expiry_requires_one_selected_transition_and_an_unchanged_peer() {
        let primary = User {
            id: Some("*2".parse().unwrap()),
            name: Some(USERS[0].into()),
            expired: Some(false),
            ..User::default()
        };
        let peer = User {
            id: Some("*3".parse().unwrap()),
            name: Some(USERS[1].into()),
            expired: Some(false),
            ..User::default()
        };
        let before = vec![primary, peer];
        assert!(!expired_only(&before, &before, "*2"));
        let mut after = before.clone();
        after[0].expired = Some(true);
        assert!(expired_only(&before, &after, "*2"));
        assert!(!expired_only(&before, &after, "*3"));
        after[1].expired = Some(true);
        assert!(!expired_only(&before, &after, "*2"));
        after[1].expired = Some(false);
        after[0].group = Some("read".into());
        assert!(!expired_only(&before, &after, "*2"));
    }

    #[test]
    fn owned_associations_require_unique_native_ids_and_the_correct_owner() {
        let primary = SshKey {
            id: Some("*1".parse().unwrap()),
            user: Some(USERS[0].into()),
            ..SshKey::default()
        };
        let peer = SshKey {
            id: Some("*2".parse().unwrap()),
            user: Some(USERS[1].into()),
            ..SshKey::default()
        };
        assert!(owned_key(&[primary.clone(), peer.clone()], USERS[0], MENUS[0]).is_ok());
        assert!(owned_key(&[peer], USERS[0], MENUS[0]).is_err());
        assert!(owned_key(&[primary.clone(), primary.clone()], USERS[0], MENUS[0]).is_err());
        let without_id = SshKey { id: None, ..primary };
        assert!(owned_key(&[without_id], USERS[0], MENUS[0]).is_err());
    }
}
