// SPDX-License-Identifier: MIT OR Apache-2.0

//! Password creation is proved by authenticating to the same owned guest.

use mikrotik_client::Client;
use mikrotik_common::row::Row;
use mikrotik_types::api::system::Identity;
use mikrotik_types::target::Credentials;
use tokio::time::timeout;

use super::CALL_TIMEOUT;
use super::Context;
use super::find;
use crate::Error;
use crate::schema_audit::inventory::CommandFailure;
use crate::schema_audit::inventory::CommandFailureKind;
use crate::schema_audit::inventory::failure;
use crate::schema_audit::peers::record;

/// Temporarily activate only the returned account ID, then always restore its disabled state.
pub(super) async fn password(
    context: &mut Context<'_>,
    id: &str,
    name: &str,
    password: &str,
) -> Result<(), CommandFailure> {
    let before = context.read().await?;
    context.call("enable", &[("numbers", id.into())]).await?;
    let result = authenticate(context, name, password).await;
    let restore = async {
        context.call("disable", &[("numbers", id.into())]).await?;
        let after = context.read().await?;
        let target = find(&after, id).ok_or_else(|| context.mismatch("add", "authenticated account disappeared"))?;
        if target.get("disabled").is_none_or(|value| value != "true")
            || before
                .iter()
                .filter(|row| row.get(".id").is_none_or(|value| value != id))
                .any(|row| !after.iter().any(|peer| same_peer_configuration(row, peer)))
        {
            return Err(context.mismatch(
                "add",
                "password proof failed to restore owned account and independent rows",
            ));
        }
        Ok(())
    }
    .await;
    if let Err(error) = result {
        if let Err(restore_error) = restore {
            context.failed(restore_error);
        }
        return Err(error);
    }
    restore
}

/// A positive API read after login proves credentials and compares this guest's identity.
async fn authenticate(context: &mut Context<'_>, name: &str, password: &str) -> Result<(), CommandFailure> {
    let command = "/system/identity/print";
    let expected = context.call_path(command, &[]).await?.rows;
    let config = context
        .client
        .config()
        .clone()
        .with_credentials(Credentials::new(name, Some(password.into())));
    context.calls += 1;
    let client = timeout(CALL_TIMEOUT, Client::connect(config))
        .await
        .map_err(|_| deadline("/login", "owned password authentication deadline exceeded"))?
        .map_err(|error| failure("/login", &error))?;
    context.calls += 1;
    let rows = timeout(CALL_TIMEOUT, client.call(command, &[]))
        .await
        .map_err(|_| deadline(command, "authenticated identity read deadline exceeded"))?
        .map_err(|error| failure(command, &error))?;
    record::<Identity>(&mut context.report, context.version, command, &rows).map_err(|error| match error {
        Error::Client(error) => failure(command, &error),
        _ => CommandFailure {
            command: command.into(),
            kind: CommandFailureKind::Decoding,
            message: "authenticated identity failed strict decoding".into(),
        },
    })?;
    if rows != expected {
        return Err(context.mismatch("add", "authenticated identity does not match the owned guest"));
    }
    Ok(())
}

/// Timeouts retain the actual login or read command rather than the surrounding constructor.
fn deadline(command: &str, message: &str) -> CommandFailure {
    CommandFailure {
        command: command.into(),
        kind: CommandFailureKind::Timeout,
        message: message.into(),
    }
}

/// Other concurrent menu sessions legitimately update the administrator's login timestamp.
/// All configuration fields and row identity must still match in both directions.
fn same_peer_configuration(before: &Row, after: &Row) -> bool {
    before
        .iter()
        .filter(|(field, _)| field.as_str() != "last-logged-in")
        .eq(after.iter().filter(|(field, _)| field.as_str() != "last-logged-in"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concurrent_login_timestamps_do_not_hide_peer_configuration_changes() {
        let before = Row::from([
            (".id".into(), "*1".into()),
            ("name".into(), "admin".into()),
            ("disabled".into(), "false".into()),
        ]);
        let mut after = before.clone();
        after.insert("last-logged-in".into(), "2026-10-07 11:18:48".into());
        assert!(same_peer_configuration(&before, &after));
        after.insert("disabled".into(), "true".into());
        assert!(!same_peer_configuration(&before, &after));
        after.insert("disabled".into(), "false".into());
        after.insert("group".into(), "read".into());
        assert!(!same_peer_configuration(&before, &after));
    }
}
