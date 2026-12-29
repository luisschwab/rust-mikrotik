// SPDX-License-Identifier: MIT OR Apache-2.0

//! Check reset flags against persistent users, restored defaults, and backup files.

use std::collections::BTreeSet;

use super::Client;
use super::CommandFailure;
use super::CoreResult;
use super::Row;
use super::bounded_call;
use super::mismatch;

/// A disabled account tests keep-users without introducing usable credentials.
const USER_MARKER: &str = "audit-lifecycle-user";
/// The command whose flag postconditions this fixture verifies.
const COMMAND: &str = "/system/reset-configuration";

/// Preserve the existing backup names so skip-backup can be checked after reset.
pub(super) struct ResetFixture {
    /// Existing backups are allowed; reset must not create another one.
    backups: BTreeSet<String>,
}

impl ResetFixture {
    /// Seed an account independently of the administrator used to reconnect.
    pub(super) async fn prepare(client: &Client) -> CoreResult<Self, CommandFailure> {
        let existing_users = users(client).await?;
        if !marked_user(&existing_users) {
            bounded_call(
                client,
                "/user/add",
                &[
                    ("name", Some(USER_MARKER)),
                    ("group", Some("read")),
                    ("disabled", Some("yes")),
                    // RouterOS requires this argument even for a disabled account.
                    ("password", Some("")),
                ],
            )
            .await?;
        }
        if !marked_user(&users(client).await?) {
            return Err(mismatch(COMMAND, "disabled reset marker user was absent after setup"));
        }
        Ok(Self {
            backups: backups(client).await?,
        })
    }

    /// All three flags need observable state, rather than command acceptance alone.
    pub(super) async fn verify(&self, client: &Client) -> CoreResult<usize, CommandFailure> {
        if !marked_user(&users(client).await?) {
            return Err(mismatch(
                COMMAND,
                "keep-users did not preserve the disabled marker account",
            ));
        }
        let defaults = bounded_call(
            client,
            "/ip/dhcp-client/print",
            &[(".proplist", Some("interface,disabled"))],
        )
        .await?;
        if !restored_dhcp_default(&defaults) {
            return Err(mismatch(
                COMMAND,
                "no-defaults=no did not restore an enabled default DHCP client",
            ));
        }
        if self.backups != backups(client).await? {
            return Err(mismatch(
                COMMAND,
                "skip-backup=yes did not preserve the existing backup file set",
            ));
        }
        Ok(3)
    }
}

/// Read public account metadata only; never request password values.
async fn users(client: &Client) -> CoreResult<Vec<Row>, CommandFailure> {
    bounded_call(client, "/user/print", &[(".proplist", Some("name,group,disabled"))]).await
}

/// The marker must remain disabled and retain its limited group.
fn marked_user(rows: &[Row]) -> bool {
    rows.iter().any(|row| {
        row.get("name").is_some_and(|name| name == USER_MARKER)
            && row.get("group").is_some_and(|group| group == "read")
            && row.get("disabled").is_some_and(|disabled| disabled == "true")
    })
}

/// CHR defaults provide an enabled DHCP client on its management interface.
fn restored_dhcp_default(rows: &[Row]) -> bool {
    rows.iter().any(|row| {
        row.get("interface").is_some_and(|interface| interface == "ether1")
            && row.get("disabled").is_some_and(|disabled| disabled == "false")
    })
}

/// Read filenames without requesting potentially sensitive file contents.
async fn backups(client: &Client) -> CoreResult<BTreeSet<String>, CommandFailure> {
    let rows = bounded_call(client, "/file/print", &[(".proplist", Some("name,type"))]).await?;
    Ok(backup_names(&rows))
}

/// Match both `RouterOS` backup types and their filename extension.
fn backup_names(rows: &[Row]) -> BTreeSet<String> {
    rows.iter()
        .filter_map(|row| {
            let name = row.get("name")?;
            (name.ends_with(".backup") || row.get("type").is_some_and(|kind| kind == "backup")).then(|| name.clone())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(values: &[(&str, &str)]) -> Row {
        values
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect()
    }

    #[test]
    fn kept_user_must_be_disabled_and_in_the_expected_group() {
        let mut marker = row(&[("name", USER_MARKER), ("group", "read"), ("disabled", "true")]);
        assert!(marked_user(&[marker.clone()]));
        marker.insert("disabled".to_owned(), "false".to_owned());
        assert!(!marked_user(&[marker.clone()]));
        marker.insert("disabled".to_owned(), "true".to_owned());
        marker.insert("group".to_owned(), "full".to_owned());
        assert!(!marked_user(&[marker]));
        assert!(!marked_user(&[]));
    }

    #[test]
    fn reset_defaults_and_backup_checks_reject_missing_or_changed_state() {
        let mut dhcp = row(&[("interface", "ether1"), ("disabled", "false")]);
        assert!(restored_dhcp_default(&[dhcp.clone()]));
        dhcp.insert("disabled".to_owned(), "true".to_owned());
        assert!(!restored_dhcp_default(&[dhcp]));
        assert!(!restored_dhcp_default(&[]));
        let before = [row(&[("name", "existing.backup"), ("type", "backup")])];
        let after = [before[0].clone(), row(&[("name", "auto.backup"), ("type", "backup")])];
        assert_ne!(backup_names(&before), backup_names(&after));
        assert!(backup_names(&[row(&[("name", "notes.txt"), ("type", "text")])]).is_empty());
    }
}
