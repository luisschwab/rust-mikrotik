// SPDX-License-Identifier: MIT OR Apache-2.0

//! Restore an encrypted owned backup and prove actual reboot plus configuration rollback.

use core::time::Duration;

use mikrotik_client::Error as ClientError;
use mikrotik_types::api::interface::Bridge;
use mikrotik_types::api::service::File;
use mikrotik_types::api::system::Resource;
use mikrotik_types::primitives::RouterOsByteSize;
use tokio::time::Instant;
use tokio::time::sleep;

use super::Context;
use super::call;
use super::connect;
use super::mismatch;
use crate::Error;
use crate::Result;

/// Reserved filename proven absent before saving.
const NAME: &str = "audit-owned-roundtrip.backup";
/// Private backup password never included in evidence.
const PASSWORD: &str = "audit-owned-backup-password";
/// Saved bridge whose comment must roll back.
const MARKER: &str = "audit-backup-saved";
/// Independent saved bridge that must survive unchanged.
const PEER: &str = "audit-backup-peer";
/// Bridge created after saving that must disappear on restore.
const LATE: &str = "audit-backup-late";
/// Native encrypted backup creation.
const SAVE: &str = "/system/backup/save";
/// Native backup restoration and reboot.
const LOAD: &str = "/system/backup/load";
/// Strict complete bridge inventory endpoint.
const BRIDGES: &str = "/interface/bridge/print";

/// Keep setup and restoration within cleanup, including reboot failures.
pub(super) async fn exercise(context: &mut Context<'_>) -> Result<()> {
    let before = context.read::<Bridge>(BRIDGES).await?;
    let files = context.files().await?;
    if before.iter().any(owned) || files.iter().any(|row| row.name.as_deref() == Some(NAME)) {
        return Err(mismatch(SAVE, "owned backup identities already exist"));
    }
    let primary = roundtrip(context).await;
    let cleanup = cleanup(context, &before, &files).await;
    match (primary, cleanup) {
        (Ok(()), Ok(())) => {
            context.verified(SAVE, 4, &["name", "password"]);
            context.verified(LOAD, 5, &["name", "password"]);
            Ok(())
        }
        (Err(first), Err(second)) => {
            context.retain(LOAD, &first);
            Err(second)
        }
        (Err(error), _) | (_, Err(error)) => Err(error),
    }
}

/// Saved and late-created objects distinguish restore from an ordinary reboot.
async fn roundtrip(context: &mut Context<'_>) -> Result<()> {
    add(context, MARKER, "saved-before-backup").await?;
    add(context, PEER, "independent-saved-peer").await?;
    let saved = context.read::<Bridge>(BRIDGES).await?;
    // Prove the saved objects have reached persistent configuration before the backup.
    // This separates an incomplete first-boot save from an actual restore failure.
    let resources = context.read::<Resource>("/system/resource/print").await?;
    let [resource] = resources.as_slice() else {
        return Err(mismatch(SAVE, "pre-save resource is not a singleton"));
    };
    let started = Instant::now();
    match call(&context.client, "/system/reboot", &[]).await {
        Ok(_) => {}
        Err(Error::Client(ClientError::Transport { .. }) | Error::CommandTimeout { .. }) => {}
        Err(error) => return Err(error),
    }
    recovered(context, resource, started, "/system/reboot").await?;
    restored(context, &saved, "/system/reboot").await?;
    let marker_id = find(&saved, MARKER)?
        .id
        .as_ref()
        .ok_or_else(|| mismatch(SAVE, "saved marker has no ID"))?
        .to_string();
    call(
        &context.client,
        SAVE,
        &[
            ("name", Some(NAME)),
            ("password", Some(PASSWORD)),
            ("encryption", Some("aes-sha256")),
        ],
    )
    .await?;
    ready_file(context).await?;
    call(
        &context.client,
        "/interface/bridge/set",
        &[("numbers", Some(&marker_id)), ("comment", Some("changed-after-backup"))],
    )
    .await?;
    add(context, LATE, "not-in-backup").await?;
    let changed = context.read::<Bridge>(BRIDGES).await?;
    if find(&changed, MARKER)?.comment.as_deref() != Some("changed-after-backup")
        || find(&changed, PEER)? != find(&saved, PEER)?
        || find(&changed, LATE)?.id.is_none()
    {
        return Err(mismatch(
            LOAD,
            "pre-restore marker or independent peer preconditions differ",
        ));
    }
    let resources = context.read::<Resource>("/system/resource/print").await?;
    let [before] = resources.as_slice() else {
        return Err(mismatch(LOAD, "pre-restore resource is not a singleton"));
    };
    let started = Instant::now();
    match call(
        &context.client,
        LOAD,
        &[("name", Some(NAME)), ("password", Some(PASSWORD))],
    )
    .await
    {
        Ok(_) => {}
        Err(Error::Client(ClientError::Transport { .. }) | Error::CommandTimeout { .. }) => {}
        Err(error) => return Err(error),
    }
    recovered(context, before, started, LOAD).await?;
    restored(context, &saved, LOAD).await?;
    Ok(())
}

/// API readiness can precede bridge initialization after a v6 restore.
/// Wait for exact complete saved rows; persistent empty or differing results still fail.
async fn restored(context: &mut Context<'_>, saved: &[Bridge], command: &str) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let rows = context.read::<Bridge>(BRIDGES).await?;
        if rows == saved {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(mismatch(
                command,
                "owned operation did not preserve the complete saved bridge inventory",
            ));
        }
        sleep(Duration::from_millis(200)).await;
    }
}

/// A fresh nonempty backup file must have its own actual filesystem ID.
async fn ready_file(context: &mut Context<'_>) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut previous = None;
    let mut stable = 0;
    let mut inspected = false;
    loop {
        let files = context.files().await?;
        let matches: Vec<_> = files.iter().filter(|row| row.name.as_deref() == Some(NAME)).collect();
        if let [row] = matches.as_slice() {
            let row = *row;
            if !inspected {
                tracing::info!(
                    backup_bytes = row.size.map(RouterOsByteSize::bytes),
                    backup_type = row.file_type.as_deref(),
                    "owned backup file metadata"
                );
                inspected = true;
            }
            if row.id.is_some()
                && row.size.is_some_and(|size| size.bytes() > 0)
                && row.file_type.as_deref() == Some("backup")
            {
                if previous.as_ref() == Some(row) {
                    stable += 1;
                } else {
                    stable = 0;
                }
                previous = Some(row.clone());
                if stable >= 3 {
                    tracing::info!(
                        backup_bytes = row.size.map(RouterOsByteSize::bytes),
                        "owned backup file became stable"
                    );
                    return Ok(());
                }
            } else {
                stable = 0;
                previous = None;
            }
        } else {
            stable = 0;
            previous = None;
        }
        if Instant::now() >= deadline {
            return Err(mismatch(
                SAVE,
                "owned backup file did not become uniquely nonempty, recognized and stable",
            ));
        }
        sleep(Duration::from_millis(200)).await;
    }
}

/// Reconnect only the same owned target, requiring an uptime discontinuity on the same version.
async fn recovered(context: &mut Context<'_>, before: &Resource, started: Instant, command: &str) -> Result<()> {
    let deadline = started + Duration::from_secs(120);
    let mut last = None;
    while Instant::now() < deadline {
        match connect(&context.target).await {
            Ok(client) => {
                context.client = client;
                match context.read::<Resource>("/system/resource/print").await {
                    Ok(rows) if matches!(rows.as_slice(), [after] if restarted(before, after, started.elapsed())) => {
                        return Ok(());
                    }
                    Ok(_) => {}
                    Err(error) => last = Some(error),
                }
            }
            Err(error) => last = Some(error),
        }
        sleep(Duration::from_millis(500)).await;
    }
    if let Some(error) = last {
        context.retain(command, &error);
    }
    Err(mismatch(
        command,
        "same-version owned operation did not establish a fresh boot",
    ))
}

/// Whole-second uptime values require a small rounding margin.
fn restarted(before: &Resource, after: &Resource, elapsed: Duration) -> bool {
    before.version.is_some()
        && before.version == after.version
        && before
            .uptime
            .as_ref()
            .zip(after.uptime.as_ref())
            .is_some_and(|(before, after)| {
                after.as_duration().saturating_add(Duration::from_secs(2))
                    < before.as_duration().saturating_add(elapsed)
            })
}

/// Native constructors select disabled bridges without attaching any real traffic.
async fn add(context: &Context<'_>, name: &str, comment: &str) -> Result<()> {
    let mac = match name {
        MARKER => "02:00:00:00:ba:01",
        PEER => "02:00:00:00:ba:02",
        LATE => "02:00:00:00:ba:03",
        _ => return Err(mismatch(SAVE, "bridge name is outside the owned fixture")),
    };
    call(
        &context.client,
        "/interface/bridge/add",
        &[
            ("name", Some(name)),
            ("comment", Some(comment)),
            ("disabled", Some("yes")),
            ("auto-mac", Some("no")),
            ("admin-mac", Some(mac)),
        ],
    )
    .await?;
    Ok(())
}

/// Every fixture lookup requires a unique name and later uses only its actual ID.
fn find<'a>(rows: &'a [Bridge], name: &str) -> Result<&'a Bridge> {
    let mut matches = rows
        .iter()
        .filter(|row| row.name.as_ref().is_some_and(|actual| actual.as_str() == name));
    let row = matches.next().ok_or_else(|| mismatch(LOAD, "owned bridge missing"))?;
    if matches.next().is_some() {
        return Err(mismatch(LOAD, "owned bridge name is ambiguous"));
    }
    Ok(row)
}

/// Ownership is limited to the reserved names proven absent before setup.
fn owned(row: &Bridge) -> bool {
    row.name
        .as_ref()
        .is_some_and(|name| matches!(name.as_str(), MARKER | PEER | LATE))
}

/// Remove only reserved newly owned objects, then compare complete baseline inventories.
async fn cleanup(context: &mut Context<'_>, before: &[Bridge], files: &[File]) -> Result<()> {
    let rows = context.read::<Bridge>(BRIDGES).await?;
    for row in rows.iter().filter(|row| owned(row)) {
        let id = row
            .id
            .as_ref()
            .ok_or_else(|| mismatch(LOAD, "cleanup bridge has no ID"))?
            .to_string();
        call(&context.client, "/interface/bridge/remove", &[("numbers", Some(&id))]).await?;
    }
    let rows = context.files().await?;
    for row in rows.iter().filter(|row| row.name.as_deref() == Some(NAME)) {
        let id = row
            .id
            .as_ref()
            .ok_or_else(|| mismatch(SAVE, "cleanup backup has no ID"))?
            .to_string();
        call(&context.client, "/file/remove", &[("numbers", Some(&id))]).await?;
    }
    if context.read::<Bridge>(BRIDGES).await? != before || context.files().await? != files {
        return Err(mismatch(
            LOAD,
            "owned backup cleanup did not restore baseline inventories",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema_audit::SchemaAuditReport;
    use crate::schema_audit::test_router::Exchange;
    use crate::schema_audit::test_router::Router;

    #[tokio::test]
    async fn backup_cleanup_removes_only_owned_ids_and_checks_the_original_inventories() {
        let files = "/file/print";
        let original = ["!re", "=.id=*1", "=name=original"];
        for preserved in [true, false] {
            let router = Router::start(vec![
                Exchange::reply(BRIDGES, &[&original]),
                Exchange::reply(BRIDGES, &[&original, &["!re", "=.id=*A", &format!("=name={MARKER}")]]),
                Exchange::reply("/interface/bridge/remove", &[]),
                Exchange::binary_row(
                    files,
                    &[
                        b"=.id=*B",
                        b"=name=audit-owned-roundtrip.backup",
                        b"=contents=private-backup\xff",
                    ],
                ),
                Exchange::reply("/file/remove", &[]),
                Exchange::reply(BRIDGES, &[&original]),
                Exchange::reply(
                    files,
                    if preserved {
                        &[]
                    } else {
                        &[&["!re", "=.id=*B", "=name=audit-owned-roundtrip.backup"]]
                    },
                ),
            ])
            .await;
            let mut context = Context {
                client: router.client().await,
                target: router.target.clone(),
                version: "7.24.5",
                report: SchemaAuditReport::default(),
                commands: Vec::new(),
            };
            let before = context.read::<Bridge>(BRIDGES).await.unwrap();
            let result = cleanup(&mut context, &before, &[]).await;
            assert_eq!(result.is_ok(), preserved, "{result:?}");
            assert!(
                !serde_json::to_string(&context.report)
                    .unwrap()
                    .contains("private-backup")
            );
            let requests = router.requests().await;
            assert_eq!(requests[2], ["/interface/bridge/remove", "=numbers=*A"]);
            assert_eq!(requests[4], ["/file/remove", "=numbers=*B"]);
        }
    }

    #[test]
    fn reboot_proof_requires_same_version_and_uptime_discontinuity() {
        let before: Resource = serde_json::from_value(serde_json::json!({"version":"7.24.5", "uptime":"1m"})).unwrap();
        let mut after = before.clone();
        assert!(!restarted(&before, &after, Duration::from_secs(1)));
        after.uptime = Some("5s".parse().unwrap());
        assert!(restarted(&before, &after, Duration::from_secs(20)));
        after.version = Some("7.24.2".parse().unwrap());
        assert!(!restarted(&before, &after, Duration::from_secs(20)));
    }
}
