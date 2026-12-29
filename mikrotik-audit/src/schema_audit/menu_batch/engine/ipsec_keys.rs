// SPDX-License-Identifier: MIT OR Apache-2.0

//! RSA generation has no returned ID: ownership must be established by a new named row.

use core::time::Duration;
use std::collections::BTreeSet;

use mikrotik_common::row::Row;
use mikrotik_types::RouterOsId;
use mikrotik_types::api::service::File;
use mikrotik_types::api::tool::PingResult;
use tokio::time::sleep;

use super::Context;
use super::matches_fields;
use crate::schema_audit::inventory::CommandExercise;
use crate::schema_audit::inventory::CommandFailure;
use crate::schema_audit::inventory::CommandFailureKind;
use crate::schema_audit::peers::record;

/// Resolve only a unique newly generated row; never adopt a preexisting key.
fn generated_id<'a>(rows: &'a [Row], previous: &BTreeSet<String>, name: &str) -> Option<&'a String> {
    let mut candidates = rows
        .iter()
        .filter(|row| row.get("name").is_some_and(|value| value == name));
    let row = candidates.next()?;
    if candidates.next().is_some() {
        return None;
    }
    row.get(".id")
        .filter(|id| id.parse::<RouterOsId>().is_ok() && !previous.contains(*id))
}

/// Validate generated public metadata and preserve every preexisting row.
pub(super) async fn populate(context: &mut Context<'_>, owned: &mut Vec<String>) -> Result<(), CommandFailure> {
    let before = context.read().await?;
    for index in 0..2 {
        let attributes = context.attributes(index);
        let name = attributes
            .iter()
            .find(|(field, _)| *field == "name")
            .map(|(_, value)| value);
        if before.iter().any(|row| row.get("name") == name) {
            return Err(context.mismatch("generate-key", "fixture ownership marker already exists"));
        }
    }
    let mut previous: BTreeSet<_> = before.iter().filter_map(|row| row.get(".id").cloned()).collect();
    for index in 0..2 {
        let attributes = context.attributes(index);
        let name = attributes
            .iter()
            .find(|(field, _)| *field == "name")
            .map(|(_, value)| value.as_str())
            .ok_or_else(|| context.mismatch("generate-key", "generated key has no ownership marker"))?;
        context.call("generate-key", &attributes).await?;
        let rows = context.read().await?;
        let id = generated_id(&rows, &previous, name)
            .ok_or_else(|| context.mismatch("generate-key", "generation did not create exactly one new named key"))?
            .clone();
        owned.push(id.clone());
        if !matches_fields(context.family, &rows, &id, &attributes)
            || !matches_fields(
                context.family,
                &rows,
                &id,
                &[("rsa", "true".into()), ("private-key", "true".into())],
            )
            || before.iter().any(|row| !rows.contains(row))
        {
            return Err(context.mismatch(
                "generate-key",
                "generated metadata or preexisting rows changed unexpectedly",
            ));
        }
        previous.insert(id);
        context.mutation("generate-key", 3, attributes.iter().map(|(field, _)| *field));
    }
    Ok(())
}

/// Export an owned public key and import it under a unique name, then remove the owned file.
pub(super) async fn exchange(context: &mut Context<'_>, owned: &mut Vec<String>) -> Result<(), CommandFailure> {
    let file_name = format!("audit-batch-{}-public", context.family.menu().replace('/', "-"));
    let import_name = format!("{file_name}-import");
    let baseline = context.read().await?;
    if baseline.iter().any(|row| row.get("name") == Some(&import_name)) {
        return Err(context.mismatch("import", "public import marker already exists"));
    }
    let files = context.call_path("/file/print", &[]).await?.rows;
    if files.iter().any(|row| row.get("name") == Some(&file_name)) {
        return Err(context.mismatch("export-pub-key", "public export filename already exists"));
    }
    let previous_files: BTreeSet<_> = files.iter().filter_map(|row| row.get(".id").cloned()).collect();
    let mut file_id = None;
    let result = async {
        context
            .call(
                "export-pub-key",
                &[("key", owned[0].clone()), ("file-name", file_name.clone())],
            )
            .await?;
        let id = wait_export(context, &file_name, &previous_files, &mut file_id).await?;
        settle_export(context).await?;
        let unchanged = context.read().await?;
        if unchanged != baseline {
            return Err(context.mismatch("export-pub-key", "export changed the source key store"));
        }
        context.mutation("export-pub-key", 3, ["key", "file-name"]);
        context
            .call("import", &[("file-name", id), ("name", import_name.clone())])
            .await?;
        let rows = context.read().await?;
        let previous: BTreeSet<_> = baseline.iter().filter_map(|row| row.get(".id").cloned()).collect();
        let id = generated_id(&rows, &previous, &import_name)
            .ok_or_else(|| context.mismatch("import", "public import did not create exactly one new named key"))?
            .clone();
        owned.push(id.clone());
        if !matches_fields(
            context.family,
            &rows,
            &id,
            &[
                ("name", import_name.clone()),
                ("key-size", "2048".into()),
                ("rsa", "true".into()),
                ("private-key", "false".into()),
            ],
        ) || baseline.iter().any(|row| !rows.contains(row))
        {
            return Err(context.mismatch(
                "import",
                "public import metadata or independent keys changed unexpectedly",
            ));
        }
        context.mutation("import", 3, ["file-name", "name"]);
        Ok(())
    }
    .await;
    if let Some(id) = file_id {
        let cleanup = remove_export(context, id).await;
        if let Err(error) = cleanup {
            context.failed(error.clone());
            if result.is_ok() {
                return Err(error);
            }
        }
    }
    result
}

/// Wait for one nonempty owned public file, retaining its ID for cleanup on later failures.
async fn wait_export(
    context: &mut Context<'_>,
    name: &str,
    previous: &BTreeSet<String>,
    owned_id: &mut Option<String>,
) -> Result<String, CommandFailure> {
    for _ in 0..24 {
        let files = context.call_path("/file/print", &[]).await?.rows;
        if let Some(id) = generated_id(&files, previous, name) {
            *owned_id = Some(id.clone());
        }
        record::<File>(&mut context.report, context.version, "/file/print", &files)
            .map_err(|_| context.mismatch("export-pub-key", "exported file failed strict decoding"))?;
        if let Some(id) = generated_id(&files, previous, name)
            && files.iter().any(|row| {
                row.get(".id") == Some(id)
                    && row
                        .get("size")
                        .and_then(|value| value.parse::<u64>().ok())
                        .is_some_and(|size| size > 0)
            })
        {
            return Ok(id.clone());
        }
        sleep(Duration::from_millis(250)).await;
    }
    Err(context.mismatch("export-pub-key", "owned public export file never became nonempty"))
}

/// V7.21 can expose complete PEM contents before its importer sees a flushed file.
/// Six checked local echoes bound the same native settling period used by certificate exports.
async fn settle_export(context: &mut Context<'_>) -> Result<(), CommandFailure> {
    let raw = context
        .call_path(
            "/ping",
            &[
                ("address", "127.0.0.1".into()),
                ("count", "6".into()),
                ("interval", "1s".into()),
            ],
        )
        .await?;
    let rows = record::<PingResult>(&mut context.report, context.version, "/ping", &raw.rows)
        .map_err(|_| context.mismatch("export-pub-key", "public export settling echo failed strict decoding"))?;
    if !rows.iter().any(|row| {
        row.sent == Some(6)
            && row.received == Some(6)
            && row
                .packet_loss
                .as_ref()
                .is_some_and(|loss| loss.as_percent().abs() < f64::EPSILON)
    }) {
        return Err(context.mismatch(
            "export-pub-key",
            "public export settling echo did not complete without loss",
        ));
    }
    Ok(())
}

/// Verify removal of only the uniquely identified export file.
async fn remove_export(context: &mut Context<'_>, id: String) -> Result<(), CommandFailure> {
    context.call_path("/file/remove", &[("numbers", id.clone())]).await?;
    let rows = context.call_path("/file/print", &[]).await?.rows;
    if rows.iter().any(|row| row.get(".id") == Some(&id)) {
        return Err(CommandFailure {
            command: "/file/remove".into(),
            kind: CommandFailureKind::ValueMismatch,
            message: "owned public export file survived cleanup".into(),
        });
    }
    Ok(())
}

/// A native RSA reset rejects changes; require that exact trap and unchanged positively generated keys.
pub(super) async fn reset(context: &mut Context<'_>, owned: &[String]) -> Result<(), CommandFailure> {
    let before = context.read().await?;
    if owned.len() < 2
        || owned
            .iter()
            .any(|id| !before.iter().any(|row| row.get(".id") == Some(id)))
    {
        return Err(context.mismatch("reset", "positively created RSA keys are missing"));
    }
    for name in ["audit-batch-rsa-reset-one", "audit-batch-rsa-reset-two"] {
        match context
            .call("reset", &[("numbers", owned[0].clone()), ("name", name.into())])
            .await
        {
            Err(error) if reset_rejection(&error, context.family.menu()) => {}
            Err(error) => return Err(error),
            Ok(_) => return Err(context.mismatch("reset", "RSA reset unexpectedly accepted a name override")),
        }
        if before != context.read().await? {
            return Err(context.mismatch("reset", "rejected RSA reset changed an owned or independent key"));
        }
    }
    let entry = context.entry("reset");
    entry.assertions += 6;
    entry.exercise = CommandExercise::CheckedRejection {
        assertions: entry.assertions,
    };
    Ok(())
}

/// Reject unrelated traps, missing items, and endpoint mismatches.
fn reset_rejection(error: &CommandFailure, menu: &str) -> bool {
    error.kind == CommandFailureKind::Trap
        && error.command == format!("{menu}/reset")
        && error.message == format!("RouterOS trap while running {menu}/reset: failure: only name change is allowed!")
}

/// Generate two keys on a positively created inactive peer and identify only the new rows.
pub(super) async fn generate_psk(context: &mut Context<'_>, owned: &mut Vec<String>) -> Result<(), CommandFailure> {
    let before = context.read().await?;
    let previous: BTreeSet<_> = before.iter().filter_map(|row| row.get(".id").cloned()).collect();
    let attributes = [
        ("peer", "audit-batch-psk-parent-0".into()),
        ("count", "2".into()),
        ("size", "256".into()),
    ];
    context.call("generate", &attributes).await?;
    let rows = context.read().await?;
    let fresh: Vec<_> = rows
        .iter()
        .filter(|row| row.get(".id").is_some_and(|id| !previous.contains(id)))
        .collect();
    for row in &fresh {
        if row.get("peer").is_some_and(|peer| peer == "audit-batch-psk-parent-0")
            && let Some(id) = row.get(".id").filter(|id| id.parse::<RouterOsId>().is_ok())
        {
            owned.push(id.clone());
        }
    }
    if fresh.len() != 2
        || before.iter().any(|row| !rows.contains(row))
        || fresh.iter().any(|row| {
            row.get(".id").is_none_or(|id| !owned.contains(id))
                || row.get("id").is_none_or(String::is_empty)
                || row
                    .get("key")
                    .is_none_or(|key| key.len() != 512 || !key.bytes().all(|byte| byte.is_ascii_hexdigit()))
        })
        || fresh[0].get("id") == fresh[1].get("id")
        || fresh[0].get("key") == fresh[1].get("key")
    {
        return Err(context.mismatch(
            "generate",
            "generated PSK count, ownership, byte length, or independent rows differ",
        ));
    }
    context.mutation("generate", 5, attributes.iter().map(|(field, _)| *field));
    Ok(())
}

/// Rename one key while comparing every independent key against its complete prior row.
pub(super) async fn rename(context: &mut Context<'_>, owned: &[String]) -> Result<(), CommandFailure> {
    let before = context.read().await?;
    let changes = context.family.changes();
    super::operations::change(context, &owned[0], &changes).await?;
    let after = context.read().await?;
    if before.len() != after.len()
        || before
            .iter()
            .filter(|row| row.get(".id") != Some(&owned[0]))
            .any(|row| !after.contains(row))
    {
        return Err(context.mismatch("set", "RSA rename changed an independent key"));
    }
    context.mutation("set", 2, ["numbers", "name"]);
    Ok(())
}

#[cfg(test)]
mod tests {
    use core::slice;

    use super::super::family_wire_matches;
    use super::*;
    use crate::schema_audit::menu_batch::MenuFamily;

    #[test]
    fn rsa_generation_requires_unique_new_identity_without_a_completion_id() {
        let row = Row::from([(".id".into(), "*1".into()), ("name".into(), "owned-key".into())]);
        assert_eq!(
            generated_id(slice::from_ref(&row), &BTreeSet::new(), "owned-key").map(String::as_str),
            Some("*1")
        );
        assert!(generated_id(slice::from_ref(&row), &BTreeSet::from(["*1".into()]), "owned-key").is_none());
        assert!(generated_id(&[row.clone(), row.clone()], &BTreeSet::new(), "owned-key").is_none());
        assert!(generated_id(&[row], &BTreeSet::new(), "other-key").is_none());
    }

    #[test]
    fn rsa_reset_accepts_only_the_exact_native_trap_on_its_endpoint() {
        let mut failure = CommandFailure {
            command: "/ip/ipsec/key/rsa/reset".into(),
            kind: CommandFailureKind::Trap,
            message: "RouterOS trap while running /ip/ipsec/key/rsa/reset: failure: only name change is allowed!"
                .into(),
        };
        assert!(reset_rejection(&failure, "/ip/ipsec/key/rsa"));
        assert!(!reset_rejection(&failure, "/ip/ipsec/key"));
        failure.kind = CommandFailureKind::Timeout;
        assert!(!reset_rejection(&failure, "/ip/ipsec/key/rsa"));
        failure.kind = CommandFailureKind::Trap;
        failure.message = "no such item".into();
        assert!(!reset_rejection(&failure, "/ip/ipsec/key/rsa"));
    }

    #[test]
    fn psk_hex_readback_preserves_exact_bytes_without_global_case_folding() {
        assert!(family_wire_matches(MenuFamily::IpsecPskKey, "key", "A5FF", "a5ff"));
        assert!(!family_wire_matches(MenuFamily::IpsecPskKey, "key", "A5FE", "a5ff"));
        assert!(!family_wire_matches(MenuFamily::IpsecPskKey, "key", "A5FF00", "a5ff"));
        assert!(!family_wire_matches(MenuFamily::IpsecPskKey, "key", "ZZ", "zz"));
        assert!(!family_wire_matches(MenuFamily::IpsecPskKey, "id", "OWNED", "owned"));
        assert!(!family_wire_matches(MenuFamily::NtpKey, "key", "A5FF", "a5ff"));
    }
}
