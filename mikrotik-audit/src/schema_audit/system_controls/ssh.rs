// SPDX-License-Identifier: MIT OR Apache-2.0

//! Verify private host-key roundtrips through the API without opening an SSH session.

use core::time::Duration;

use mikrotik_client::Client;
use mikrotik_client::RawCallResult;
use mikrotik_types::RouterOsId;
use mikrotik_types::api::ip::Ssh;
use mikrotik_types::api::service::File;
use mikrotik_types::primitives::SensitiveBytes;
use serde::Deserialize;
use tokio::time::Instant;
use tokio::time::sleep;
use tokio::time::timeout;

use super::super::peers::record;
use super::Context;
use super::call;
use super::mismatch;
use crate::Error;
use crate::Result;

/// Native host-key filesystem export.
const EXPORT: &str = "/ip/ssh/export-host-key";
/// Native private host-key replacement.
const IMPORT: &str = "/ip/ssh/import-host-key";
/// Native host-key generation.
const REGENERATE: &str = "/ip/ssh/regenerate-host-key";
/// Disjoint export namespaces proven absent before mutation.
const PREFIXES: [&str; 3] = ["audit-host-original", "audit-host-generated", "audit-host-restored"];
/// Software-emulated RSA generation requires a longer command budget than reads.
const KEY_DEADLINE: Duration = Duration::from_secs(60);

/// Keep private material behind redacted byte wrappers for its entire lifetime.
struct KeyPair {
    /// Owned native filename used for import.
    private_file: String,
    /// Native public export filename used by the user-key importer.
    public_file: String,
    /// Exact private bytes retained only in local memory.
    private: SensitiveBytes,
    /// Corresponding public bytes kept out of logs and captures.
    public: SensitiveBytes,
    /// Legacy DSA private half retained to check the independent algorithm.
    dsa_private: Option<SensitiveBytes>,
    /// Legacy DSA public half retained to check the independent algorithm.
    dsa_public: Option<SensitiveBytes>,
}

/// Strict binary completion model for a private file getter.
#[derive(Deserialize)]
struct KeyScalar {
    /// Native scalar key-file bytes.
    ret: SensitiveBytes,
}

/// First-boot SSH initialization can outlast ordinary API reads under software emulation.
async fn read_settings(context: &mut Context<'_>) -> Result<Vec<Ssh>> {
    let command = "/ip/ssh/print";
    let raw = key_call(&context.client, command, &[]).await?;
    let mut settings = record::<Ssh>(&mut context.report, context.version, command, &raw.rows)?;
    for row in &mut settings {
        if let Some(value) = &mut row.host_key_fingerprint {
            normalize_fingerprint(value);
        }
    }
    Ok(settings)
}

/// On 7.25 an imported key omits the single Base64 padding character present after generation.
/// Normalize only the comparison copy, leaving the original capture intact.
fn normalize_fingerprint(value: &mut String) {
    if value
        .strip_prefix("SHA256:")
        .is_some_and(|digest| digest.len() == 44 && digest.ends_with('=') && !digest[..43].contains('='))
    {
        value.pop();
    }
}

/// Only disposable guests are permitted because an initially absent host key cannot be restored.
pub(super) async fn exercise(context: &mut Context<'_>) -> Result<()> {
    let settings = read_settings(context).await?;
    if settings.len() != 1 {
        return Err(mismatch(EXPORT, "SSH settings are not a singleton"));
    }
    let before = context.files().await?;
    if before.iter().any(owned) {
        return Err(mismatch(EXPORT, "reserved export files already exist"));
    }
    let primary = roundtrip(context, &settings).await;
    let cleanup = cleanup(context, &before).await;
    match (primary, cleanup) {
        (Ok(()), Ok(())) => {
            context.verified(EXPORT, 4, &["key-file-prefix"]);
            context.verified(REGENERATE, 3, &[]);
            context.verified(IMPORT, 4, &["private-key-file"]);
            Ok(())
        }
        (Err(first), Err(second)) => {
            context.retain(IMPORT, &first);
            Err(second)
        }
        (Err(error), _) | (_, Err(error)) => Err(error),
    }
}

/// Both halves must change after regeneration and return exactly after private-key import.
async fn roundtrip(context: &mut Context<'_>, settings: &[Ssh]) -> Result<()> {
    // A fresh CHR may defer key creation until SSH is first used. No SSH session is needed.
    key_call(&context.client, REGENERATE, &[]).await?;
    let original = export(context, PREFIXES[0]).await?;
    // The first regeneration replaces the boot key. Its fingerprint belongs to the exported
    // pair we restore, while all other settings must still match the pre-test configuration.
    let exported = read_settings(context).await?;
    let [exported_key] = exported.as_slice() else {
        return Err(mismatch(EXPORT, "exported SSH settings are not a singleton"));
    };
    let mut expected = settings.to_vec();
    expected[0]
        .host_key_fingerprint
        .clone_from(&exported_key.host_key_fingerprint);
    if exported != expected {
        return Err(mismatch(EXPORT, "initial key generation changed SSH configuration"));
    }
    key_call(&context.client, REGENERATE, &[]).await?;
    let generated = export(context, PREFIXES[1]).await?;
    if !changed(&original, &generated) {
        return Err(mismatch(
            REGENERATE,
            "private and public key material did not both change",
        ));
    }
    key_call(
        &context.client,
        IMPORT,
        &[("private-key-file", Some(&original.private_file))],
    )
    .await?;
    let restored = export(context, PREFIXES[2]).await?;
    if original.private != restored.private
        || original.public != restored.public
        || generated.dsa_private != restored.dsa_private
        || generated.dsa_public != restored.dsa_public
    {
        return Err(mismatch(
            IMPORT,
            &format!(
                "key restoration differs: primary-private={}, primary-public={}, DSA-private-preserved={}, DSA-public-preserved={}",
                original.private == restored.private,
                original.public == restored.public,
                generated.dsa_private == restored.dsa_private,
                generated.dsa_public == restored.dsa_public
            ),
        ));
    }
    if read_settings(context).await? != expected {
        return Err(mismatch(IMPORT, "host-key operations changed SSH configuration"));
    }
    Ok(())
}

/// Match each native private filename to its own public half. Recent CHRs default to Ed25519.
fn export_names(prefix: &str) -> [(String, String); 3] {
    [
        (format!("{prefix}_rsa.pem"), format!("{prefix}_rsa_pub.pem")),
        (format!("{prefix}_rsa"), format!("{prefix}_rsa.pub")),
        (format!("{prefix}_ed25519.pem"), format!("{prefix}_ed25519_pub.pem")),
    ]
}

/// Reject partial, mixed-format and ambiguous exports before reading either file.
fn primary_pair<'a>(rows: &'a [File], names: &[(String, String)]) -> Option<(&'a File, &'a File)> {
    let mut halves = rows.iter().filter(|row| {
        row.name
            .as_ref()
            .is_some_and(|name| names.iter().any(|(a, b)| name == a || name == b))
    });
    let first = halves.next()?;
    let second = halves.next()?;
    if halves.next().is_some() {
        return None;
    }
    let a = first.name.as_ref()?;
    let b = second.name.as_ref()?;
    names.iter().find_map(|(private, public)| {
        if a == private && b == public {
            Some((first, second))
        } else if b == private && a == public {
            Some((second, first))
        } else {
            None
        }
    })
}

/// Native exports must create two uniquely owned, nonempty primary files with distinct IDs.
async fn export(context: &mut Context<'_>, prefix: &str) -> Result<KeyPair> {
    key_call(&context.client, EXPORT, &[("key-file-prefix", Some(prefix))]).await?;
    let deadline = Instant::now() + Duration::from_secs(10);
    let names = export_names(prefix);
    loop {
        let rows = context.files().await?;
        if let Some((private, public)) = primary_pair(&rows, &names)
            && private.id.is_some()
            && public.id.is_some()
            && private.id != public.id
            && [private, public]
                .iter()
                .all(|row| row.size.is_some_and(|size| size.bytes() > 0))
        {
            let private_file = private
                .name
                .clone()
                .ok_or_else(|| mismatch(EXPORT, "private export has no filename"))?;
            let public_file = public
                .name
                .clone()
                .ok_or_else(|| mismatch(EXPORT, "public export has no filename"))?;
            let (dsa_private, dsa_public) = dsa(context, &rows, prefix).await?;
            let private = contents(context, private).await?;
            let public = contents(context, public).await?;
            if private.expose_secret().is_empty() || public.expose_secret().is_empty() {
                return Err(mismatch(EXPORT, "owned host-key file contents are empty"));
            }
            return Ok(KeyPair {
                private_file,
                public_file,
                private,
                public,
                dsa_private,
                dsa_public,
            });
        }
        if Instant::now() >= deadline {
            let names: Vec<_> = rows
                .iter()
                .filter(|file| owned(file))
                .filter_map(|file| file.name.as_ref())
                .collect();
            return Err(mismatch(
                EXPORT,
                &format!("two unique nonempty primary export files did not appear; owned filenames: {names:?}"),
            ));
        }
        sleep(Duration::from_millis(200)).await;
    }
}

/// Legacy exports include an independent DSA pair; partial or ambiguous pairs are invalid.
async fn dsa(
    context: &Context<'_>,
    rows: &[File],
    prefix: &str,
) -> Result<(Option<SensitiveBytes>, Option<SensitiveBytes>)> {
    let private_name = format!("{prefix}_dsa");
    let public_name = format!("{prefix}_dsa.pub");
    let private: Vec<_> = rows
        .iter()
        .filter(|row| row.name.as_deref() == Some(&private_name))
        .collect();
    let public: Vec<_> = rows
        .iter()
        .filter(|row| row.name.as_deref() == Some(&public_name))
        .collect();
    match (private.as_slice(), public.as_slice()) {
        ([], []) => Ok((None, None)),
        ([private], [public]) if private.id.is_some() && public.id.is_some() && private.id != public.id => {
            let private = contents(context, private).await?;
            let public = contents(context, public).await?;
            if private.expose_secret().is_empty() || public.expose_secret().is_empty() {
                return Err(mismatch(EXPORT, "legacy DSA export contains an empty key half"));
            }
            Ok((Some(private), Some(public)))
        }
        _ => Err(mismatch(EXPORT, "legacy DSA export is partial or ambiguous")),
    }
}

/// Read exact private bytes by native file ID; never capture or serialize getter bodies.
pub(super) async fn contents(context: &Context<'_>, file: &File) -> Result<SensitiveBytes> {
    let id = file
        .id
        .as_ref()
        .ok_or_else(|| mismatch(EXPORT, "exported file has no ID"))?
        .to_string();
    let command = "/file/get";
    let raw = timeout(
        KEY_DEADLINE,
        context.client.call_binary(
            command,
            &[("number", Some(id.as_bytes())), ("value-name", Some(b"contents"))],
        ),
    )
    .await
    .map_err(|_| Error::CommandTimeout {
        command: command.into(),
        duration: KEY_DEADLINE,
    })??;
    if !raw.rows.is_empty() || raw.completion.len() != 1 {
        return Err(mismatch(command, "private getter is not a scalar completion"));
    }
    let mut rows = Client::decode_binary_rows::<KeyScalar>(command, core::slice::from_ref(&raw.completion))?;
    rows.pop()
        .map(|row| row.ret)
        .ok_or_else(|| mismatch(command, "private getter omitted contents"))
}

/// Require independent changes in both halves; a changed filename is insufficient.
fn changed(before: &KeyPair, after: &KeyPair) -> bool {
    before.private != after.private
        && before.public != after.public
        && match (
            &before.dsa_private,
            &before.dsa_public,
            &after.dsa_private,
            &after.dsa_public,
        ) {
            (None, None, None, None) => true,
            (Some(bp), Some(bu), Some(ap), Some(au)) => bp != ap && bu != au,
            _ => false,
        }
}

/// Ownership was established by an absent reserved prefix before setup.
pub(super) fn owned(file: &File) -> bool {
    file.name
        .as_ref()
        .is_some_and(|name| PREFIXES.iter().any(|prefix| name.starts_with(&format!("{prefix}_"))))
}

/// Delete only newly exported files using actual IDs, preserving complete baseline inventory.
pub(super) async fn cleanup(context: &mut Context<'_>, before: &[File]) -> Result<()> {
    let rows = context.files().await?;
    for file in rows.iter().filter(|file| owned(file)) {
        let id = file
            .id
            .as_ref()
            .ok_or_else(|| mismatch(EXPORT, "cleanup file has no ID"))?
            .to_string();
        call(&context.client, "/file/remove", &[("numbers", Some(&id))]).await?;
    }
    let after = context.files().await?;
    if after != before {
        let order_only = before.len() == after.len() && before.iter().all(|row| after.contains(row));
        let changed: Vec<_> = before
            .iter()
            .filter_map(|row| {
                let actual = after.iter().find(|candidate| candidate.id == row.id)?;
                let fields = changed_fields(row, actual);
                (!fields.is_empty()).then(|| (row.id.as_ref().map(RouterOsId::as_str), fields))
            })
            .collect();
        let missing: Vec<_> = before
            .iter()
            .filter(|row| !after.iter().any(|actual| actual.id == row.id))
            .map(|row| row.id.as_ref().map(RouterOsId::as_str))
            .collect();
        let unexpected: Vec<_> = after
            .iter()
            .filter(|row| !before.iter().any(|prior| prior.id == row.id))
            .map(|row| row.id.as_ref().map(RouterOsId::as_str))
            .collect();
        return Err(mismatch(
            EXPORT,
            &format!(
                "export cleanup changed baseline files: before={}, after={}, order-only={order_only}, changed={changed:?}, missing={missing:?}, unexpected={unexpected:?}",
                before.len(),
                after.len()
            ),
        ));
    }
    Ok(())
}

/// Report only field names, never private bytes or returned metadata values.
fn changed_fields(before: &File, after: &File) -> Vec<&'static str> {
    [
        ("name", before.name != after.name),
        ("type", before.file_type != after.file_type),
        ("size", before.size != after.size),
        ("creation-time", before.creation_time != after.creation_time),
        ("last-modified", before.last_modified != after.last_modified),
        ("contents", before.contents != after.contents),
        ("package-name", before.package_name != after.package_name),
        ("package-version", before.package_version != after.package_version),
        (
            "package-build-time",
            before.package_build_time != after.package_build_time,
        ),
        (
            "package-architecture",
            before.package_architecture != after.package_architecture,
        ),
    ]
    .into_iter()
    .filter_map(|(field, differs)| differs.then_some(field))
    .collect()
}

/// Keep expensive key generation bounded independently of ordinary API reads.
async fn key_call(client: &Client, command: &str, attrs: &[(&str, Option<&str>)]) -> Result<RawCallResult> {
    timeout(KEY_DEADLINE, client.call_with_completion(command, attrs))
        .await
        .map_err(|_| Error::CommandTimeout {
            command: command.into(),
            duration: KEY_DEADLINE,
        })?
        .map_err(Error::Client)
}

/// Native file selectors without exporting their private contents to another module.
pub(super) struct OwnedKeyFiles {
    /// Owned public-key filename.
    pub(super) public: String,
    /// Owned private-key filename.
    pub(super) private: String,
}

/// Produce two independently generated host-key pairs while retaining all private bytes locally.
pub(super) async fn prepare_key_files(context: &mut Context<'_>) -> Result<[OwnedKeyFiles; 2]> {
    read_settings(context).await?;
    key_call(&context.client, REGENERATE, &[]).await?;
    let first = export(context, PREFIXES[0]).await?;
    key_call(&context.client, REGENERATE, &[]).await?;
    let second = export(context, PREFIXES[1]).await?;
    if !changed(&first, &second) {
        return Err(mismatch(
            REGENERATE,
            "user-key fixture pairs are not independently generated",
        ));
    }
    Ok([
        OwnedKeyFiles {
            public: first.public_file,
            private: first.private_file,
        },
        OwnedKeyFiles {
            public: second.public_file,
            private: second.private_file,
        },
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_comparison_preserves_every_significant_character() {
        let original = format!("SHA256:{}", "A".repeat(43));
        let mut padded = format!("{original}=");
        normalize_fingerprint(&mut padded);
        assert_eq!(padded, original);
        for mut value in [original, "SHA256:short=".into(), format!("MD5:{}=", "A".repeat(43))] {
            let before = value.clone();
            normalize_fingerprint(&mut value);
            assert_eq!(value, before);
        }
    }

    #[test]
    fn primary_exports_require_one_matching_pair_in_either_order() {
        let file = |name: &str| File {
            name: Some(name.into()),
            ..File::default()
        };
        let names = export_names("audit");
        for (private, public) in [
            ("audit_ed25519.pem", "audit_ed25519_pub.pem"),
            ("audit_rsa.pem", "audit_rsa_pub.pem"),
            ("audit_rsa", "audit_rsa.pub"),
        ] {
            let rows = [file(public), file("audit_dsa"), file(private)];
            assert_eq!(primary_pair(&rows, &names), Some((&rows[2], &rows[0])));
            assert!(primary_pair(&rows[..1], &names).is_none());
        }
        let mixed = [file("audit_rsa.pem"), file("audit_ed25519_pub.pem")];
        assert!(primary_pair(&mixed, &names).is_none());
        let duplicate = [file("audit_rsa"), file("audit_rsa.pub"), file("audit_rsa")];
        assert!(primary_pair(&duplicate, &names).is_none());
    }

    /// Private synthetic halves for comparison regressions.
    fn pair(private: &str, public: &str) -> KeyPair {
        KeyPair {
            private_file: "owned.pem".into(),
            public_file: "owned.pub".into(),
            dsa_private: None,
            dsa_public: None,
            private: serde_json::from_value(serde_json::json!(private)).unwrap(),
            public: serde_json::from_value(serde_json::json!(public)).unwrap(),
        }
    }

    #[test]
    fn regeneration_requires_two_independently_changed_key_halves() {
        let before = pair("private-original", "public-original");
        assert!(!changed(&before, &pair("private-original", "public-original")));
        assert!(!changed(&before, &pair("private-new", "public-original")));
        assert!(!changed(&before, &pair("private-original", "public-new")));
        assert!(changed(&before, &pair("private-new", "public-new")));
    }
    #[test]
    fn legacy_regeneration_must_change_both_dsa_halves_too() {
        let mut before = pair("rsa-original", "rsa-public-original");
        before.dsa_private = Some(serde_json::from_value(serde_json::json!("dsa-original")).unwrap());
        before.dsa_public = Some(serde_json::from_value(serde_json::json!("dsa-public-original")).unwrap());
        let mut after = pair("rsa-new", "rsa-public-new");
        after.dsa_private.clone_from(&before.dsa_private);
        after.dsa_public.clone_from(&before.dsa_public);
        assert!(!changed(&before, &after));
        after.dsa_private = Some(serde_json::from_value(serde_json::json!("dsa-new")).unwrap());
        assert!(!changed(&before, &after));
        after.dsa_public = Some(serde_json::from_value(serde_json::json!("dsa-public-new")).unwrap());
        assert!(changed(&before, &after));
    }
}
