// SPDX-License-Identifier: MIT OR Apache-2.0

//! Compare private `WireGuard` configuration exchange against complete owned native state.

use core::str;
use core::time::Duration;
use std::collections::BTreeMap;

use mikrotik_client::Error as ClientError;
use mikrotik_types::api::interface::WireGuardInterface;
use mikrotik_types::api::interface::WireGuardPeer;
use mikrotik_types::api::ip::Address;
use mikrotik_types::api::ip::Route;
use mikrotik_types::api::service::File;
use mikrotik_types::primitives::SensitiveBytes;
use mikrotik_types::primitives::wireguard::WireGuardPrivateKeyValue;
use serde::de::DeserializeOwned;
use tokio::time::Instant;
use tokio::time::sleep;
use tokio::time::timeout;

use super::super::directory::absent_menu;
use super::super::inventory::CommandExercise;
use super::super::inventory::CommandFailure;
use super::super::inventory::CommandOrigin;
use super::super::inventory::empty_coverage;
use super::super::inventory::failure;
use super::super::peers::record;
use super::Context;
use super::call;
use super::mismatch;
use super::ssh;
use crate::Error;
use crate::Result;

/// Configuration exchange endpoints need populated owned state.
const IMPORT: &str = "/interface/wireguard/wg-import";
/// Native interface selector exports its private configuration to an owned file.
const EXPORT: &str = "/interface/wireguard/wg-export";
/// Complete interface inventory, decoded without field projection.
const INTERFACES: &str = "/interface/wireguard/print";
/// Complete peer inventory, including private redaction states.
const PEERS: &str = "/interface/wireguard/peers/print";
/// Imported address inventory must also return to its baseline.
const ADDRESSES: &str = "/ip/address/print";
/// Disjoint configuration filenames are proven absent before export.
const FILES: [&str; 2] = ["audit-wg-exchange-primary.conf", "audit-wg-exchange-peer.conf"];
/// Distinct private test inputs remain local and never appear in failure messages.
const KEYS: [&str; 2] = [
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEA=",
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEE=",
];
/// A documented, valid remote public key supplies an independent peer configuration.
const PUBLIC: &str = "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=";

/// Keep all imported rows and exported private files inside checked cleanup.
pub(super) async fn exercise(context: &mut Context<'_>) -> Result<()> {
    let interfaces = match read::<WireGuardInterface>(context, INTERFACES).await {
        Ok(rows) => rows,
        Err(Error::Client(native @ ClientError::UnsupportedCommand { .. })) => {
            let failed = failure(INTERFACES, &native);
            if absent_menu(INTERFACES, &failed).as_deref() != Some("/interface/wireguard") {
                return Err(Error::Client(native));
            }
            for command in [IMPORT, EXPORT] {
                let mut entry = empty_coverage(command.into(), CommandOrigin::Fixture);
                entry.exercise = CommandExercise::Unavailable(CommandFailure {
                    command: command.into(),
                    kind: failed.kind,
                    message: format!("fresh {INTERFACES} reported: {}", failed.message),
                });
                context.commands.push(entry);
            }
            return Ok(());
        }
        Err(error) => return Err(error),
    };
    let peers = read::<WireGuardPeer>(context, PEERS).await?;
    let addresses = read::<Address>(context, ADDRESSES).await?;
    let files = context.files().await?;
    let routes = read::<Route>(context, "/ip/route/print").await?;
    if interfaces
        .iter()
        .any(|row| row.listen_port.is_some_and(|port| [51981, 51982].contains(&port)))
        || files.iter().any(owned_file)
        || addresses.iter().any(|row| {
            row.address
                .as_ref()
                .is_some_and(|address| ["198.18.211.1/24", "198.18.212.1/24"].contains(&address.to_string().as_str()))
        })
    {
        return Err(mismatch(IMPORT, "reserved WireGuard identities already exist"));
    }
    let primary = exchange(context, &interfaces, &peers, &addresses).await;
    let cleanup = cleanup(context, &interfaces, &peers, &addresses, &files, &routes).await;
    match (primary, cleanup) {
        (Ok(()), Ok(())) => {
            context.verified(IMPORT, 8, &["config-string"]);
            context.verified(EXPORT, 5, &["number", "file"]);
            Ok(())
        }
        (Err(first), Err(second)) => {
            context.retain(IMPORT, &first);
            Err(second)
        }
        (Err(error), _) | (_, Err(error)) => Err(error),
    }
}

/// Curve key initialization can outlast ordinary reads under local software emulation.
async fn read<T: DeserializeOwned>(context: &mut Context<'_>, command: &str) -> Result<Vec<T>> {
    let deadline = Duration::from_secs(30);
    let raw = timeout(deadline, context.client.call_with_completion(command, &[]))
        .await
        .map_err(|_| Error::CommandTimeout {
            command: command.into(),
            duration: deadline,
        })??;
    record::<T>(&mut context.report, context.version, command, &raw.rows)
}

/// Each import has distinct keys, addressing and ports; selectors cannot substitute peers.
async fn exchange(
    context: &mut Context<'_>,
    before: &[WireGuardInterface],
    peers: &[WireGuardPeer],
    addresses: &[Address],
) -> Result<()> {
    let mut imported = Vec::new();
    for (index, key) in KEYS.iter().enumerate() {
        imported.push(import_one(context, index, key).await?);
    }
    let after = read::<WireGuardInterface>(context, INTERFACES).await?;
    if after.len() != before.len() + 2
        || !before.iter().all(|row| after.contains(row))
        || !imported.iter().all(|row| after.contains(row))
    {
        return Err(mismatch(IMPORT, "import changed independent interface configuration"));
    }
    let actual_peers = read::<WireGuardPeer>(context, PEERS).await?;
    let actual_addresses = read::<Address>(context, ADDRESSES).await?;
    if actual_peers.len() != peers.len() + 2
        || !peers.iter().all(|row| actual_peers.contains(row))
        || actual_addresses.len() != addresses.len() + 2
        || !addresses.iter().all(|row| actual_addresses.contains(row))
    {
        return Err(mismatch(
            IMPORT,
            "import did not preserve baseline peer/address inventories",
        ));
    }
    for (index, interface) in imported.iter().enumerate() {
        let name = interface
            .name
            .as_ref()
            .ok_or_else(|| mismatch(IMPORT, "imported interface name missing"))?;
        let owned_peers: Vec<_> = actual_peers
            .iter()
            .filter(|row| row.interface.as_ref() == Some(name))
            .collect();
        let [peer] = owned_peers.as_slice() else {
            return Err(mismatch(IMPORT, "imported peer association ambiguous"));
        };
        if peer.public_key.as_deref() != Some(PUBLIC)
            || peer.endpoint_address.as_deref() != Some(format!("192.0.2.{}", 101 + index).as_str())
            || peer.endpoint_port != Some(51820)
            || peer.allowed_address.iter().map(ToString::to_string).collect::<Vec<_>>()
                != [format!("198.19.{}.0/24", 211 + index)]
        {
            return Err(mismatch(IMPORT, "imported peer configuration did not match input"));
        }
        if !actual_addresses.iter().any(|row| {
            row.interface.as_ref() == Some(name)
                && row
                    .address
                    .as_ref()
                    .is_some_and(|address| address.to_string() == format!("198.18.{}.1/24", 211 + index))
        }) {
            return Err(mismatch(IMPORT, "imported address association missing"));
        }
        export_one(context, interface, index).await?;
        if read::<WireGuardInterface>(context, INTERFACES).await? != after
            || read::<WireGuardPeer>(context, PEERS).await? != actual_peers
            || read::<Address>(context, ADDRESSES).await? != actual_addresses
        {
            return Err(mismatch(EXPORT, "export changed complete configuration inventories"));
        }
    }
    Ok(())
}

/// Import one private configuration and return its checked inactive native interface.
async fn import_one(context: &mut Context<'_>, index: usize, key: &str) -> Result<WireGuardInterface> {
    let config = format!(
        "[Interface]\nAddress = 198.18.{}.1/24\nListenPort = {}\nPrivateKey = {key}\n[Peer]\nPublicKey = {PUBLIC}\nEndpoint = 192.0.2.{}:51820\nAllowedIPs = 198.19.{}.0/24\nPersistentKeepalive = 25\n",
        211 + index,
        51981 + index,
        101 + index,
        211 + index
    );
    call(&context.client, IMPORT, &[("config-string", Some(&config))]).await?;
    let rows = read::<WireGuardInterface>(context, INTERFACES).await?;
    let port = u16::try_from(51981 + index).map_err(|_| mismatch(IMPORT, "invalid fixture port"))?;
    let row = rows
        .iter()
        .find(|row| row.listen_port == Some(port))
        .ok_or_else(|| mismatch(IMPORT, "imported interface missing"))?
        .clone();
    let expected: WireGuardPrivateKeyValue = key.parse().map_err(|_| mismatch(IMPORT, "invalid owned fixture key"))?;
    if row.private_key.as_ref() != Some(&expected) || row.id.is_none() || row.name.is_none() {
        return Err(mismatch(
            IMPORT,
            "private key or native identity did not match imported configuration",
        ));
    }
    let id = row
        .id
        .as_ref()
        .ok_or_else(|| mismatch(IMPORT, "imported interface ID missing"))?
        .to_string();
    call(
        &context.client,
        "/interface/wireguard/disable",
        &[("numbers", Some(&id))],
    )
    .await?;
    let settled = inactive(context, &id).await?;
    if settled.private_key != row.private_key || settled.listen_port != row.listen_port || settled.name != row.name {
        return Err(mismatch(IMPORT, "disabling changed the imported key, port or identity"));
    }
    Ok(settled)
}

/// Disable background handshakes before comparing complete export inventories.
async fn inactive(context: &mut Context<'_>, id: &str) -> Result<WireGuardInterface> {
    let until = Instant::now() + Duration::from_secs(30);
    loop {
        let rows = read::<WireGuardInterface>(context, INTERFACES).await?;
        let row = rows
            .into_iter()
            .find(|row| row.id.as_ref().is_some_and(|actual| actual.as_str() == id))
            .ok_or_else(|| mismatch(IMPORT, "owned interface disappeared while disabling"))?;
        if row.disabled == Some(true) && row.running == Some(false) {
            return Ok(row);
        }
        if Instant::now() >= until {
            return Err(mismatch(
                IMPORT,
                "owned interface did not reach a disabled inactive state",
            ));
        }
        sleep(Duration::from_millis(200)).await;
    }
}

/// Native-ID export requires one owned file and an exact private payload readback.
async fn export_one(context: &mut Context<'_>, interface: &WireGuardInterface, index: usize) -> Result<()> {
    let id = interface
        .id
        .as_ref()
        .ok_or_else(|| mismatch(EXPORT, "export interface ID missing"))?
        .to_string();
    call(
        &context.client,
        EXPORT,
        &[("number", Some(&id)), ("file", Some(FILES[index]))],
    )
    .await?;
    let files = context.files().await?;
    let found: Vec<_> = files
        .iter()
        .filter(|row| row.name.as_deref() == Some(FILES[index]))
        .collect();
    let [file] = found.as_slice() else {
        return Err(mismatch(EXPORT, "unique export file missing"));
    };
    let body = ssh::contents(context, file).await?;
    validate_export(&body, index)?;
    Ok(())
}

/// Validate private INI fields in memory; rejected payload text never enters errors.
fn validate_export(body: &SensitiveBytes, index: usize) -> Result<()> {
    let text = str::from_utf8(body.expose_secret()).map_err(|_| mismatch(EXPORT, "configuration is not UTF-8"))?;
    let mut section = "";
    let mut values = BTreeMap::new();
    for line in text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
    {
        if line.starts_with('[') && line.ends_with(']') {
            section = line;
            continue;
        }
        let (key, value) = line
            .split_once('=')
            .ok_or_else(|| mismatch(EXPORT, "configuration line is malformed"))?;
        if values.insert((section, key.trim()), value.trim()).is_some() {
            return Err(mismatch(EXPORT, "configuration contains duplicate fields"));
        }
    }
    // Native interface exports omit IP addresses; import addressing is asserted
    // independently against the complete typed /ip/address inventory.
    if let Some(address) = values.get(&("[Interface]", "Address"))
        && **address != format!("198.18.{}.1/24", 211 + index)
    {
        return Err(mismatch(
            EXPORT,
            "optional exported address did not match selected input",
        ));
    }
    for (section, key, expected) in [
        ("[Interface]", "PrivateKey", KEYS[index].to_owned()),
        ("[Interface]", "ListenPort", (51981 + index).to_string()),
        ("[Peer]", "PublicKey", PUBLIC.to_owned()),
        ("[Peer]", "Endpoint", format!("192.0.2.{}:51820", 101 + index)),
        ("[Peer]", "AllowedIPs", format!("198.19.{}.0/24", 211 + index)),
        ("[Peer]", "PersistentKeepalive", "25".into()),
    ] {
        if values.get(&(section, key)).copied() != Some(expected.as_str()) {
            return Err(mismatch(
                EXPORT,
                "exported configuration did not match the selected private input",
            ));
        }
    }
    Ok(())
}

/// Only these filenames are owned; arbitrary private files are never deleted.
fn owned_file(file: &File) -> bool {
    file.name.as_deref().is_some_and(|name| FILES.contains(&name))
}

/// Remove constructor-derived rows only and check complete restoration even after failure.
async fn cleanup(
    context: &mut Context<'_>,
    before: &[WireGuardInterface],
    peers: &[WireGuardPeer],
    addresses: &[Address],
    files: &[File],
    routes: &[Route],
) -> Result<()> {
    let interfaces = read::<WireGuardInterface>(context, INTERFACES).await?;
    let owned: Vec<_> = interfaces
        .iter()
        .filter(|row| !before.iter().any(|prior| prior.id == row.id))
        .collect();
    let names: Vec<_> = owned.iter().filter_map(|row| row.name.as_ref()).collect();
    for row in read::<Address>(context, ADDRESSES).await? {
        if row.interface.as_ref().is_some_and(|name| names.contains(&name)) {
            let id = row
                .id
                .as_ref()
                .ok_or_else(|| mismatch(IMPORT, "cleanup address ID missing"))?
                .to_string();
            call(&context.client, "/ip/address/remove", &[("numbers", Some(&id))]).await?;
        }
    }
    for row in read::<WireGuardPeer>(context, PEERS).await? {
        if row.interface.as_ref().is_some_and(|name| names.contains(&name)) {
            let id = row
                .id
                .as_ref()
                .ok_or_else(|| mismatch(IMPORT, "cleanup peer ID missing"))?
                .to_string();
            call(
                &context.client,
                "/interface/wireguard/peers/remove",
                &[("numbers", Some(&id))],
            )
            .await?;
        }
    }
    for row in owned {
        let id = row
            .id
            .as_ref()
            .ok_or_else(|| mismatch(IMPORT, "cleanup interface ID missing"))?
            .to_string();
        call(
            &context.client,
            "/interface/wireguard/remove",
            &[("numbers", Some(&id))],
        )
        .await?;
    }
    for row in context.files().await?.iter().filter(|row| owned_file(row)) {
        let id = row
            .id
            .as_ref()
            .ok_or_else(|| mismatch(EXPORT, "cleanup file ID missing"))?
            .to_string();
        call(&context.client, "/file/remove", &[("numbers", Some(&id))]).await?;
    }
    if read::<WireGuardInterface>(context, INTERFACES).await? != before
        || read::<WireGuardPeer>(context, PEERS).await? != peers
        || read::<Address>(context, ADDRESSES).await? != addresses
        || context.files().await? != files
        || read::<Route>(context, "/ip/route/print").await? != routes
    {
        return Err(mismatch(
            IMPORT,
            "exchange cleanup did not restore complete configuration/file inventories",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_export_checks_keys_selectors_sections_and_peer_fields() {
        let config = format!(
            "[Interface]\nPrivateKey = {}\nListenPort = 51981\nAddress = 198.18.211.1/24\n[Peer]\nPublicKey = {PUBLIC}\nEndpoint = 192.0.2.101:51820\nAllowedIPs = 198.19.211.0/24\nPersistentKeepalive = 25\n",
            KEYS[0]
        );
        let body = |text: &str| serde_json::from_value::<SensitiveBytes>(serde_json::json!(text)).unwrap();
        assert!(validate_export(&body(&config), 0).is_ok());
        assert!(validate_export(&body(&config), 1).is_err());
        assert!(validate_export(&body(&config.replace(KEYS[0], KEYS[1])), 0).is_err());
        assert!(validate_export(&body(&config.replace("192.0.2.101", "192.0.2.102")), 0).is_err());
        assert!(validate_export(&body(&format!("{config}PublicKey = {PUBLIC}\n")), 0).is_err());
        let error = validate_export(&body(&config.replace("51981", "51982")), 0).unwrap_err();
        assert!(!error.to_string().contains(KEYS[0]));
    }
}
