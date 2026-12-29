// SPDX-License-Identifier: MIT OR Apache-2.0

//! Signaling overrides prove VPLS reset behavior without assuming that unspecified MTU resets.

use core::net::IpAddr;
use core::net::Ipv4Addr;

use mikrotik_client::Error as ClientError;
use mikrotik_types::api::interface::VplsInterface;

use super::Context;
use super::empty_response;
use super::mismatch;
use crate::Error;
use crate::Result;
use crate::schema_audit::inventory::CommandExercise;
use crate::schema_audit::inventory::CommandOrigin;
use crate::schema_audit::inventory::empty_coverage;
use crate::schema_audit::scalar_wire::vpls_id_matches;

/// Private interfaces remain disabled and unconnected to management.
const NAMES: [&str; 2] = ["audit-owned-reset-vpls-0", "audit-owned-reset-vpls-1"];

/// Cleanup changes only newly created interface IDs and checks their disappearance.
pub(super) async fn audit(context: &mut Context<'_>) {
    let mut owned = Vec::new();
    if let Err(error) = exercise(context, &mut owned).await {
        context.failed("/interface/vpls/reset", &error);
    }
    for id in &owned {
        if let Err(error) = context.call("/interface/vpls/remove", &[("numbers", Some(id))]).await {
            context.failed("/interface/vpls/remove", &error);
        }
    }
    if !owned.is_empty() {
        match context.rows::<VplsInterface>("/interface/vpls/print").await {
            Ok(rows)
                if rows
                    .iter()
                    .any(|row| row.name.as_deref().is_some_and(|name| NAMES.contains(&name))) =>
            {
                context.failed(
                    "/interface/vpls/remove",
                    &mismatch("/interface/vpls/remove", "owned interface remained after cleanup"),
                );
            }
            Ok(_) => {}
            Err(error) => context.failed("/interface/vpls/print", &error),
        }
    }
}

/// Required signaling values make reset valid; only changed overrides earn argument credit.
async fn exercise(context: &mut Context<'_>, owned: &mut Vec<String>) -> Result<()> {
    let original = context.rows::<VplsInterface>("/interface/vpls/print").await?;
    if original
        .iter()
        .any(|row| row.name.as_deref().is_some_and(|name| NAMES.contains(&name)))
    {
        return Err(mismatch("/interface/vpls/add", "private interface name already exists"));
    }
    let peer_field = if context.version.starts_with("6.") {
        "remote-peer"
    } else {
        "peer"
    };
    for (index, name) in NAMES.into_iter().enumerate() {
        let peer = format!("192.0.2.{}", 20 + index);
        let signaling_id = format!("64512:{}", 20 + index);
        let result = context
            .call(
                "/interface/vpls/add",
                &[
                    ("name", Some(name)),
                    (peer_field, Some(&peer)),
                    ("vpls-id", Some(&signaling_id)),
                    ("disabled", Some("yes")),
                ],
            )
            .await?;
        owned.push(
            result
                .completion
                .get("ret")
                .cloned()
                .ok_or_else(|| mismatch("/interface/vpls/add", "new owned ID missing"))?,
        );
    }
    context
        .call(
            "/interface/vpls/set",
            &[("numbers", Some(&owned[0])), ("mtu", Some("1400"))],
        )
        .await?;
    let before = context.rows::<VplsInterface>("/interface/vpls/print").await?;
    scalar(context, &owned[0], "mtu", "1400").await?;
    let result = context
        .call(
            "/interface/vpls/reset",
            &[
                ("numbers", Some(&owned[0])),
                (peer_field, Some("192.0.2.22")),
                ("vpls-id", Some("64512:22")),
                ("disabled", Some("yes")),
            ],
        )
        .await;
    match result {
        Err(Error::Client(error @ ClientError::UnsupportedCommand { .. })) => {
            context.unavailable("/interface/vpls/reset", &error);
            return Ok(());
        }
        Err(error) => return Err(error),
        Ok(result) => empty_response("/interface/vpls/reset", &result)?,
    }
    let after = context.rows::<VplsInterface>("/interface/vpls/print").await?;
    validate_override(&before, &after, NAMES, context.version.starts_with("6."))?;
    for (property, expected) in [("mtu", "1400"), (peer_field, "192.0.2.22"), ("vpls-id", "64512:22")] {
        scalar(context, &owned[0], property, expected).await?;
    }
    let mut entry = empty_coverage("/interface/vpls/reset".into(), CommandOrigin::Fixture);
    entry.assertions = 9;
    entry.exercise = CommandExercise::ProbedMutation { assertions: 9 };
    entry
        .verified_arguments
        .extend(["numbers".into(), peer_field.into(), "vpls-id".into()]);
    context.commands.push(entry);
    Ok(())
}

/// Native resets retain unspecified MTU and change only explicit signaling overrides.
fn validate_override(before: &[VplsInterface], after: &[VplsInterface], names: [&str; 2], legacy: bool) -> Result<()> {
    let target = selected(before, names[0])?;
    let peer = selected(before, names[1])?;
    if target.mtu != Some(1400) || target.disabled != Some(true) || peer.disabled != Some(true) {
        return Err(mismatch(
            "/interface/vpls/print",
            "positive disabled MTU control is missing",
        ));
    }
    let mut expected = target.clone();
    if legacy {
        expected.remote_peer = Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 22)));
    } else {
        expected.peer = Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 22)));
    }
    expected.vpls_id = Some("64512:22".into());
    if target == &expected || selected(after, names[0])? != &expected || selected(after, names[1])? != peer {
        return Err(mismatch(
            "/interface/vpls/reset",
            "signaling overrides, MTU preservation, or independent peer failed",
        ));
    }
    Ok(())
}

/// Duplicate or missing names cannot witness a targeted reset.
fn selected<'a>(rows: &'a [VplsInterface], name: &str) -> Result<&'a VplsInterface> {
    let mut found = rows.iter().filter(|row| row.name.as_deref() == Some(name));
    let row = found
        .next()
        .ok_or_else(|| mismatch("/interface/vpls/print", "owned interface missing"))?;
    if found.next().is_some() {
        return Err(mismatch("/interface/vpls/print", "owned interface duplicated"));
    }
    Ok(row)
}

/// Exact native scalar reads independently witness the overridden fields and preserved MTU.
async fn scalar(context: &Context<'_>, id: &str, property: &str, expected: &str) -> Result<()> {
    let result = context
        .call(
            "/interface/vpls/get",
            &[("number", Some(id)), ("value-name", Some(property))],
        )
        .await?;
    if result.rows.is_empty()
        && result.completion.len() == 1
        && result.completion.get("ret").is_some_and(|scalar| {
            scalar == expected || vpls_id_matches("/interface/vpls/get", property, scalar, expected)
        })
    {
        Ok(())
    } else {
        Err(mismatch(
            "/interface/vpls/get",
            "scalar does not match its typed owned postcondition",
        ))
    }
}

#[cfg(test)]
mod tests {
    use mikrotik_common::serde::deserialize_with_ignored;
    use mikrotik_types::Row;
    use serde::Deserialize;

    use super::VplsInterface;
    use super::validate_override;

    #[derive(Deserialize)]
    struct Capture {
        router_os_version: String,
        command: String,
        rows: Vec<Row>,
        traps: Vec<serde_json::Value>,
    }

    #[test]
    fn native_vpls_reset_changes_only_overrides_and_preserves_the_peer() {
        let captures: Vec<Capture> =
            serde_json::from_str(include_str!("../../../tests/fixtures/chr-vpls-reset-overrides.json")).unwrap();
        let names = ["auditCaptureVpls0", "auditCaptureVpls1"];
        for version in ["7.24.5", "7.24.2", "6.49.22"] {
            let calls = captures
                .iter()
                .filter(|call| call.router_os_version == version)
                .collect::<Vec<_>>();
            let prints = calls
                .iter()
                .filter(|call| call.command == "/interface/vpls/print")
                .map(|call| {
                    call.rows
                        .iter()
                        .map(|row| {
                            let mut ignored = Vec::new();
                            let interface: VplsInterface =
                                deserialize_with_ignored(row, |field| ignored.push(field.to_owned())).unwrap();
                            assert!(ignored.is_empty(), "{ignored:?}");
                            interface
                        })
                        .collect::<Vec<_>>()
                })
                .collect::<Vec<_>>();
            assert_eq!(prints.len(), 3);
            let reset = calls
                .iter()
                .find(|call| call.command == "/interface/vpls/reset")
                .unwrap();
            if version.starts_with("6.") {
                assert_eq!(reset.traps[0]["message"], "no such command");
                assert_eq!(prints[1], prints[2]);
                continue;
            }
            assert!(reset.traps.is_empty());
            assert!(validate_override(&prints[1], &prints[2], names, false).is_ok());
            assert!(validate_override(&prints[1], &prints[1], names, false).is_err());
            let mut changed_peer = prints[2].clone();
            changed_peer
                .iter_mut()
                .find(|row| row.name.as_deref() == Some(names[1]))
                .unwrap()
                .mtu = Some(1400);
            assert!(validate_override(&prints[1], &changed_peer, names, false).is_err());
        }
    }
}
