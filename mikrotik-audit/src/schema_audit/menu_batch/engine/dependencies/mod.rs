// SPDX-License-Identifier: MIT OR Apache-2.0

//! Private parent ownership for dependent software configuration contracts.
mod bridge_hosts;
mod controller_profiles;
mod dhcp;
mod infrastructure;
mod ospf;
mod policies;
mod routing;
mod templates;
use mikrotik_types::RouterOsId;
use mikrotik_types::api::ip::DhcpServerOption;
use mikrotik_types::api::ip::KidControl;
use mikrotik_types::api::routing::BgpInstance;
use mikrotik_types::api::service::Certificate;
use mikrotik_types::api::user::User;
use serde::de::DeserializeOwned;

use super::Context;
use crate::schema_audit::inventory::CommandFailure;
use crate::schema_audit::inventory::CommandFailureKind;
use crate::schema_audit::menu_batch::MenuFamily;
use crate::schema_audit::peers::record;

/// Only a successful parent add's returned ID authorizes cleanup.
pub(super) struct OwnedDependency {
    /// Exact parent menu.
    menu: &'static str,
    /// Owned row identifier.
    id: String,
}

/// Parents are unique per family, preventing concurrent fixtures from sharing state.
pub(super) async fn prepare(context: &mut Context<'_>) -> Result<(), CommandFailure> {
    if context.family == MenuFamily::BridgeHostClearing {
        return Box::pin(bridge_hosts::prepare(context)).await;
    }
    if context.version.starts_with("7.")
        && matches!(
            context.family,
            MenuFamily::BgpConnectionClearing | MenuFamily::WifiProvisioningClearing
        )
    {
        return Box::pin(controller_profiles::prepare(context)).await;
    }
    if context.family == MenuFamily::DhcpLease && context.version.starts_with("6.") {
        return dhcp::prepare(context).await;
    }
    if crate::schema_audit::menu_batch::family::software::ospf::matches(context.family) {
        return Box::pin(ospf::prepare(context)).await;
    }
    if matches!(
        context.family,
        MenuFamily::RipInterfaceTemplate
            | MenuFamily::LegacyOspfVirtualLink
            | MenuFamily::PimInterfaceTemplate
            | MenuFamily::RipStaticNeighbor
            | MenuFamily::PimBsrCandidate
            | MenuFamily::PimRpCandidate
            | MenuFamily::PimStaticRp
            | MenuFamily::OspfArea
    ) {
        return Box::pin(routing::prepare(context)).await;
    }
    if matches!(
        context.family,
        MenuFamily::Ipv6DhcpServerOptionSet
            | MenuFamily::IpsecPskKey
            | MenuFamily::IpsecIdentity
            | MenuFamily::IsisInterfaceTemplate
            | MenuFamily::GraphingQueue
    ) {
        return Box::pin(policies::prepare(context)).await;
    }
    if matches!(
        context.family,
        MenuFamily::BridgePort
            | MenuFamily::BridgeMsti
            | MenuFamily::Packing
            | MenuFamily::Macsec
            | MenuFamily::BridgeMstOverride
    ) {
        return Box::pin(infrastructure::prepare(context)).await;
    }
    if matches!(
        context.family,
        MenuFamily::TrafficPacketTemplate
            | MenuFamily::TrafficRawPacketTemplate
            | MenuFamily::TrafficGeneratorStream
            | MenuFamily::WireGuardPeer
    ) {
        return Box::pin(templates::prepare(context)).await;
    }
    prepare_remaining(context).await
}

/// Less common parent fixtures remain separate from routing and policy registries.
async fn prepare_remaining(context: &mut Context<'_>) -> Result<(), CommandFailure> {
    match context.family {
        MenuFamily::DhcpServerOptionSet => {
            for index in 0..2 {
                create::<DhcpServerOption>(
                    context,
                    "/ip/dhcp-server/option",
                    &[
                        ("name", format!("audit-batch-option-set-parent-{index}")),
                        ("code", (220 + index).to_string()),
                        ("value", "0x0304".into()),
                    ],
                )
                .await?;
            }
            Ok(())
        }
        MenuFamily::ScepRa => {
            create::<Certificate>(
                context,
                "/certificate",
                &[
                    ("name", "audit-batch-scep-ra-template".into()),
                    ("common-name", "audit-ra.invalid".into()),
                    ("days-valid", "1".into()),
                ],
            )
            .await
        }
        MenuFamily::SpecialLogin => {
            for index in 0..2 {
                create::<User>(
                    context,
                    "/user",
                    &[
                        ("name", format!("audit-batch-special-user-{index}")),
                        ("group", "full".into()),
                        ("password", "owned-temporary-fixture".into()),
                        ("disabled", "yes".into()),
                    ],
                )
                .await?;
            }
            Ok(())
        }
        MenuFamily::BgpVpn | MenuFamily::BgpEvpn => {
            let name = if context.family == MenuFamily::BgpVpn {
                "audit-batch-bgp-vpn-parent"
            } else {
                "audit-batch-bgp-evpn-parent"
            };
            create::<BgpInstance>(
                context,
                "/routing/bgp/instance",
                &[
                    ("name", name.into()),
                    ("as", "64512".into()),
                    ("router-id", "192.0.2.200".into()),
                    ("disabled", "yes".into()),
                ],
            )
            .await
        }
        MenuFamily::KidControlDevice => {
            create::<KidControl>(
                context,
                "/ip/kid-control",
                &[
                    ("name", "audit-batch-kid-device-parent".into()),
                    ("disabled", "yes".into()),
                ],
            )
            .await
        }
        _ => Ok(()),
    }
}

/// Strict parent readback must match its ownership marker and required disabled state before children exist.
async fn create<T: DeserializeOwned>(
    context: &mut Context<'_>,
    menu: &'static str,
    attributes: &[(&str, String)],
) -> Result<(), CommandFailure> {
    let path = format!("{menu}/print");
    let before = context.call_path(&path, &[]).await?.rows;
    let (marker, name) = attributes
        .iter()
        .find(|(key, _)| *key == "name")
        .or_else(|| attributes.iter().find(|(key, _)| *key == "interface"))
        .ok_or_else(|| dependency_failure(menu, "add", "private dependency has no ownership marker"))?;
    if before.iter().any(|row| row.get(*marker) == Some(name)) {
        return Err(dependency_failure(
            menu,
            "add",
            "private dependency marker already exists",
        ));
    }
    let added = context.call_path(&format!("{menu}/add"), attributes).await?;
    let id = added
        .completion
        .get("ret")
        .filter(|id| id.parse::<RouterOsId>().is_ok())
        .ok_or_else(|| dependency_failure(menu, "add", "dependency add did not return a valid row ID"))?;
    if before.iter().any(|row| row.get(".id") == Some(id)) {
        return Err(dependency_failure(
            menu,
            "add",
            "dependency returned a preexisting row ID",
        ));
    }
    context.dependencies.push(OwnedDependency { menu, id: id.clone() });
    let rows = context.call_path(&path, &[]).await?.rows;
    record::<T>(&mut context.report, context.version, &path, &rows).map_err(|_| CommandFailure {
        command: path.clone(),
        kind: CommandFailureKind::Decoding,
        message: "private dependency row failed strict decoding".into(),
    })?;
    if !rows.iter().any(|row| {
        row.get(".id") == Some(id)
            && row.get(*marker) == Some(name)
            && (menu != "/interface/bridge/port"
                || attributes
                    .iter()
                    .find(|(key, _)| *key == "bridge")
                    .is_some_and(|(_, bridge)| row.get("bridge") == Some(bridge)))
            && (!attributes.iter().any(|(key, _)| *key == "disabled")
                || row.get("disabled").is_some_and(|value| value == "true"))
    }) {
        return Err(dependency_failure(
            menu,
            "add",
            "private dependency identity or disabled state did not match",
        ));
    }
    Ok(())
}

/// Remove only returned parent IDs after child cleanup and verify their absence.
pub(super) async fn cleanup(context: &mut Context<'_>) {
    let owned = core::mem::take(&mut context.dependencies);
    // Children such as OSPF areas are added after their instances. Remove them first.
    for dependency in owned.into_iter().rev() {
        let result = async {
            context
                .call_path(
                    &format!("{}/remove", dependency.menu),
                    &[("numbers", dependency.id.clone())],
                )
                .await?;
            let rows = context
                .call_path(&format!("{}/print", dependency.menu), &[])
                .await?
                .rows;
            if rows.iter().any(|row| row.get(".id") == Some(&dependency.id)) {
                return Err(dependency_failure(
                    dependency.menu,
                    "remove",
                    "private dependency survived cleanup",
                ));
            }
            Ok(())
        }
        .await;
        if let Err(error) = result {
            context.failed(error);
        }
    }
}

/// Preserve the actual parent endpoint rather than reporting the child's add/remove path.
fn dependency_failure(menu: &str, operation: &str, message: &str) -> CommandFailure {
    CommandFailure {
        command: format!("{menu}/{operation}"),
        kind: CommandFailureKind::ValueMismatch,
        message: message.into(),
    }
}
