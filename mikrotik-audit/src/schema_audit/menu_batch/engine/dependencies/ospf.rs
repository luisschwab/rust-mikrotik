// SPDX-License-Identifier: MIT OR Apache-2.0

//! Disabled instances and private areas for independent OSPF child contracts.

use mikrotik_types::api::routing::RoutingOspfArea;
use mikrotik_types::api::routing::RoutingOspfInstance;

use super::Context;
use super::create;
use crate::schema_audit::inventory::CommandFailure;
use crate::schema_audit::menu_batch::MenuFamily;
use crate::schema_audit::menu_batch::family::software::ospf;

/// Leave unsupported child menus to their own availability probes.
pub(super) async fn prepare(context: &mut Context<'_>) -> Result<(), CommandFailure> {
    let legacy = context.version.starts_with("6.");
    if context.family == MenuFamily::LegacyRipNetwork
        || legacy
            && matches!(
                context.family,
                MenuFamily::OspfInterfaceTemplate | MenuFamily::OspfStaticNeighbor
            )
        || !legacy
            && matches!(
                context.family,
                MenuFamily::LegacyOspfNetwork | MenuFamily::LegacyOspfNbmaNeighbor
            )
    {
        return Ok(());
    }
    for index in 0..2 {
        create::<RoutingOspfInstance>(
            context,
            "/routing/ospf/instance",
            &[
                ("name", ospf::parent(context.family, index)),
                ("disabled", "yes".into()),
            ],
        )
        .await?;
        if context.family != MenuFamily::LegacyOspfNbmaNeighbor {
            create::<RoutingOspfArea>(
                context,
                "/routing/ospf/area",
                &[
                    ("name", ospf::area(context.family, index)),
                    ("instance", ospf::parent(context.family, index)),
                    ("area-id", format!("0.0.0.{}", 40 + index)),
                    ("type", "stub".into()),
                ],
            )
            .await?;
        }
    }
    Ok(())
}
