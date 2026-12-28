// SPDX-License-Identifier: MIT OR Apache-2.0

//! Private disabled routing instances for independent child fixtures.

use mikrotik_types::api::routing::PimsmInstance;
use mikrotik_types::api::routing::RoutingOspfArea;
use mikrotik_types::api::routing::RoutingOspfInstance;
use mikrotik_types::api::routing::RoutingRipInstance;

use super::Context;
use super::create;
use crate::schema_audit::inventory::CommandFailure;
use crate::schema_audit::menu_batch::MenuFamily;
use crate::schema_audit::menu_batch::family::software::routing;

/// Distinct instance names keep concurrent families and peer rows independent.
pub(super) async fn prepare(context: &mut Context<'_>) -> Result<(), CommandFailure> {
    match context.family {
        MenuFamily::LegacyOspfVirtualLink => {
            create::<RoutingOspfInstance>(
                context,
                "/routing/ospf/instance",
                &[
                    ("name", "audit-batch-virtual-instance".into()),
                    ("disabled", "yes".into()),
                ],
            )
            .await?;
            for index in 0..2 {
                create::<RoutingOspfArea>(
                    context,
                    "/routing/ospf/area",
                    &[
                        ("name", format!("audit-batch-virtual-area-{index}")),
                        ("instance", "audit-batch-virtual-instance".into()),
                        ("area-id", format!("0.0.0.{}", 42 + index)),
                        ("type", "default".into()),
                        ("disabled", "yes".into()),
                    ],
                )
                .await?;
            }
            Ok(())
        }
        MenuFamily::RipInterfaceTemplate | MenuFamily::PimInterfaceTemplate => {
            for index in 0..2 {
                let attributes = [
                    ("name", format!("{}{index}", routing::parent(context.family))),
                    ("disabled", "yes".into()),
                ];
                if context.family == MenuFamily::RipInterfaceTemplate {
                    create::<RoutingRipInstance>(context, "/routing/rip/instance", &attributes).await?;
                } else {
                    create::<PimsmInstance>(context, "/routing/pimsm/instance", &attributes).await?;
                }
            }
            Ok(())
        }
        MenuFamily::RipStaticNeighbor if context.version.starts_with("7.") => {
            create::<RoutingRipInstance>(
                context,
                "/routing/rip/instance",
                &[
                    ("name", routing::parent(context.family).into()),
                    ("disabled", "yes".into()),
                ],
            )
            .await
        }
        MenuFamily::PimBsrCandidate | MenuFamily::PimRpCandidate | MenuFamily::PimStaticRp
            if context.version.starts_with("7.") =>
        {
            create::<PimsmInstance>(
                context,
                "/routing/pimsm/instance",
                &[
                    ("name", routing::parent(context.family).into()),
                    ("disabled", "yes".into()),
                ],
            )
            .await
        }
        MenuFamily::OspfArea => {
            create::<RoutingOspfInstance>(
                context,
                "/routing/ospf/instance",
                &[
                    ("name", "audit-batch-ospf-area-instance".into()),
                    ("disabled", "yes".into()),
                ],
            )
            .await
        }
        _ => Ok(()),
    }
}
