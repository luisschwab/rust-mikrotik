// SPDX-License-Identifier: MIT OR Apache-2.0

//! Independent parent ownership for DHCP option sets, policies, and graphing.

use mikrotik_types::api::ip::IpsecPeer;
use mikrotik_types::api::ip::Ipv6DhcpServerOption;
use mikrotik_types::api::queue::SimpleQueue;
use mikrotik_types::api::routing::RoutingIsisInstance;

use super::Context;
use super::create;
use crate::schema_audit::inventory::CommandFailure;
use crate::schema_audit::menu_batch::MenuFamily;

/// Every child gets its own parent, so mutations never affect another family.
pub(super) async fn prepare(context: &mut Context<'_>) -> Result<(), CommandFailure> {
    for index in 0..2 {
        match context.family {
            MenuFamily::Ipv6DhcpServerOptionSet => {
                create::<Ipv6DhcpServerOption>(
                    context,
                    "/ipv6/dhcp-server/option",
                    &[
                        ("name", format!("audit-batch-v6-option-set-parent-{index}")),
                        ("code", (65010 + index).to_string()),
                        ("value", "0x0304".into()),
                    ],
                )
                .await?;
            }
            MenuFamily::IpsecPskKey => {
                create::<IpsecPeer>(
                    context,
                    "/ip/ipsec/peer",
                    &[
                        ("name", format!("audit-batch-psk-parent-{index}")),
                        ("address", format!("192.0.2.{}/32", 30 + index)),
                        ("disabled", "yes".into()),
                        ("exchange-mode", "ike2".into()),
                    ],
                )
                .await?;
            }
            MenuFamily::IpsecIdentity => {
                create::<IpsecPeer>(
                    context,
                    "/ip/ipsec/peer",
                    &[
                        ("name", format!("audit-batch-identity-parent-{index}")),
                        ("address", format!("192.0.2.{}/32", 20 + index)),
                        ("disabled", "yes".into()),
                    ],
                )
                .await?;
            }
            MenuFamily::IsisInterfaceTemplate => {
                if index != 0 {
                    continue;
                }
                create::<RoutingIsisInstance>(
                    context,
                    "/routing/isis/instance",
                    &[
                        ("name", format!("audit-batch-isis-template-parent-{index}")),
                        ("afi", "ip".into()),
                        ("areas", "49.0001".into()),
                        ("system-id", format!("0000.0000.{:04}", 20 + index)),
                        ("disabled", "yes".into()),
                    ],
                )
                .await?;
            }
            MenuFamily::GraphingQueue => {
                create::<SimpleQueue>(
                    context,
                    "/queue/simple",
                    &[
                        ("name", format!("audit-batch-graphing-parent-{index}")),
                        ("target", format!("198.18.{}.0/24", 210 + index)),
                        ("max-limit", "1M/2M".into()),
                        ("disabled", "yes".into()),
                    ],
                )
                .await?;
            }
            _ => unreachable!("dependent policy preparation requires a matched family"),
        }
    }
    Ok(())
}
