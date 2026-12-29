// SPDX-License-Identifier: MIT OR Apache-2.0

//! Private traffic ports, packet templates, and tunnel parents for configuration-only contracts.

use core::time::Duration;

use mikrotik_types::api::interface::WireGuardInterface;
use mikrotik_types::api::tool::TrafficGeneratorPort;
use mikrotik_types::api::tool::TrafficPacketTemplate;
use mikrotik_types::api::tool::TrafficRawPacketTemplate;
use tokio::time::Instant;
use tokio::time::sleep;

use super::Context;
use super::create;
use super::dependency_failure;
use crate::schema_audit::inventory::CommandFailure;
use crate::schema_audit::menu_batch::MenuFamily;
use crate::schema_audit::peers::record;

/// Parent IDs are retained in creation order for reverse child-first cleanup.
pub(super) async fn prepare(context: &mut Context<'_>) -> Result<(), CommandFailure> {
    for index in 0..2 {
        if context.family == MenuFamily::WireGuardPeer {
            create::<WireGuardInterface>(
                context,
                "/interface/wireguard",
                &[
                    ("name", format!("audit-batch-wireguard-peer-parent-{index}")),
                    ("listen-port", (14450 + index).to_string()),
                    ("disabled", "yes".into()),
                ],
            )
            .await?;
            continue;
        }
        let port = if context.family == MenuFamily::TrafficGeneratorStream {
            format!("audit-batch-stream-port-parent-{index}")
        } else if context.family == MenuFamily::TrafficRawPacketTemplate {
            format!("audit-batch-raw-port-parent-{index}")
        } else {
            format!("audit-batch-packet-port-parent-{index}")
        };
        create::<TrafficGeneratorPort>(
            context,
            "/tool/traffic-generator/port",
            &[
                ("name", port.clone()),
                ("interface", format!("ether{}", 2 + index)),
                ("disabled", "yes".into()),
            ],
        )
        .await?;
        if context.family == MenuFamily::TrafficGeneratorStream {
            create::<TrafficPacketTemplate>(
                context,
                "/tool/traffic-generator/packet-template",
                &[
                    ("name", format!("audit-batch-stream-template-parent-{index}")),
                    ("header-stack", "mac,ip,udp".into()),
                    ("ip-src", "192.0.2.1".into()),
                    ("ip-dst", "192.0.2.2".into()),
                    ("port", port),
                ],
            )
            .await?;
        }
    }
    if context.family == MenuFamily::TrafficGeneratorStream {
        wait_for_stream_templates(context).await?;
    }
    Ok(())
}

/// A packet template's generated raw row may lag its successful add completion.
async fn wait_for_stream_templates(context: &mut Context<'_>) -> Result<(), CommandFailure> {
    let path = "/tool/traffic-generator/raw-packet-template/print";
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let rows = context.call_path(path, &[]).await?.rows;
        record::<TrafficRawPacketTemplate>(&mut context.report, context.version, path, &rows).map_err(|_| {
            dependency_failure(
                "/tool/traffic-generator/raw-packet-template",
                "print",
                "generated stream template failed strict decoding",
            )
        })?;
        if (0..2).all(|index| {
            rows.iter().any(|row| {
                row.get("name") == Some(&format!("audit-batch-stream-template-parent-{index}"))
                    && row.get("port") == Some(&format!("audit-batch-stream-port-parent-{index}"))
                    && row.get("dynamic").is_some_and(|value| value == "true")
            })
        }) {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(dependency_failure(
                "/tool/traffic-generator/raw-packet-template",
                "print",
                "owned packet templates did not generate both stream dependencies within five seconds",
            ));
        }
        sleep(Duration::from_millis(100)).await;
    }
}
