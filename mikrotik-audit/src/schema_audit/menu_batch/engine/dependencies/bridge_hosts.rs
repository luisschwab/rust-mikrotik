// SPDX-License-Identifier: MIT OR Apache-2.0

//! Static forwarding entries live only on private disabled bridges and tunnels.

use mikrotik_types::api::interface::Bridge;
use mikrotik_types::api::interface::BridgePort;
use mikrotik_types::api::interface::EoipInterface;

use super::Context;
use super::create;
use crate::schema_audit::inventory::CommandFailure;

/// Remove parents by returned IDs only after their owned host entries are gone.
pub(super) async fn prepare(context: &mut Context<'_>) -> Result<(), CommandFailure> {
    for index in 0..2 {
        let bridge = format!("audit-batch-fdb-bridge-parent-{index}");
        let tunnel = format!("audit-batch-fdb-tunnel-parent-{index}");
        create::<Bridge>(
            context,
            "/interface/bridge",
            &[
                ("name", bridge.clone()),
                ("disabled", "yes".into()),
                ("protocol-mode", "none".into()),
            ],
        )
        .await?;
        create::<EoipInterface>(
            context,
            "/interface/eoip",
            &[
                ("name", tunnel.clone()),
                ("remote-address", "192.0.2.240".into()),
                ("tunnel-id", (4088 + index).to_string()),
                ("disabled", "yes".into()),
            ],
        )
        .await?;
        create::<BridgePort>(
            context,
            "/interface/bridge/port",
            &[("bridge", bridge), ("interface", tunnel), ("disabled", "yes".into())],
        )
        .await?;
    }
    Ok(())
}
