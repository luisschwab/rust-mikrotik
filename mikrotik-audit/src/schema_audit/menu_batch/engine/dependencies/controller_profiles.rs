// SPDX-License-Identifier: MIT OR Apache-2.0

//! Private unbound Wi-Fi and disabled BGP parents for optional-field clearing.

use mikrotik_types::api::interface::WifiConfigurationProfile;
use mikrotik_types::api::routing::BgpInstance;

use super::Context;
use super::create;
use crate::schema_audit::inventory::CommandFailure;
use crate::schema_audit::menu_batch::MenuFamily;

/// The caller restricts these parent-dependent contracts to v7; v6 probes the absent child directly.
pub(super) async fn prepare(context: &mut Context<'_>) -> Result<(), CommandFailure> {
    match context.family {
        MenuFamily::WifiProvisioningClearing => {
            create::<WifiConfigurationProfile>(
                context,
                "/interface/wifi/configuration",
                &[
                    ("name", "audit-batch-wifi-clearing-parent".into()),
                    ("ssid", "audit-unbound-wifi".into()),
                ],
            )
            .await
        }
        MenuFamily::BgpConnectionClearing => {
            create::<BgpInstance>(
                context,
                "/routing/bgp/instance",
                &[
                    ("name", "audit-batch-bgp-connection-clearing-parent".into()),
                    ("as", "64514".into()),
                    ("router-id", "192.0.2.229".into()),
                    ("disabled", "yes".into()),
                ],
            )
            .await
        }
        _ => unreachable!("controller parent preparation requires a matched v7 family"),
    }
}
