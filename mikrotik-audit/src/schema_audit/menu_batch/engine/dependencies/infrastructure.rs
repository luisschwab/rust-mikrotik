// SPDX-License-Identifier: MIT OR Apache-2.0

//! Private bridge and encryption parents belong only to their infrastructure fixture.

use mikrotik_types::api::interface::Bridge;
use mikrotik_types::api::interface::BridgePort;
use mikrotik_types::api::interface::EoipInterface;
use mikrotik_types::api::interface::MacsecProfile;

use super::Context;
use super::create;
use crate::schema_audit::inventory::CommandFailure;
use crate::schema_audit::menu_batch::MenuFamily;

/// Construct separate parents for each owned row, then remove them after their children.
pub(super) async fn prepare(context: &mut Context<'_>) -> Result<(), CommandFailure> {
    for index in 0..2 {
        match context.family {
            MenuFamily::BridgePort => {
                if index == 0 {
                    create::<Bridge>(
                        context,
                        "/interface/bridge",
                        &[
                            ("name", "audit-batch-bridge-port-parent".into()),
                            ("protocol-mode", "none".into()),
                        ],
                    )
                    .await?;
                    create::<EoipInterface>(
                        context,
                        "/interface/eoip",
                        &[
                            ("name", "audit-batch-bridge-port-sentinel".into()),
                            ("remote-address", "192.0.2.240".into()),
                            ("tunnel-id", "4094".into()),
                            ("disabled", "yes".into()),
                        ],
                    )
                    .await?;
                }
            }
            MenuFamily::BridgeMstOverride => {
                let bridge = format!("audit-batch-mst-override-parent-{index}");
                create::<Bridge>(
                    context,
                    "/interface/bridge",
                    &[
                        ("name", bridge.clone()),
                        ("protocol-mode", "mstp".into()),
                        ("vlan-filtering", "yes".into()),
                    ],
                )
                .await?;
                create::<BridgePort>(
                    context,
                    "/interface/bridge/port",
                    &[("bridge", bridge), ("interface", format!("ether{}", 2 + index))],
                )
                .await?;
            }
            MenuFamily::BridgeMsti => {
                create::<Bridge>(
                    context,
                    "/interface/bridge",
                    &[
                        ("name", format!("audit-batch-msti-parent-{index}")),
                        ("protocol-mode", "mstp".into()),
                        ("vlan-filtering", "yes".into()),
                    ],
                )
                .await?;
            }
            MenuFamily::Packing => {
                create::<Bridge>(
                    context,
                    "/interface/bridge",
                    &[
                        ("name", format!("audit-batch-packing-parent-{index}")),
                        ("protocol-mode", "none".into()),
                    ],
                )
                .await?;
            }
            MenuFamily::Macsec => {
                let mut attributes = vec![
                    ("name", format!("audit-batch-macsec-parent-{index}")),
                    ("server-priority", "20".into()),
                ];
                if cipher_property(context.version) {
                    attributes.push(("ciphers", "aes-gcm-128".into()));
                }
                create::<MacsecProfile>(context, "/interface/macsec/profile", &attributes).await?;
            }
            _ => unreachable!("infrastructure parent preparation requires a matched family"),
        }
    }
    Ok(())
}

/// v7.23 introduced the required cipher list; older profiles reject the field.
fn cipher_property(version: &str) -> bool {
    version.starts_with("7.")
        && version
            .split('.')
            .nth(1)
            .and_then(|minor| minor.parse::<u8>().ok())
            .is_some_and(|minor| minor >= 23)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cipher_property_matches_the_catalog_profile_dialect() {
        for version in ["6.49.22", "7.20.7", "7.21.5", "7.22.3"] {
            assert!(!cipher_property(version));
        }
        for version in ["7.23", "7.23.1", "7.23.7", "7.24.5"] {
            assert!(cipher_property(version));
        }
    }
}
