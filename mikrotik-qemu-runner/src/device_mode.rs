// SPDX-License-Identifier: MIT OR Apache-2.0

//! Confirm device-mode changes through owned isolated VM power cycles.

use core::time::Duration;

use mikrotik_client::Error as ClientError;
use mikrotik_types::api::system::DeviceMode;
use tokio::time::timeout;

use crate::Error;
use crate::MikrotikD;
use crate::Result;
/// Allow the update request to reach the guest before simulating power loss.
const REQUEST_SETTLE_TIME: Duration = Duration::from_secs(3);
/// Bound draining the request after its transport was deliberately disconnected.
const UPDATE_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
/// Activate only traffic generation; preserve every other device-mode setting.
/// Returns true only when an update was actually sent and confirmed.
pub(crate) async fn activate_traffic_generation(guest: &mut MikrotikD) -> Result<bool> {
    let client = guest.client().await?;
    let rows = client
        .call_typed::<DeviceMode>("/system/device-mode/print", &[])
        .await?;
    if activation_needed(guest.name(), &rows)? {
        let update = client.call("/system/device-mode/update", &[("traffic-gen", Some("yes"))]);
        tokio::pin!(update);
        let completed = match timeout(REQUEST_SETTLE_TIME, &mut update).await {
            Ok(result) => {
                result?;
                true
            }
            Err(_) => false,
        };
        guest.power_cycle().await?;
        if !completed {
            match timeout(UPDATE_DRAIN_TIMEOUT, &mut update).await {
                Ok(Ok(_) | Err(ClientError::ConnectionClosed { .. } | ClientError::Transport { .. })) => {
                    // A host power cycle deliberately closes this request's
                    // transport. Success still requires typed readback below.
                }
                Ok(Err(error)) => return Err(error.into()),
                Err(_) => {
                    return Err(Error::Client(ClientError::Timeout {
                        operation: "drain /system/device-mode/update after power cycle",
                        duration: UPDATE_DRAIN_TIMEOUT,
                    }));
                }
            }
        }
        let fresh = guest.client().await?;
        let rows = fresh.call_typed::<DeviceMode>("/system/device-mode/print", &[]).await?;
        if activation_needed(guest.name(), &rows)? {
            return Err(Error::Assertion {
                router: guest.name().to_owned(),
                command: "/system/device-mode/update".to_owned(),
                message: "traffic-gen was not enabled after host power cycle".to_owned(),
            });
        }
        Ok(true)
    } else {
        Ok(false)
    }
}
/// Require one explicit flag; missing fields and empty reads are not enabled states.
fn activation_needed(router: &str, rows: &[DeviceMode]) -> Result<bool> {
    match rows {
        [mode] if mode.traffic_gen.is_some() => Ok(mode.traffic_gen == Some(false)),
        _ => Err(Error::Assertion {
            router: router.to_owned(),
            command: "/system/device-mode/print".to_owned(),
            message: "expected one row with an explicit traffic-gen field".to_owned(),
        }),
    }
}
#[cfg(test)]
mod tests {
    use core::slice;

    use super::*;
    #[test]
    fn mode_activation_requires_one_explicit_typed_flag() {
        assert!(activation_needed("owned", &[]).is_err());
        assert!(activation_needed("owned", &[DeviceMode::default()]).is_err());
        for (enabled, needed) in [(true, false), (false, true)] {
            let mode = DeviceMode {
                traffic_gen: Some(enabled),
                ..DeviceMode::default()
            };
            assert_eq!(activation_needed("owned", slice::from_ref(&mode)).unwrap(), needed);
            assert!(activation_needed("owned", &[mode.clone(), mode]).is_err());
        }
    }
}
