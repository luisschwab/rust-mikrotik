// SPDX-License-Identifier: MIT OR Apache-2.0

//! Verify the reset through actual software counters when the driver view omits them.

use core::time::Duration;

use mikrotik_client::Client;
use mikrotik_types::api::interface::EthernetInterface;
use mikrotik_types::api::interface::Interface;
use tokio::time::sleep;
use tokio::time::timeout;

use super::call;
use super::evidence;
use super::mismatch;
use super::record;
use super::traffic;
use crate::Error;
use crate::Result;
use crate::schema_audit::SchemaAuditReport;
use crate::schema_audit::inventory::CommandCoverage;
use crate::schema_audit::inventory::CommandExercise;

/// CHR may expose counters only through the generic interface table. Require a real reset there.
pub(super) async fn exercise(
    client: &Client,
    version: &str,
    report: &mut SchemaAuditReport,
    commands: &mut Vec<CommandCoverage>,
    selected: &EthernetInterface,
) -> Result<()> {
    let duration = Duration::from_secs(10);
    let before = timeout(duration, async {
        loop {
            let rows = interface_rows(client, version, report).await?;
            let selected = generic_interface(&rows, "ether2")?;
            if selected.rx_byte.is_some_and(|value| value >= 100_000)
                && selected.tx_byte.is_some_and(|value| value >= 100_000)
            {
                break Ok::<_, Error>(rows);
            }
            sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .map_err(|_| {
        mismatch(
            "/interface/print",
            "software counters did not converge after owned traffic",
        )
    })??;
    let row = generic_interface(&before, "ether2")?;
    let management = generic_interface(&before, "ether1")?;
    if !row.rx_byte.is_some_and(|value| value >= 100_000) || !row.tx_byte.is_some_and(|value| value >= 100_000) {
        return Err(mismatch(
            "/interface/print",
            "owned software counters lack packet traffic",
        ));
    }
    let id = selected
        .id
        .as_ref()
        .ok_or_else(|| mismatch("/interface/ethernet/reset-counters", "owned Ethernet ID missing"))?;
    let command = "/interface/ethernet/reset-counters";
    let raw = call(client, command, &[("numbers", Some(id.as_str()))]).await?;
    if !raw.is_empty() {
        return Err(mismatch(command, "reset returned unexpected data rows"));
    }
    let after = interface_rows(client, version, report).await?;
    let reset = generic_interface(&after, "ether2")?;
    let retained = generic_interface(&after, "ether1")?;
    if !reset.rx_byte.is_some_and(|value| value < 10_000)
        || !reset.tx_byte.is_some_and(|value| value < 10_000)
        || !matches!((management.rx_byte, retained.rx_byte), (Some(old), Some(new)) if new >= old)
        || !matches!((management.tx_byte, retained.tx_byte), (Some(old), Some(new)) if new >= old)
        || reset.id != row.id
        || reset.name != row.name
        || reset.disabled != row.disabled
        || reset.mac_address != row.mac_address
        || reset.mtu != row.mtu
    {
        return Err(mismatch(
            command,
            "accepted reset has no verified software-counter effect or changes independent state",
        ));
    }
    traffic(client, version, report).await?;
    let recovered = interface_rows(client, version, report).await?;
    let resumed = generic_interface(&recovered, "ether2")?;
    if !resumed.rx_byte.is_some_and(|value| value >= 100_000) || !resumed.tx_byte.is_some_and(|value| value >= 100_000)
    {
        return Err(mismatch(command, "software counters did not accumulate fresh traffic"));
    }
    let mut entry = evidence::<Interface>(command, &raw, CommandExercise::ProbedMutation { assertions: 8 }, 8);
    entry.verified_arguments.insert("numbers".into());
    commands.push(entry);
    Ok(())
}

/// Native generic rows expose software counters independently of driver-specific statistics.
async fn interface_rows(client: &Client, version: &str, report: &mut SchemaAuditReport) -> Result<Vec<Interface>> {
    let raw = call(client, "/interface/print", &[]).await?;
    record::<Interface>(report, version, "/interface/print", &raw)
}

/// Require the same sole configured Ethernet name in the generic view.
fn generic_interface<'a>(rows: &'a [Interface], name: &str) -> Result<&'a Interface> {
    let mut found = rows
        .iter()
        .filter(|row| row.name.as_ref().is_some_and(|value| value.as_str() == name));
    let row = found
        .next()
        .ok_or_else(|| mismatch("/interface/print", "owned interface missing"))?;
    if found.next().is_some() {
        return Err(mismatch("/interface/print", "owned interface ambiguous"));
    }
    Ok(row)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema_audit::test_router::Exchange;
    use crate::schema_audit::test_router::Router;

    #[tokio::test]
    async fn reset_must_preserve_management_counters_and_allow_new_traffic() {
        let print = "/interface/print";
        let reset = "/interface/ethernet/reset-counters";
        let management = ["!re", "=.id=*1", "=name=ether1", "=rx-byte=900", "=tx-byte=800"];
        let busy = ["!re", "=.id=*2", "=name=ether2", "=rx-byte=120000", "=tx-byte=125000"];
        let idle = ["!re", "=.id=*2", "=name=ether2", "=rx-byte=0", "=tx-byte=0"];
        let damaged = ["!re", "=.id=*1", "=name=ether1", "=rx-byte=0", "=tx-byte=0"];
        let selected = EthernetInterface {
            id: Some("*A".parse().unwrap()),
            ..EthernetInterface::default()
        };
        for preserved in [true, false] {
            let mut script = vec![
                Exchange::reply(print, &[&management, &busy]),
                Exchange::reply(reset, &[]),
                Exchange::reply(print, &[if preserved { &management } else { &damaged }, &idle]),
            ];
            if preserved {
                let response = &["!re", "=time=1ms", "=size=1400"][..];
                script.push(Exchange::reply("/ping", &[response; 90]));
                script.push(Exchange::reply(print, &[&management, &busy]));
            }
            let router = Router::start(script).await;
            let mut commands = Vec::new();
            let outcome = exercise(
                &router.client().await,
                "7.24.5",
                &mut SchemaAuditReport::default(),
                &mut commands,
                &selected,
            )
            .await;
            assert_eq!(outcome.is_ok(), preserved, "{outcome:?}");
            assert_eq!(commands.len(), usize::from(preserved));
            assert_eq!(router.requests().await[1], [reset, "=numbers=*A"]);
        }
    }
}
