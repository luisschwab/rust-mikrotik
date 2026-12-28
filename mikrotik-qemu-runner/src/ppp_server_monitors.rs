// SPDX-License-Identifier: MIT OR Apache-2.0

//! Finite inactive PPP binding monitors select distinct owned users and preserve peers.

use std::collections::BTreeMap;
use std::collections::BTreeSet;

use mikrotik_client::Client;
use mikrotik_common::row::Row;
use mikrotik_types::api::interface::PppIpServerInterface;
use mikrotik_types::api::interface::PppServerMonitor;
use mikrotik_types::api::interface::PppoeServerInterface;

use crate::MikrotikD;
use crate::Result;
use crate::owned_calls::assertion;
use crate::owned_calls::call;
use crate::owned_calls::finish;

/// Field names observed after checked finite monitor replies and independent cleanup.
#[derive(Debug)]
pub struct PppServerMonitorAudit {
    /// Exact commands and their strictly decoded response fields.
    pub fields: BTreeMap<&'static str, BTreeSet<String>>,
}

/// The five software server binding tables require no physical interfaces or active peers.
const MENUS: [(&str, &str, &str, &str); 5] = [
    (
        "/interface/l2tp-server/add",
        "/interface/l2tp-server/print",
        "/interface/l2tp-server/monitor",
        "/interface/l2tp-server/remove",
    ),
    (
        "/interface/ovpn-server/add",
        "/interface/ovpn-server/print",
        "/interface/ovpn-server/monitor",
        "/interface/ovpn-server/remove",
    ),
    (
        "/interface/pppoe-server/add",
        "/interface/pppoe-server/print",
        "/interface/pppoe-server/monitor",
        "/interface/pppoe-server/remove",
    ),
    (
        "/interface/pptp-server/add",
        "/interface/pptp-server/print",
        "/interface/pptp-server/monitor",
        "/interface/pptp-server/remove",
    ),
    (
        "/interface/sstp-server/add",
        "/interface/sstp-server/print",
        "/interface/sstp-server/monitor",
        "/interface/sstp-server/remove",
    ),
];

/// Monitor two inactive owned bindings per protocol, by both actual ID and name.
///
/// Every reply must identify its selected user, differ from its peer, decode
/// strictly, and preserve the full typed binding inventory. Cleanup removes
/// only returned owned IDs and restores all prior rows. This covers inactive
/// monitor replies; active-session behavior needs separate live peer fixtures.
///
/// # Errors
/// Returns configuration, API, strict decoding, selection, or restoration failures.
pub async fn audit_ppp_server_monitors(guest: &MikrotikD) -> Result<PppServerMonitorAudit> {
    let client = guest.client().await?;
    let mut fields = BTreeMap::new();
    for (add, print, monitor, remove) in MENUS {
        let before = inventory(&client, print).await?;
        let mut owned = Vec::new();
        let exercise = exercise(&client, guest.name(), add, print, monitor, &before, &mut owned).await;
        let cleanup = cleanup(&client, guest.name(), print, remove, &owned, &before).await;
        fields.insert(monitor, finish(guest.name(), exercise, cleanup)?);
    }
    Ok(PppServerMonitorAudit { fields })
}

/// Decode whole print inventories before comparing rows, without projecting away fields.
async fn inventory(client: &Client, command: &'static str) -> Result<Vec<Row>> {
    let rows = call(client, command, &[]).await?.rows;
    if command == "/interface/pppoe-server/print" {
        Client::decode_rows::<PppoeServerInterface>(command, &rows)?;
    } else {
        Client::decode_rows::<PppIpServerInterface>(command, &rows)?;
    }
    Ok(rows)
}

/// Account markers differ so an ignored selector or a constant response cannot pass.
async fn exercise(
    client: &Client,
    router: &str,
    add: &'static str,
    print: &'static str,
    monitor: &'static str,
    before: &[Row],
    owned: &mut Vec<String>,
) -> Result<BTreeSet<String>> {
    let mut markers = Vec::new();
    for index in 0..2 {
        let name = format!("audit-monitor-{}-{index}", add.split('/').nth(2).unwrap_or("binding"));
        let user = format!("{name}-user");
        if before.iter().any(|row| row.get("name") == Some(&name)) {
            return Err(assertion(router, add, "owned binding marker already exists"));
        }
        let mut attributes = vec![
            ("name", Some(name.as_str())),
            ("user", Some(user.as_str())),
            ("disabled", Some("yes")),
        ];
        if add == "/interface/pppoe-server/add" {
            attributes.push(("service", Some(name.as_str())));
        }
        let response = call(client, add, &attributes).await?;
        let id = response
            .completion
            .get("ret")
            .cloned()
            .ok_or_else(|| assertion(router, add, "owned binding ID was not returned"))?;
        owned.push(id);
        markers.push((name, user));
    }
    let populated = inventory(client, print).await?;
    if populated.len() != before.len() + 2 || !before.iter().all(|row| populated.contains(row)) {
        return Err(assertion(router, print, "binding constructors changed prior inventory"));
    }
    let mut fields = BTreeSet::new();
    for ((name, user), id) in markers.iter().zip(owned.iter()) {
        if !populated.iter().any(|row| {
            row.get(".id") == Some(id)
                && row.get("name") == Some(name)
                && row.get("user") == Some(user)
                && row.get("disabled").map(String::as_str) == Some("true")
                && row.get("running").map(String::as_str) == Some("false")
        }) {
            return Err(assertion(
                router,
                print,
                "owned inactive binding differs from constructor",
            ));
        }
        for selector in [id, name] {
            let response = call(client, monitor, &[("numbers", Some(selector)), ("once", Some(""))]).await?;
            let typed = Client::decode_rows::<PppServerMonitor>(monitor, &response.rows)?;
            if typed.len() != 1
                || typed[0].user.as_ref() != Some(user)
                || (monitor == "/interface/pppoe-server/monitor" && typed[0].service.as_ref() != Some(name))
                || !response.completion.is_empty()
            {
                return Err(assertion(
                    router,
                    monitor,
                    "monitor does not identify selected inactive binding",
                ));
            }
            if inventory(client, print).await? != populated {
                return Err(assertion(router, monitor, "monitor changed target or peer bindings"));
            }
            fields.extend(response.rows.iter().flat_map(|row| row.keys().cloned()));
        }
    }
    Ok(fields)
}

/// Constructor-returned IDs are the only rows cleanup may remove.
async fn cleanup(
    client: &Client,
    router: &str,
    print: &'static str,
    remove: &'static str,
    owned: &[String],
    before: &[Row],
) -> Result<()> {
    for id in owned {
        call(client, remove, &[("numbers", Some(id))]).await?;
    }
    if inventory(client, print).await? != before {
        return Err(assertion(router, remove, "preexisting binding inventory changed"));
    }
    Ok(())
}
