// SPDX-License-Identifier: MIT OR Apache-2.0

//! Authenticated DHCP force-renew captures with credentials redacted at collection.

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::Row;
use mikrotik_types::api::ip::DhcpClient;
use mikrotik_types::api::ip::DhcpLease;
use mikrotik_types::api::ip::DhcpServer;
use mikrotik_types::primitives::DhcpReconfigureStatus;
use serde::Deserialize;
use serde::de::DeserializeOwned;

#[derive(Deserialize)]
struct Capture {
    router_os_version: String,
    phase: String,
    command: String,
    rows: Vec<Row>,
}

fn strict<T: DeserializeOwned>(row: &Row) -> T {
    let mut ignored = Vec::new();
    let typed = deserialize_with_ignored(row, |field| ignored.push(field.to_owned())).unwrap();
    assert!(ignored.is_empty(), "unmodeled reconfiguration fields: {ignored:?}");
    typed
}

#[test]
fn authenticated_force_renew_counters_decode_and_keys_never_serialize() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-dhcp-reconfigure.json")).unwrap();
    assert_eq!(captures.len(), 9);
    for capture in captures {
        assert_eq!(capture.router_os_version, "7.24.5");
        let expected = match capture.phase.as_str() {
            "before" => 0,
            "after-first" => 1,
            "after-second" => 2,
            other => panic!("unexpected phase {other}"),
        };
        for raw in capture.rows {
            match capture.command.as_str() {
                "/ip/dhcp-client/print" => {
                    let row: DhcpClient = strict(&raw);
                    if raw.get("interface").is_some_and(|name| name == "ether2") {
                        assert_eq!(row.reconfigure_last_counter, Some(expected));
                        assert_eq!(row.allow_reconfigure, Some(true));
                        assert!(row.reconfigure_key.is_some());
                        assert!(
                            !serde_json::to_value(&row)
                                .unwrap()
                                .as_object()
                                .unwrap()
                                .contains_key("reconfigure-key")
                        );
                    }
                }
                "/ip/dhcp-server/lease/print" => {
                    let row: DhcpLease = strict(&raw);
                    assert_eq!(row.reconfigure_last_sent, Some(expected));
                    assert!(row.reconfigure_key.is_some());
                    assert!(
                        !serde_json::to_value(&row)
                            .unwrap()
                            .as_object()
                            .unwrap()
                            .contains_key("reconfigure-key")
                    );
                }
                "/ip/dhcp-server/print" => {
                    let row: DhcpServer = strict(&raw);
                    assert_eq!(row.use_reconfigure, Some(true));
                }
                other => panic!("unexpected endpoint {other}"),
            }
        }
    }
}

#[test]
fn counter_domains_reject_malformed_negative_and_overflowing_values() {
    for value in ["1s", "-1", "18446744073709551616"] {
        assert!(
            mikrotik_types::deserialize::<DhcpClient>(&Row::from([(
                "reconfigure-last-counter".to_owned(),
                value.to_owned()
            )]))
            .is_err()
        );
        assert!(
            mikrotik_types::deserialize::<DhcpLease>(&Row::from([(
                "reconfigure-last-sent".to_owned(),
                value.to_owned()
            )]))
            .is_err()
        );
    }
}

#[test]
fn modeled_keys_are_hidden_in_debug_and_serialized_public_rows() {
    let value = "synthetic-authentication-material";
    let raw = Row::from([("reconfigure-key".to_owned(), value.to_owned())]);
    let client: DhcpClient = strict(&raw);
    let lease: DhcpLease = strict(&raw);
    assert!(!format!("{client:?} {lease:?}").contains(value));
    assert!(!serde_json::to_string(&client).unwrap().contains(value));
    assert!(!serde_json::to_string(&lease).unwrap().contains(value));
}

#[test]
fn transient_waiting_status_decodes_and_future_labels_are_preserved() {
    let captures: Vec<Capture> =
        serde_json::from_str(include_str!("fixtures/chr-dhcp-reconfigure-waiting.json")).unwrap();
    let row: DhcpLease = strict(&captures[0].rows[0]);
    assert_eq!(
        row.reconfigure_status,
        Some(DhcpReconfigureStatus::WaitingToSendForceRenew)
    );
    for label in ["Waiting to send FORCERENEW", "future progress label"] {
        let value: DhcpReconfigureStatus = label.parse().unwrap();
        assert_eq!(value.to_string(), label);
        assert_eq!(
            serde_json::from_value::<DhcpReconfigureStatus>(serde_json::to_value(&value).unwrap()).unwrap(),
            value
        );
    }
}
