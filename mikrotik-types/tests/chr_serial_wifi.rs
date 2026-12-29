// SPDX-License-Identifier: MIT OR Apache-2.0

//! Decode captured, unbound software interfaces from both CHR major versions.

use core::time::Duration;

use mikrotik_types::Row;
use mikrotik_types::api::interface::SerialPppClientInterface;
use mikrotik_types::api::interface::SerialPppServerInterface;
use mikrotik_types::api::interface::WifiInterface;
use mikrotik_types::deserialize;
use mikrotik_types::primitives::SerialPortReference;
use mikrotik_types::primitives::interface::ArpTimeout;
use serde::Deserialize;

#[derive(Deserialize)]
struct Capture {
    version: String,
    command: String,
    rows: Vec<Row>,
    phase: Option<String>,
}

#[test]
fn captured_serial_and_unbound_wifi_rows_decode_without_hardware() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-serial-wifi-rows.json")).unwrap();
    for capture in captures {
        assert!(["7.24.5", "6.49.22", "7.20.7"].contains(&capture.version.as_str()));
        for row in capture.rows {
            match capture.command.as_str() {
                "/interface/ppp-client/print" => {
                    let parsed = deserialize::<SerialPppClientInterface>(&row).unwrap();
                    assert_eq!(parsed.port, Some(SerialPortReference::Unassigned));
                    assert_eq!(parsed.keepalive_timeout.unwrap().as_duration(), Duration::from_secs(30));
                    assert_eq!(parsed.disabled, Some(true));
                    assert_eq!(parsed.running, Some(false));
                    assert_eq!(parsed.max_mtu.unwrap().to_string(), "1500");
                }
                "/interface/ppp-server/print" => {
                    let parsed = deserialize::<SerialPppServerInterface>(&row).unwrap();
                    assert_eq!(parsed.port, Some(SerialPortReference::Unassigned));
                    assert_eq!(parsed.ring_count, Some(1));
                    assert_eq!(parsed.disabled, Some(true));
                    assert_eq!(parsed.running, Some(false));
                }
                "/interface/wifi/print" => {
                    let parsed = deserialize::<WifiInterface>(&row).unwrap();
                    assert_eq!(parsed.arp_timeout, Some(ArpTimeout::Auto));
                    assert_eq!(parsed.bound, Some(false));
                    if capture.phase.as_deref() == Some("reset") {
                        assert!(parsed.configuration_ssid.is_none());
                        assert_eq!(parsed.l2mtu, Some(1560));
                    } else {
                        assert_eq!(parsed.configuration_ssid.as_deref(), Some("audit-wifi"));
                    }
                    assert_eq!(parsed.radio_mac, parsed.mac_address);
                }
                command => panic!("unexpected captured command {command}"),
            }
        }
    }
}

#[test]
fn interface_domains_reject_invalid_wire_values_and_redact_modem_secrets() {
    for (field, value) in [
        ("data-channel", "-1"),
        ("keepalive-timeout", "yesterday"),
        ("disabled", "maybe"),
    ] {
        assert!(deserialize::<SerialPppClientInterface>(&Row::from([(field.into(), value.into())])).is_err());
    }
    for (field, value) in [("ring-count", "many"), ("running", "maybe")] {
        assert!(deserialize::<SerialPppServerInterface>(&Row::from([(field.into(), value.into())])).is_err());
    }
    for (field, value) in [
        ("radio-mac", "not-a-mac"),
        ("arp-timeout", "yesterday"),
        ("bound", "maybe"),
    ] {
        assert!(deserialize::<WifiInterface>(&Row::from([(field.into(), value.into())])).is_err());
    }
    let lifetime: ArpTimeout = "5m".parse().unwrap();
    assert_eq!(lifetime.to_string(), "5m");
    let row = Row::from([
        ("password".into(), "private-password".into()),
        ("modem-init".into(), "private-modem-token".into()),
    ]);
    let client = deserialize::<SerialPppClientInterface>(&row).unwrap();
    let server = deserialize::<SerialPppServerInterface>(&row).unwrap();
    for output in [
        format!("{client:?}"),
        format!("{server:?}"),
        serde_json::to_string(&client).unwrap(),
        serde_json::to_string(&server).unwrap(),
    ] {
        assert!(!output.contains("private-password"));
        assert!(!output.contains("private-modem-token"));
    }
    for value in ["serial0", "*1", "*ffffffff"] {
        let reference: SerialPortReference = value.parse().unwrap();
        assert_eq!(reference.to_string().parse::<SerialPortReference>().unwrap(), reference);
    }
    assert!("".parse::<SerialPortReference>().is_err());
}
