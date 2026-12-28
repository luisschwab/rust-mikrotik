// SPDX-License-Identifier: MIT OR Apache-2.0

//! Actual delegated `DHCPv6` prefixes on v6 with IPv6 enabled and native v7 CHR.

use core::time::Duration;

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::Row;
use mikrotik_types::api::ip::Ipv6DhcpClient;
use mikrotik_types::api::ip::Ipv6DhcpServer;
use mikrotik_types::api::ip::Ipv6DhcpServerBinding;
use mikrotik_types::api::ip::Ipv6Pool;
use mikrotik_types::api::ip::Ipv6Route;
use mikrotik_types::primitives::DhcpClientStatus;
use mikrotik_types::primitives::DhcpDelegatedPrefix;
use mikrotik_types::primitives::DhcpDuid;
use mikrotik_types::primitives::DhcpLeaseStatus;
use mikrotik_types::primitives::DhcpReconfigureStatus;
use serde::de::DeserializeOwned;

#[path = "support/router_os_rows.rs"]
mod capture;
use capture::Capture;
fn strict<T: DeserializeOwned>(raw: &Row) -> T {
    let mut ignored = Vec::new();
    let typed = deserialize_with_ignored(raw, |field| ignored.push(field.to_owned())).unwrap();
    assert!(ignored.is_empty(), "unmodeled DHCPv6 fields: {ignored:?}");
    typed
}

#[test]
fn bound_clients_pools_bindings_and_routes_consume_every_captured_field() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-dhcpv6-live.json")).unwrap();
    assert_eq!(captures.len(), 10);
    for capture in captures {
        for raw in capture.rows {
            match capture.command.as_str() {
                "/ipv6/dhcp-client/print" => {
                    let row: Ipv6DhcpClient = strict(&raw);
                    assert_eq!(row.status, Some(DhcpClientStatus::Bound));
                    let prefix = row.prefix.unwrap();
                    assert_eq!(prefix.prefix().as_str(), "2001:db8:600::/64");
                    assert!(prefix.expires_after().as_duration() > Duration::ZERO);
                    assert_eq!(row.duid.unwrap().as_str(), "0x00030001025200000000");
                    assert_eq!(row.dhcp_server_v6.unwrap().to_string(), "fe80::52:ff:fe01:2");
                }
                "/ipv6/dhcp-server/print" => {
                    let row: Ipv6DhcpServer = strict(&raw);
                    assert_eq!(row.lease_time.unwrap().as_duration(), Duration::from_secs(120));
                    assert_eq!(row.invalid, Some(false));
                    assert_eq!(row.duid.unwrap().as_str(), "0x00030001025200010000");
                }
                "/ipv6/dhcp-server/binding/print" => {
                    let row: Ipv6DhcpServerBinding = strict(&raw);
                    assert_eq!(row.status, Some(DhcpLeaseStatus::Bound));
                    assert_eq!(row.dynamic, Some(true));
                    assert_eq!(row.address.unwrap().as_str(), "2001:db8:600::/64");
                    assert!(row.expires_after.unwrap().as_duration() > Duration::ZERO);
                    assert_eq!(row.prefix_pool.as_deref(), Some("audit-dhcp6-source"));
                    assert_eq!(
                        row.duid.unwrap().as_str(),
                        if capture.router_os_version == "6.49.22" {
                            "0x025200000000"
                        } else {
                            "0x00030001025200000000"
                        }
                    );
                }
                "/ipv6/pool/print" => {
                    let row: Ipv6Pool = strict(&raw);
                    assert_eq!(row.dynamic, Some(true));
                    let lifetime = row.valid_lifetime.or(row.expires_after).unwrap();
                    assert!(lifetime.as_duration() > Duration::ZERO);
                    if let Some(preferred) = row.preferred_lifetime {
                        assert!(preferred.as_duration() <= lifetime.as_duration());
                    }
                }
                "/ipv6/route/print" => {
                    let row: Ipv6Route = strict(&raw);
                    if row
                        .dst_address
                        .as_ref()
                        .is_some_and(|prefix| prefix.as_str() == "2001:db8:600::/64")
                    {
                        assert_eq!(row.active, Some(true));
                        assert_eq!(row.dynamic, Some(true));
                        assert_eq!(row.gateway.unwrap().to_string(), "fe80::52:ff:fe00:2%ether2");
                    }
                }
                other => panic!("unexpected endpoint {other}"),
            }
        }
    }
}

#[test]
fn delegated_prefixes_require_ipv6_and_a_valid_lifetime() {
    for value in ["2001:db8:600::/64, 1m51s", "2001:db8:600::/64,1m51s"] {
        let prefix: DhcpDelegatedPrefix = value.parse().unwrap();
        assert_eq!(prefix.expires_after().as_duration(), Duration::from_secs(111));
        assert_eq!(
            serde_json::from_value::<DhcpDelegatedPrefix>(serde_json::to_value(&prefix).unwrap()).unwrap(),
            prefix
        );
    }
    for value in [
        "192.0.2.0/24, 1m",
        "2001:db8::/129, 1m",
        "2001:db8::/64",
        "2001:db8::/64, bad-lifetime",
        "2001:db8::/64, 1m, 2m",
    ] {
        assert!(value.parse::<DhcpDelegatedPrefix>().is_err(), "accepted {value}");
    }
}

#[test]
fn dhcp_identifiers_validate_hex_bytes_without_inventing_legacy_headers() {
    for (wire, canonical) in [
        ("0X0003000102ABCDEF1234", "0x0003000102abcdef1234"),
        ("025200000000", "0x025200000000"),
    ] {
        let duid: DhcpDuid = wire.parse().unwrap();
        assert_eq!(duid.as_str(), canonical);
        assert_eq!(duid.payload(), &canonical[2..]);
        assert_eq!(
            serde_json::from_value::<DhcpDuid>(serde_json::to_value(&duid).unwrap()).unwrap(),
            duid
        );
    }
    for wire in ["", "0x", "0x123", "0xzz", "02:52:00:00:00:00"] {
        assert!(wire.parse::<DhcpDuid>().is_err());
    }
}

#[test]
fn captured_reconfigure_waiting_state_does_not_imply_client_acknowledgment() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-dhcpv6-reconfigure.json")).unwrap();
    assert_eq!(captures.len(), 4);
    for capture in captures {
        for raw in capture.rows {
            if capture.command == "/ipv6/dhcp-client/print" {
                let row: Ipv6DhcpClient = strict(&raw);
                assert_eq!(row.reconfigure_last_counter, Some(0));
                assert!(row.reconfigure_key.is_some());
                assert!(serde_json::to_value(&row).unwrap().get("reconfigure-key").is_none());
            } else {
                let row: Ipv6DhcpServerBinding = strict(&raw);
                assert!(row.reconfigure_key.is_some());
                if row.reconfigure_last_sent == Some(1) {
                    assert_eq!(
                        row.reconfigure_status,
                        Some(DhcpReconfigureStatus::WaitingForReconfigureResponse)
                    );
                }
                assert!(serde_json::to_value(&row).unwrap().get("reconfigure-key").is_none());
            }
        }
    }
}

#[test]
fn dhcpv6_binding_accepts_optional_client_fqdn() {
    let row = Row::from([("fqdn".into(), "client.example.invalid".into())]);
    assert_eq!(
        strict::<Ipv6DhcpServerBinding>(&row).fqdn.as_deref(),
        Some("client.example.invalid")
    );
    assert_eq!(strict::<Ipv6DhcpServerBinding>(&Row::default()).fqdn, None);
}
