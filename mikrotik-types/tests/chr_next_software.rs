// SPDX-License-Identifier: MIT OR Apache-2.0

//! Captured software rows and strict BGP route distinguisher boundaries.

use mikrotik_types::Row;
use mikrotik_types::api::interface::Dot1xServer;
use mikrotik_types::api::ip::KidControlDevice;
use mikrotik_types::api::routing::BgpEvpn;
use mikrotik_types::api::routing::BgpLabelAllocationPolicy;
use mikrotik_types::api::routing::BgpVpls;
use mikrotik_types::api::routing::BgpVpn;
use mikrotik_types::api::service::Certificate;
use mikrotik_types::api::service::Disk;
use mikrotik_types::api::service::SerialAccessProtocol;
use mikrotik_types::api::service::SerialRemoteAccess;
use mikrotik_types::deserialize;
use mikrotik_types::primitives::BgpRouteDistinguisher;
use mikrotik_types::primitives::IpHostOrPrefix;
use mikrotik_types::primitives::SerialPortReference;

#[path = "support/versioned_rows.rs"]
mod capture;
use capture::Capture;

#[test]
fn software_captures_decode_with_typed_ids_addresses_durations_and_sizes() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-next-software-rows.json")).unwrap();
    for capture in captures {
        assert!(["7.24.5", "7.20.7", "6.49.22"].contains(&capture.version.as_str()));
        for row in capture.rows {
            match capture.command.as_str() {
                "/routing/bgp/vpn/print" => {
                    let parsed = deserialize::<BgpVpn>(&row).unwrap();
                    assert_eq!(parsed.route_distinguisher.unwrap().to_string(), "64512:1");
                    assert_eq!(parsed.label_allocation_policy, Some(BgpLabelAllocationPolicy::PerVrf));
                }
                "/routing/bgp/vpls/print" => {
                    let parsed = deserialize::<BgpVpls>(&row).unwrap();
                    assert_eq!(parsed.rd.unwrap().to_string(), "64512:2");
                    assert_eq!(parsed.site_id, Some(1));
                }
                "/routing/bgp/evpn/print" => {
                    let parsed = deserialize::<BgpEvpn>(&row).unwrap();
                    assert_eq!(parsed.rd.unwrap().to_string(), "64512:3");
                    assert_eq!(parsed.vni, Some(4100));
                }
                "/port/remote-access/print" => {
                    let parsed = deserialize::<SerialRemoteAccess>(&row).unwrap();
                    assert_eq!(parsed.protocol, Some(SerialAccessProtocol::Rfc2217));
                    if capture.version == "7.24.5" {
                        assert_eq!(parsed.ip_port, Some(35000));
                        assert_eq!(parsed.remote_addresses[0].to_string(), "192.0.2.1");
                        assert_eq!(parsed.port, Some(SerialPortReference::Unassigned));
                    } else {
                        assert_eq!(parsed.tcp_port, Some(35000));
                        assert_eq!(parsed.allowed_addresses[0].to_string(), "192.0.2.1");
                        assert_eq!(parsed.port.unwrap().to_string(), "serial0");
                    }
                }
                "/certificate/print" => {
                    let parsed = deserialize::<Certificate>(&row).unwrap();
                    assert_eq!(parsed.days_valid, Some(365));
                    assert_eq!(parsed.common_name.as_deref(), Some("audit.invalid"));
                    // The captured generic redactor hid the presence flag; live audit checks it.
                    assert!(parsed.private_key.is_none());
                }
                "/disk/print" => {
                    let parsed = deserialize::<Disk>(&row).unwrap();
                    assert_eq!(parsed.tmpfs_max_size.unwrap().to_string(), "16000000");
                    assert_eq!(parsed.disabled, Some(true));
                }
                "/interface/dot1x/server/print" => {
                    let parsed = deserialize::<Dot1xServer>(&row).unwrap();
                    assert_eq!(parsed.interface.unwrap().to_string(), "ether2");
                    assert_eq!(parsed.disabled, Some(true));
                }
                "/ip/kid-control/device/print" => {
                    let parsed = deserialize::<KidControlDevice>(&row).unwrap();
                    assert_eq!(parsed.mac_address.unwrap().to_string(), "02:00:00:54:20:01");
                    assert_eq!(parsed.blocked, Some(false));
                }
                path => panic!("unexpected capture {path}"),
            }
        }
    }
}

#[test]
fn route_distinguisher_requires_the_rfc_administrator_and_assigned_widths() {
    for wire in [
        "0:0",
        "65535:4294967295",
        "65536:65535",
        "4294967295:65535",
        "192.0.2.1:65535",
    ] {
        let parsed: BgpRouteDistinguisher = wire.parse().unwrap();
        assert_eq!(parsed.to_string(), wire);
        assert_eq!(
            serde_json::from_str::<BgpRouteDistinguisher>(&serde_json::to_string(&parsed).unwrap()).unwrap(),
            parsed
        );
    }
    for wire in [
        "",
        "1",
        "1:2:3",
        "65536:65536",
        "192.0.2.1:65536",
        "4294967296:1",
        "1:4294967296",
        "bad:1",
        "1:-1",
        "2001:db8::1:2",
    ] {
        assert!(wire.parse::<BgpRouteDistinguisher>().is_err(), "accepted {wire}");
    }
    for (key, value) in [("rd", "65536:65536"), ("site-id", "-1"), ("disabled", "perhaps")] {
        assert!(deserialize::<BgpVpls>(&Row::from([(key.into(), value.into())])).is_err());
    }
    assert!(deserialize::<KidControlDevice>(&Row::from([("mac-address".into(), "invalid".into())])).is_err());
    assert!(deserialize::<Disk>(&Row::from([("tmpfs-max-size".into(), "unlimited-invalid".into())])).is_err());
}

#[test]
fn lifecycle_counters_and_row_links_are_validated_instead_of_discarded() {
    let disk = deserialize::<Disk>(&Row::from([
        ("total-inodes".into(), "4096".into()),
        ("free-inodes".into(), "4090".into()),
        ("tcg-opal-self-encryption-enabled".into(), "false".into()),
    ]))
    .unwrap();
    assert_eq!(disk.total_inodes, Some(4096));
    assert_eq!(disk.free_inodes, Some(4090));
    assert_eq!(disk.tcg_opal_self_encryption_enabled, Some(false));
    let kid = deserialize::<KidControlDevice>(&Row::from([
        ("bytes-up".into(), "18446744073709551615".into()),
        ("rate-down".into(), "0".into()),
    ]))
    .unwrap();
    assert_eq!(kid.bytes_up, Some(u64::MAX));
    assert_eq!(kid.rate_down, Some(0));
    let evpn = deserialize::<BgpEvpn>(&Row::from([(".nextid".into(), "*2".into())])).unwrap();
    assert_eq!(evpn.next_id.unwrap().to_string(), "*2");
    assert!(deserialize::<BgpEvpn>(&Row::from([(".nextid".into(), "bad".into())])).is_err());
    assert!(deserialize::<KidControlDevice>(&Row::from([("bytes-down".into(), "-1".into())])).is_err());
    assert!(deserialize::<Disk>(&Row::from([("free-inodes".into(), "many".into())])).is_err());
}

#[test]
fn serial_forwarding_networks_ports_and_protocols_reject_invalid_wire_values() {
    for (key, value) in [
        ("ip-port", "65536"),
        ("tcp-port", "-1"),
        ("protocol", "invalid"),
        ("remote-addresses", "192.0.2.1,not-an-ip"),
        ("allowed-addresses", "192.0.2.0/33"),
    ] {
        assert!(deserialize::<SerialRemoteAccess>(&Row::from([(key.into(), value.into())])).is_err());
    }
    for wire in ["192.0.2.1", "192.0.2.0/24", "2001:db8::1", "2001:db8::/64"] {
        let parsed: IpHostOrPrefix = wire.parse().unwrap();
        assert_eq!(parsed.to_string(), wire);
        assert_eq!(
            serde_json::from_str::<IpHostOrPrefix>(&serde_json::to_string(&parsed).unwrap()).unwrap(),
            parsed
        );
    }
}
