// SPDX-License-Identifier: MIT OR Apache-2.0

//! Advertisement rows captured from owned v6 and v7 peers.

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::Row;
use mikrotik_types::api::routing::BgpAdvertisement;
use mikrotik_types::primitives::BgpAddressFamily;
use mikrotik_types::primitives::BgpOrigin;
use serde::Deserialize;

#[derive(Deserialize)]
struct Capture {
    router_os_version: String,
    side: String,
    command: String,
    rows: Vec<Row>,
}

#[test]
fn captured_advertisements_decode_version_specific_destinations_origins_and_paths() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-bgp-advertisements.json")).unwrap();
    assert_eq!(captures.len(), 4);
    for capture in captures {
        assert_eq!(capture.command, "/routing/bgp/advertisements/print");
        assert_eq!(capture.rows.len(), 1);
        let raw = &capture.rows[0];
        let mut ignored = Vec::new();
        let row: BgpAdvertisement = deserialize_with_ignored(raw, |field| ignored.push(field.to_owned())).unwrap();
        assert!(ignored.is_empty(), "unmodeled advertisement fields: {ignored:?}");
        let (prefix, next_hop, path) = if capture.side == "client" {
            ("198.51.100.0/24", "192.0.2.1", "sequence 65001")
        } else {
            assert_eq!(capture.side, "server");
            ("198.51.101.0/24", "192.0.2.2", "sequence 65002")
        };
        assert_eq!(row.prefix.as_ref().unwrap().to_string(), prefix);
        assert_eq!(row.next_hop.unwrap().to_string(), next_hop);
        assert_eq!(row.origin, Some(BgpOrigin::Igp));
        if capture.router_os_version == "6.49.22" {
            assert!(row.id.is_some());
            assert!(row.afi.is_none());
            assert!(row.as_path.is_none());
            assert_eq!(row.peer.as_ref().unwrap().as_str(), "audit-live-peer");
        } else {
            assert_eq!(capture.router_os_version, "7.24.5");
            assert!(row.id.is_none());
            assert_eq!(row.afi, Some(BgpAddressFamily::Ipv4));
            assert_eq!(row.as_path.as_deref(), Some(path));
            assert_eq!(row.peer.as_ref().unwrap().as_str(), "audit-live-peer-1");
        }
        assert_eq!(
            serde_json::from_value::<BgpAdvertisement>(serde_json::to_value(&row).unwrap()).unwrap(),
            row
        );
        for (field, value) in [("nexthop", "bad-address"), ("peer", ""), ("prefix", "bad-prefix")] {
            let mut malformed = raw.clone();
            malformed.remove("dst");
            malformed.insert(field.to_owned(), value.to_owned());
            assert!(mikrotik_types::deserialize::<BgpAdvertisement>(&malformed).is_err());
        }
    }
}

#[test]
fn numeric_origin_codes_and_named_origins_share_the_same_domain() {
    for (code, name, expected) in [
        ("0", "igp", BgpOrigin::Igp),
        ("1", "egp", BgpOrigin::Egp),
        ("2", "incomplete", BgpOrigin::Incomplete),
    ] {
        assert_eq!(code.parse::<BgpOrigin>().unwrap(), expected);
        assert_eq!(name.parse::<BgpOrigin>().unwrap(), expected);
        assert_eq!(
            serde_json::from_str::<BgpOrigin>(&format!("\"{code}\"")).unwrap(),
            expected
        );
        assert_eq!(expected.to_string(), name);
    }
    assert_eq!("3".parse::<BgpOrigin>().unwrap(), BgpOrigin::Unknown("3".to_owned()));
}

#[test]
fn bgp_address_families_keep_documented_wire_labels_and_future_families() {
    for wire in [
        "ip",
        "ipv6",
        "l2vpn",
        "l2vpn-cisco",
        "vpnv4",
        "vpnv6",
        "evpn",
        "future-family",
    ] {
        let family: BgpAddressFamily = wire.parse().unwrap();
        assert_eq!(family.to_string(), wire);
        assert_eq!(
            serde_json::from_str::<BgpAddressFamily>(&serde_json::to_string(&family).unwrap()).unwrap(),
            family
        );
    }
    assert_eq!(
        "future-family".parse::<BgpAddressFamily>().unwrap(),
        BgpAddressFamily::Unknown("future-family".to_owned())
    );
}
