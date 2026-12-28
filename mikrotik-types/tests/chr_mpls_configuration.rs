// SPDX-License-Identifier: MIT OR Apache-2.0

//! Captured owned MPLS configuration rows, including disabled-state transitions.

use mikrotik_types::api::service::MplsInterface;
use mikrotik_types::api::service::MplsLdpAcceptFilter;
use mikrotik_types::api::service::MplsLdpAdvertiseFilter;
use mikrotik_types::api::service::MplsLdpInterface;
use mikrotik_types::api::service::MplsMangleRule;
use mikrotik_types::api::service::MplsTrafficEngPath;
use mikrotik_types::deserialize;
use mikrotik_types::primitives::mpls::MplsHopKind;
use mikrotik_types::primitives::mpls::MplsPathHop;

#[path = "support/versioned_rows.rs"]
mod capture;
use capture::Capture;

#[test]
fn owned_mpls_rows_retain_their_configured_fields_and_state() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-mpls-configuration.json")).unwrap();
    for capture in captures {
        assert!(["7.24.5", "7.20.7", "6.49.22"].contains(&capture.version.as_str()));
        for row in capture.rows {
            let disabled = row.get("disabled").map(|value| value == "true");
            match capture.command.as_str() {
                "/mpls/interface/print" => {
                    let value = deserialize::<MplsInterface>(&row).unwrap();
                    assert!(value.interface.is_some());
                    assert_eq!(
                        value.mpls_mtu,
                        Some(if value.default == Some(true) { 1508 } else { 1500 })
                    );
                    assert_eq!(value.disabled, disabled);
                }
                "/mpls/ldp/interface/print" => {
                    let value = deserialize::<MplsLdpInterface>(&row).unwrap();
                    assert_eq!(value.interface.unwrap().to_string(), "ether2");
                    assert_eq!(value.hello_interval.unwrap().as_duration().as_secs(), 5);
                    assert_eq!(value.disabled, disabled);
                }
                "/mpls/ldp/accept-filter/print" => {
                    let value = deserialize::<MplsLdpAcceptFilter>(&row).unwrap();
                    assert_eq!(value.accept, Some(false));
                    assert!(value.prefix.is_some());
                    assert_eq!(value.disabled, disabled);
                }
                "/mpls/ldp/advertise-filter/print" => {
                    let value = deserialize::<MplsLdpAdvertiseFilter>(&row).unwrap();
                    assert_eq!(value.advertise, Some(false));
                    assert!(value.prefix.is_some());
                    assert_eq!(value.disabled, disabled);
                }
                "/mpls/mangle/print" => {
                    let value = deserialize::<MplsMangleRule>(&row).unwrap();
                    assert_eq!(value.exp, Some(0));
                    assert_eq!(value.set_exp, Some(1));
                    assert_eq!(value.packets, Some(0));
                    assert_eq!(value.disabled, disabled);
                }
                "/mpls/traffic-eng/path/print" | "/mpls/traffic-eng/tunnel-path/print" => {
                    let value = deserialize::<MplsTrafficEngPath>(&row).unwrap();
                    assert_eq!(value.hops.len(), 1);
                    assert_eq!(value.hops[0].address.to_string(), "192.0.2.200");
                    assert_eq!(value.hops[0].kind, MplsHopKind::Strict);
                    assert_eq!(value.use_cspf, Some(true));
                    assert_eq!(value.disabled, disabled);
                }
                other => panic!("unexpected captured endpoint {other}"),
            }
        }
    }
}

#[test]
fn hop_kind_is_required_and_ipv6_is_not_split_at_address_colons() {
    for wire in [
        "192.0.2.200:strict",
        "192.0.2.201:loose",
        "2001:db8::1:strict",
        "192.0.2.200/strict",
        "2001:db8::1/loose",
    ] {
        let hop: MplsPathHop = wire.parse().unwrap();
        assert_eq!(hop.to_string(), wire);
        assert_eq!(
            serde_json::from_str::<MplsPathHop>(&serde_json::to_string(&hop).unwrap()).unwrap(),
            hop
        );
    }
    for wire in ["192.0.2.200", "192.0.2.200:other", "bad:strict", ":loose"] {
        assert!(wire.parse::<MplsPathHop>().is_err(), "{wire}");
    }
}
