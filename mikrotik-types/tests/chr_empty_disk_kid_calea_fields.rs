// SPDX-License-Identifier: MIT OR Apache-2.0

//! Software disks, inactive controlled devices, and CALEA prerequisites from an owned CHR.

use mikrotik_types::Row;
use mikrotik_types::api::interface::BridgeCaleaRule;
use mikrotik_types::api::ip::FirewallCaleaRule;
use mikrotik_types::api::ip::KidControlAddress;
use mikrotik_types::api::ip::KidControlDevice;
use mikrotik_types::api::service::Disk;
use mikrotik_types::deserialize;

#[path = "support/versioned_rows.rs"]
mod capture;
use capture::Capture;

#[path = "support/roundtrip.rs"]
mod roundtrip;
use roundtrip::checked;

#[test]
fn captured_disk_kid_and_calea_fields_are_modeled() {
    let captures: Vec<Capture> =
        serde_json::from_str(include_str!("fixtures/chr-empty-disk-kid-calea-fields.json")).unwrap();
    assert_eq!(captures.len(), 6);
    for capture in captures {
        assert_eq!(capture.version, "7.24.5");
        for row in capture.rows {
            match capture.command.as_str() {
                "/disk/print" => {
                    assert_eq!(checked::<Disk>(&row).parent.as_deref(), Some(""));
                }
                "/ip/kid-control/device/print" => {
                    let typed = checked::<KidControlDevice>(&row);
                    assert_eq!(typed.ip_address, Some(KidControlAddress::Unassigned));
                    assert_eq!(typed.activity.as_deref(), Some(""));
                }
                "/interface/bridge/calea/print" => {
                    assert_eq!(checked::<BridgeCaleaRule>(&row).sniff_target_port, Some(20000));
                }
                "/ip/firewall/calea/print" => {
                    assert_eq!(checked::<FirewallCaleaRule>(&row).sniff_target_port, Some(20000));
                }
                command => panic!("unexpected capture {command}"),
            }
        }
    }
}

#[test]
fn learned_kid_addresses_are_validated_and_distinguish_unassigned_from_absent() {
    let address: KidControlAddress = "192.0.2.60".parse().unwrap();
    assert!(matches!(address, KidControlAddress::Address(_)));
    assert_eq!(address.to_string(), "192.0.2.60");
    assert!("invalid".parse::<KidControlAddress>().is_err());
    assert_eq!(deserialize::<KidControlDevice>(&Row::new()).unwrap().ip_address, None);
}

#[test]
fn learned_address_lists_preserve_order_and_reject_invalid_members() {
    for value in ["fe80::2,fec0::2", "192.0.2.1,2001:db8::1,192.0.2.2"] {
        let address = value.parse::<KidControlAddress>().unwrap();
        assert!(matches!(address, KidControlAddress::Addresses(_)));
        assert_eq!(address.to_string(), value);
    }
    for value in ["fe80::2,", ",fec0::2", "fe80::2,,fec0::2", "fe80::2,invalid"] {
        assert!(value.parse::<KidControlAddress>().is_err());
    }
}
