// SPDX-License-Identifier: MIT OR Apache-2.0

//! Native controller overrides on unbound `CAPsMAN` interfaces.

use std::collections::BTreeSet;

use mikrotik_common::row::Row;
use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::api::service::CapsManInterface;
use mikrotik_types::primitives::InterfaceName;
use mikrotik_types::primitives::interface::ArpTimeout;
use serde::Deserialize;

#[derive(Deserialize)]
struct Capture {
    command: String,
    synthetic_fields: Vec<String>,
    row: Row,
}

#[test]
fn unbound_controller_rows_preserve_frequency_presence_and_disabled_states() {
    let captures: Vec<Capture> =
        serde_json::from_str(include_str!("fixtures/chr-capsman-interface-fields.json")).unwrap();
    let mut disabled_states = BTreeSet::new();
    let mut frequency_states = BTreeSet::new();
    for capture in captures {
        assert_eq!(capture.command, "/caps-man/interface/print");
        assert!(capture.synthetic_fields.is_empty());
        let mut ignored = Vec::new();
        let row: CapsManInterface =
            deserialize_with_ignored(&capture.row, |field| ignored.push(field.to_string())).unwrap();
        assert!(ignored.is_empty(), "unconsumed native fields: {ignored:?}");
        assert!(row.id.is_some());
        assert_eq!(row.bound, Some(false));
        assert_eq!(row.running, Some(false));
        assert_eq!(row.inactive, Some(true));
        assert_eq!(row.master, Some(true));
        assert_eq!(row.arp_timeout, Some(ArpTimeout::Auto));
        assert_eq!(row.mac_address, row.radio_mac);
        assert_eq!(
            row.configuration_ssid.as_deref(),
            row.name.as_ref().map(InterfaceName::as_str)
        );
        if !row.channel_frequency.is_empty() {
            assert_eq!(row.channel_frequency, [5180]);
        }
        frequency_states.insert(!row.channel_frequency.is_empty());
        disabled_states.insert(row.disabled.unwrap());
    }
    assert_eq!(frequency_states, BTreeSet::from([false, true]));
    assert_eq!(disabled_states, BTreeSet::from([false, true]));
}

#[test]
fn malformed_controller_scalar_values_do_not_become_empty_configuration() {
    for (field, value) in [
        ("channel.frequency", "5180,invalid"),
        ("arp-timeout", "invalid"),
        ("radio-mac", "invalid"),
        ("bound", "invalid"),
    ] {
        let row = Row::from([(field.into(), value.into())]);
        assert!(deserialize_with_ignored::<CapsManInterface, _>(&row, |_| {}).is_err());
    }
}
