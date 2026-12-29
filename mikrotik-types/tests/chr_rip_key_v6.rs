// SPDX-License-Identifier: MIT OR Apache-2.0

//! Decode real v6 authentication-key activation windows, without retaining secrets.

use mikrotik_types::Row;
use mikrotik_types::api::routing::RoutingRipKey;
use mikrotik_types::deserialize;

#[test]
fn v6_rip_keys_have_typed_activation_dates_instead_of_disabled() {
    let rows: Vec<Row> = serde_json::from_str(include_str!("fixtures/chr-v6-rip-key.json")).unwrap();
    assert!(!rows.is_empty());
    for row in rows {
        let key = deserialize::<RoutingRipKey>(&row).unwrap();
        assert_eq!(key.active, Some(true));
        assert_eq!(key.disabled, None);
        assert_eq!(key.from_date.unwrap().to_string(), "2026-10-06");
        assert_eq!(key.to_date.unwrap().to_string(), "2026-10-07");
        assert_eq!(key.from_time.unwrap().to_string(), "00:00:00");
        assert_eq!(key.to_time.unwrap().to_string(), "00:00:00");
    }
    for (field, value) in [
        ("from-date", "oct/99/2026"),
        ("to-time", "25:00:00"),
        ("active", "perhaps"),
    ] {
        assert!(deserialize::<RoutingRipKey>(&Row::from([(field.into(), value.into())])).is_err());
    }
}
