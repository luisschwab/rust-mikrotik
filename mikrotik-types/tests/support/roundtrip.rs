// SPDX-License-Identifier: MIT OR Apache-2.0

//! Verify that all public fields survive a JSON round trip.

use mikrotik_types::Row;
use mikrotik_types::deserialize;
use serde::Serialize;
use serde::de::DeserializeOwned;

pub(super) fn checked<T: DeserializeOwned + Serialize>(row: &Row) -> T {
    let typed = deserialize::<T>(row).unwrap();
    let serialized = serde_json::to_value(&typed).unwrap();
    for field in row.keys() {
        assert!(serialized.get(field).is_some(), "unmodeled captured field {field}");
    }
    let roundtrip: T = serde_json::from_value(serialized).unwrap();
    assert_eq!(
        serde_json::to_value(&typed).unwrap(),
        serde_json::to_value(roundtrip).unwrap()
    );
    typed
}
