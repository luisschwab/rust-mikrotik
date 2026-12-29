// SPDX-License-Identifier: MIT OR Apache-2.0

//! Successful native traceroute hops include an explicitly empty diagnostic status.

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::Row;
use mikrotik_types::api::tool::TracerouteHop;
use mikrotik_types::deserialize;

#[test]
fn native_successful_hop_preserves_empty_status_without_unknown_fields() {
    let rows: Vec<Row> = serde_json::from_str(include_str!("fixtures/chr-traceroute-status.json")).unwrap();
    assert_eq!(rows.len(), 6);
    let mut timeouts = 0;
    for row in rows {
        let mut ignored = Vec::new();
        let hop: TracerouteHop = deserialize_with_ignored(&row, |field| ignored.push(field.to_owned())).unwrap();
        assert!(ignored.is_empty());
        assert_eq!(hop.status.as_deref(), Some(""));
        assert_eq!(hop.sent, Some(1));
        assert_eq!(hop.address.is_none(), row["address"].is_empty());
        if row["last"] == "timeout" {
            timeouts += 1;
            assert_eq!(hop.loss.unwrap().to_string(), "100");
            assert!(hop.address.is_none());
            assert_eq!(hop.error.as_deref(), row.get("error").map(String::as_str));
        }
    }
    assert_eq!(timeouts, 2);
    assert!(deserialize::<TracerouteHop>(&Row::from([("sent".into(), "invalid".into())])).is_err());
}
