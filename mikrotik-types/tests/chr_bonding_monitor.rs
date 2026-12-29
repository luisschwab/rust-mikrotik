// SPDX-License-Identifier: MIT OR Apache-2.0

//! Strict native v6/v7 monitor rows and malformed LACP state regressions.

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::Row;
use mikrotik_types::api::interface::BondingSlaveMonitor;
use mikrotik_types::primitives::LacpPortFlags;
use serde::Deserialize;

#[derive(Deserialize)]
struct Capture {
    router_os_version: String,
    command: String,
    mode: String,
    rows: Vec<Row>,
}

#[test]
fn native_members_decode_with_mode_specific_fields() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-bonding-slave-monitor.json")).unwrap();
    assert_eq!(captures.len(), 4);
    for capture in captures {
        assert!(matches!(capture.router_os_version.as_str(), "6.49.22" | "7.24.5"));
        assert_eq!(capture.command, "/interface/bonding/monitor-slaves");
        assert_eq!(capture.rows.len(), 1);
        let mut ignored = Vec::new();
        let row: BondingSlaveMonitor =
            deserialize_with_ignored(&capture.rows[0], |field| ignored.push(field.to_owned())).unwrap();
        assert!(ignored.is_empty(), "unmodeled native fields: {ignored:?}");
        assert_eq!(row.section, Some(0));
        assert_eq!(row.port.unwrap().as_str(), "ether2");
        if capture.mode == "802.3ad" {
            assert_eq!(row.key, Some(0));
            assert_eq!(row.flags.unwrap().as_str(), "A-G---F-");
        } else {
            assert_eq!(capture.mode, "active-backup");
            assert!(row.key.is_none() && row.flags.is_none());
        }
    }
}

#[test]
fn lacp_state_rejects_wrong_positions_and_preserves_wire_text() {
    for flags in ["A-G---F-", "ATGSCDFE", "--------"] {
        let parsed: LacpPortFlags = flags.parse().unwrap();
        assert_eq!(serde_json::to_string(&parsed).unwrap(), format!("\"{flags}\""));
    }
    for invalid in ["A-G---F", "A-G---F--", "T-G---F-", "A-G---E-", "a-g---f-", "未知"] {
        assert!(invalid.parse::<LacpPortFlags>().is_err(), "accepted {invalid}");
    }
    let row = Row::from([("flags".into(), "A-G---E-".into())]);
    assert!(serde_json::from_value::<BondingSlaveMonitor>(serde_json::to_value(row).unwrap()).is_err());
}
