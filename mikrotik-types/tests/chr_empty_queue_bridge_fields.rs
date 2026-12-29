// SPDX-License-Identifier: MIT OR Apache-2.0

//! Empty and populated queue selectors and bridge logging from an owned CHR.

use mikrotik_types::Row;
use mikrotik_types::api::interface::BridgeFilter;
use mikrotik_types::api::interface::BridgeNat;
use mikrotik_types::api::queue::SimpleQueue;
use mikrotik_types::deserialize;
use mikrotik_types::primitives::FirewallPacketMarkName;

#[path = "support/versioned_rows.rs"]
mod capture;
use capture::Capture;

#[path = "support/roundtrip.rs"]
mod roundtrip;
use roundtrip::checked;

#[test]
fn captured_queue_and_bridge_fields_are_modeled() {
    let captures: Vec<Capture> =
        serde_json::from_str(include_str!("fixtures/chr-empty-queue-bridge-fields.json")).unwrap();
    assert_eq!(captures.len(), 6);
    for capture in captures {
        assert_eq!(capture.version, "7.24.5");
        for row in capture.rows {
            match capture.command.as_str() {
                "/queue/simple/print" => {
                    let typed = checked::<SimpleQueue>(&row);
                    if row["packet-marks"].is_empty() {
                        assert!(typed.packet_marks.is_empty());
                    } else {
                        assert_eq!(typed.packet_marks[0].as_str(), row["packet-marks"]);
                    }
                }
                "/interface/bridge/filter/print" => {
                    let typed = checked::<BridgeFilter>(&row);
                    assert_eq!(typed.log, row.contains_key("log").then_some(true));
                    assert_eq!(typed.log_prefix.as_ref(), row.get("log-prefix"));
                }
                "/interface/bridge/nat/print" => {
                    let typed = checked::<BridgeNat>(&row);
                    assert_eq!(typed.log, row.contains_key("log").then_some(true));
                    assert_eq!(typed.log_prefix.as_ref(), row.get("log-prefix"));
                }
                command => panic!("unexpected capture {command}"),
            }
        }
    }
}

#[test]
fn packet_marks_are_nonempty_names_and_support_multiple_selectors() {
    assert!("".parse::<FirewallPacketMarkName>().is_err());
    let typed = checked::<SimpleQueue>(&Row::from([("packet-marks".into(), "first,second".into())]));
    assert_eq!(typed.packet_marks.len(), 2);
    assert_eq!(typed.packet_marks[1].as_str(), "second");
    assert!(deserialize::<BridgeFilter>(&Row::from([("log".into(), "invalid".into())])).is_err());
}
