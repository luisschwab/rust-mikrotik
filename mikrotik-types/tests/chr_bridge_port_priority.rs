// SPDX-License-Identifier: MIT OR Apache-2.0

//! Native CHR bridge port priorities retain their hexadecimal domain.

use mikrotik_types::api::interface::BridgePort;
use mikrotik_types::deserialize;

#[path = "support/router_os_row.rs"]
mod capture;
use capture::Capture;

#[test]
fn native_bridge_port_priorities_decode_strictly_and_reject_invalid_steps() {
    let captures: Vec<Capture> =
        serde_json::from_str(include_str!("fixtures/chr-bridge-port-priority-rows.json")).unwrap();
    assert_eq!(captures.len(), 2);
    for capture in captures {
        assert!(matches!(capture.router_os_version.as_str(), "6.49.22" | "7.20.7"));
        let port = deserialize::<BridgePort>(&capture.row).unwrap();
        assert_eq!(port.priority.unwrap().as_u8(), 128);
        assert_eq!(serde_json::to_value(port).unwrap()["priority"], "0x80");
        for invalid in ["128", "0x81", "0x100", "invalid"] {
            let mut malformed = capture.row.clone();
            malformed.insert("priority".into(), invalid.into());
            assert!(deserialize::<BridgePort>(&malformed).is_err());
        }
    }
}
