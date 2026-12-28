// SPDX-License-Identifier: MIT OR Apache-2.0

//! Native established sessions cover empty and populated end-of-RIB lists and presence flags.

use core::time::Duration;

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::Row;
use mikrotik_types::api::routing::BgpSession;
use mikrotik_types::deserialize;
use mikrotik_types::primitives::BgpAddressFamily;
use mikrotik_types::primitives::BgpRole;
use serde::Deserialize;

#[derive(Deserialize)]
struct Capture {
    rows: Vec<Row>,
}

#[test]
fn native_bgp_sessions_decode_all_negotiated_fields_without_discarding_data() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-bgp-session-eor.json")).unwrap();
    let mut saw_empty = false;
    let mut saw_dual_stack = false;
    let mut saw_internal = false;
    for row in captures.iter().flat_map(|capture| &capture.rows) {
        let mut ignored = Vec::new();
        let session: BgpSession = deserialize_with_ignored(row, |field| ignored.push(field.to_owned())).unwrap();
        assert!(ignored.is_empty(), "{ignored:?}");
        assert_eq!(session.established, Some(true));
        assert!(session.local_eor.is_empty());
        if row["remote.eor"].is_empty() {
            assert!(session.remote_eor.is_empty());
            saw_empty = true;
        } else {
            assert_eq!(session.remote_eor, [BgpAddressFamily::Ipv4, BgpAddressFamily::Ipv6]);
            assert_eq!(session.remote_gr_afi, [BgpAddressFamily::Ipv4, BgpAddressFamily::Ipv6]);
            assert_eq!(session.remote_gr_time, Some(120));
            assert_eq!(session.remote_hold_time.unwrap().as_duration(), Duration::from_secs(90));
            assert!(session.remote_port.is_some());
            saw_dual_stack = true;
        }
        if row.contains_key("ibgp") {
            assert_eq!(session.ibgp, Some(true));
            assert_eq!(session.ebgp, None);
            assert_eq!(session.local_role, Some(BgpRole::Internal));
            assert_eq!(session.multihop, Some(true));
            saw_internal = true;
        } else {
            assert_eq!(session.ebgp, Some(true));
            assert_eq!(session.ibgp, None);
        }
    }
    assert!(saw_empty && saw_dual_stack && saw_internal);
}

#[test]
fn native_presence_flags_do_not_relax_negotiated_boolean_or_numeric_fields() {
    for (field, value) in [
        ("ebgp", "invalid"),
        ("ibgp", "invalid"),
        ("multihop", ""),
        ("established", ""),
        ("remote.port", "65536"),
        ("remote.gr-time", "-1"),
        ("remote.hold-time", "invalid"),
    ] {
        assert!(deserialize::<BgpSession>(&Row::from([(field.into(), value.into())])).is_err());
    }
    let role: BgpRole = "ebgp".parse().unwrap();
    assert_eq!(role, BgpRole::External);
    let future: BgpRole = "future-role".parse().unwrap();
    assert_eq!(future.to_string(), "future-role");
}

#[test]
fn native_stopped_sessions_keep_the_flag_even_before_establishment_state_updates() {
    #[derive(Deserialize)]
    struct StoppedCapture {
        row: Row,
    }
    let captures: Vec<StoppedCapture> =
        serde_json::from_str(include_str!("fixtures/chr-bgp-stopped-sessions.json")).unwrap();
    assert_eq!(captures.len(), 2);
    for capture in captures {
        let mut ignored = Vec::new();
        let session: BgpSession =
            deserialize_with_ignored(&capture.row, |field| ignored.push(field.to_owned())).unwrap();
        assert!(ignored.is_empty());
        assert_eq!(session.stopped, Some(true));
        assert_eq!(session.established, Some(true));
    }
    assert!(deserialize::<BgpSession>(&Row::from([("stopped".into(), "invalid".into())])).is_err());
}
