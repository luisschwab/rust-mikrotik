// SPDX-License-Identifier: MIT OR Apache-2.0

//! Actual bounded TCP and UDP bandwidth-test progress replies from owned CHRs.

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::Row;
use mikrotik_types::api::tool::BandwidthTestDirection;
use mikrotik_types::api::tool::BandwidthTestProgress;
use mikrotik_types::primitives::BandwidthTestStatus;
use serde::Deserialize;
use serde_json::json;

#[derive(Deserialize)]
struct Capture {
    router_os_version: String,
    protocol: String,
    #[serde(default)]
    peer: bool,
    rows: Vec<Row>,
}

#[test]
fn all_bandwidth_progress_fields_decode_in_connecting_running_and_completed_states() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-bandwidth-test.json")).unwrap();
    assert_eq!(captures.len(), 8);
    for capture in captures {
        assert!(matches!(capture.router_os_version.as_str(), "6.49.22" | "7.24.5"));
        let mut rows = Vec::new();
        for raw in &capture.rows {
            let mut ignored = Vec::new();
            let typed: BandwidthTestProgress =
                deserialize_with_ignored(raw, |field| ignored.push(field.to_owned())).unwrap();
            assert!(ignored.is_empty(), "unmodeled bandwidth fields: {ignored:?}");
            assert_eq!(typed.direction, Some(BandwidthTestDirection::Both));
            assert_eq!(typed.connection_count, Some(1));
            assert_eq!(typed.random_data, Some(false));
            assert_eq!(typed.lost_packets.is_some(), capture.protocol == "udp");
            assert_eq!(typed.rx_size.is_some(), capture.protocol == "udp");
            rows.push(typed);
        }
        assert_eq!(rows.first().unwrap().status, Some(BandwidthTestStatus::Connecting));
        let completed = rows.last().unwrap();
        assert_eq!(completed.status, Some(BandwidthTestStatus::Done));
        assert!(completed.duration.is_some());
        assert!(completed.tx_total_average.is_some());
        assert!(completed.rx_total_average.is_some());
        if capture.peer {
            assert!(completed.tx_total_average.is_some_and(|rate| rate > 0));
            assert!(completed.rx_total_average.is_some_and(|rate| rate > 0));
            assert!(completed.local_cpu_load.is_some_and(|load| load <= 100));
            assert!(completed.remote_cpu_load.is_some_and(|load| load <= 100));
        }
    }
}

#[test]
fn bandwidth_types_reject_invalid_counters_and_keep_unknown_wire_states() {
    for raw in [
        json!({"tx-current":"-1"}),
        json!({"connection-count":"65536"}),
        json!({"lost-packets":"NaN"}),
        json!({"random-data":"maybe"}),
        json!({"direction":"sideways"}),
    ] {
        assert!(serde_json::from_value::<BandwidthTestProgress>(raw).is_err());
    }
    let unknown: BandwidthTestStatus = serde_json::from_value(json!("new-release-state")).unwrap();
    assert_eq!(unknown, BandwidthTestStatus::Unknown("new-release-state".to_owned()));
    assert_eq!(serde_json::to_value(unknown).unwrap(), json!("new-release-state"));
    assert_eq!(
        "authentication failed".parse::<BandwidthTestStatus>().unwrap(),
        BandwidthTestStatus::AuthenticationFailed
    );
}
