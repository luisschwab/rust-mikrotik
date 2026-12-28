// SPDX-License-Identifier: MIT OR Apache-2.0

//! Captured speed-test composites, including partial v7 and completed v6 runs.

use core::time::Duration;

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::Row;
use mikrotik_types::api::tool::SpeedTestProgress;
use mikrotik_types::primitives::BandwidthTestStatus;
use mikrotik_types::primitives::SpeedTestLatencySummary;
use mikrotik_types::primitives::SpeedTestLoss;
use mikrotik_types::primitives::SpeedTestPhase;
use mikrotik_types::primitives::SpeedTestThroughput;
use mikrotik_types::primitives::SpeedTestThroughputResult;
use serde::Deserialize;
use serde_json::json;

#[derive(Deserialize)]
struct Capture {
    router_os_version: String,
    case: String,
    rows: Vec<Row>,
}

#[test]
fn speed_test_captures_decode_all_fields_without_claiming_partial_runs_complete() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-speed-test.json")).unwrap();
    assert_eq!(captures.len(), 3);
    for capture in captures {
        let mut rows = Vec::new();
        for raw in &capture.rows {
            let mut ignored = Vec::new();
            let row: SpeedTestProgress = deserialize_with_ignored(raw, |field| ignored.push(field.to_owned())).unwrap();
            assert!(ignored.is_empty(), "unmodeled speed-test fields: {ignored:?}");
            rows.push(row);
        }
        assert!(matches!(capture.router_os_version.as_str(), "6.49.22" | "7.24.5"));
        let last = rows.last().unwrap();
        assert!(last.ping_min_avg_max.is_some());
        assert!(last.jitter_min_avg_max.is_some());
        assert_eq!(last.loss.as_ref().unwrap().lost(), 0);
        assert_eq!(last.loss.as_ref().unwrap().sent(), 100);
        assert!(matches!(
            last.tcp_download,
            Some(SpeedTestThroughputResult::Measured(_))
        ));
        if capture.case == "loopback-partial" {
            assert_eq!(last.status, Some(SpeedTestPhase::UdpDownload));
            assert!(last.udp_download.is_none());
            assert!(last.udp_upload.is_none());
        } else {
            assert_eq!(last.status, Some(SpeedTestPhase::Done));
            assert!(last.udp_download.is_some());
            assert!(last.udp_upload.is_some());
        }
    }
}

#[test]
fn composite_values_normalize_units_and_round_trip_the_original_rendering() {
    let latency: SpeedTestLatencySummary = "186us / 613us / 8.04ms".parse().unwrap();
    assert_eq!(latency.minimum(), Duration::from_micros(186));
    assert_eq!(latency.average(), Duration::from_micros(613));
    assert_eq!(latency.maximum(), Duration::from_micros(8040));
    assert_eq!(serde_json::to_value(latency).unwrap(), json!("186us / 613us / 8.04ms"));
    let rate: SpeedTestThroughput = "4.30Gbps local-cpu-load:100% remote-cpu-load:100%".parse().unwrap();
    assert!((rate.bits_per_second() - 4_300_000_000.0).abs() < 0.001);
    assert_eq!(rate.local_cpu_load(), Some(100));
    assert_eq!(rate.remote_cpu_load(), Some(100));
    assert_eq!(
        serde_json::to_value(rate).unwrap(),
        json!("4.30Gbps local-cpu-load:100% remote-cpu-load:100%")
    );
    let loss: SpeedTestLoss = "3% (3/100)".parse().unwrap();
    assert_eq!(loss.lost(), 3);
    assert_eq!(loss.sent(), 100);
    assert_eq!(serde_json::to_value(loss).unwrap(), json!("3% (3/100)"));
    assert_eq!(
        "authentication failed".parse::<SpeedTestThroughputResult>().unwrap(),
        SpeedTestThroughputResult::Failed(BandwidthTestStatus::AuthenticationFailed)
    );
}

#[test]
fn malformed_summaries_and_nonfinite_measurements_are_rejected() {
    for value in [
        "1ms / 2ms",
        "1ms / 2ms / 3ms / 4ms",
        "3ms / 2ms / 1ms",
        "never / 1ms / 2ms",
        "-1ms / 0ms / 1ms",
        "0s / 1ms / 1e999s",
    ] {
        assert!(value.parse::<SpeedTestLatencySummary>().is_err(), "{value}");
    }
    for value in ["101% (1/10)", "0% (2/1)", "0% (-1/100)", "0% (0/100", "0% (0/100/200)"] {
        assert!(value.parse::<SpeedTestLoss>().is_err(), "{value}");
    }
    for value in [
        "NaNMbps",
        "infinityGbps",
        "-1Mbps",
        "1e999Gbps",
        "1Mbps local-cpu-load:101%",
        "1Mbps local-cpu-load:1% local-cpu-load:2%",
        "1Mbps extra:3%",
        "1Mbps local-cpu-load:1",
        "unknown failure",
    ] {
        assert!(value.parse::<SpeedTestThroughputResult>().is_err(), "{value}");
    }
}
