// SPDX-License-Identifier: MIT OR Apache-2.0

//! Real software-only diagnostics, including successful and unreachable responses.

use core::time::Duration;

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::Row;
use mikrotik_types::api::tool::FetchProgress;
use mikrotik_types::api::tool::FloodPingStatistics;
use mikrotik_types::api::tool::PingResult;
use mikrotik_types::api::tool::PingSpeedStatistics;
use mikrotik_types::api::tool::TracerouteHop;
use mikrotik_types::primitives::FetchStatus;
use mikrotik_types::primitives::FloodPingLatency;
use mikrotik_types::primitives::PacketLossPercentage;
use mikrotik_types::primitives::RoundTripMilliseconds;
use mikrotik_types::primitives::TracerouteLatency;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::json;

#[derive(Deserialize)]
struct Capture {
    router_os_version: String,
    command: String,
    case: String,
    rows: Vec<Row>,
}

fn strict<T: DeserializeOwned>(raw: &Row) -> T {
    let mut ignored = Vec::new();
    let row = deserialize_with_ignored(raw, |field| ignored.push(field.to_owned())).unwrap();
    assert!(ignored.is_empty(), "unmodeled fields: {ignored:?}");
    row
}

#[test]
fn captured_loopback_diagnostics_consume_all_success_and_timeout_fields() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-loopback-diagnostics.json")).unwrap();
    assert_eq!(captures.len(), 22);
    for capture in captures {
        assert!(matches!(
            capture.router_os_version.as_str(),
            "6.49.22" | "7.20.7" | "7.24.5"
        ));
        match capture.command.as_str() {
            "/ping" | "/tool/ping" => {
                let rows = capture.rows.iter().map(strict::<PingResult>).collect::<Vec<_>>();
                let last = rows.last().unwrap();
                if capture.case == "success" {
                    assert_eq!(last.received, Some(3));
                    assert!(last.time.is_some());
                    assert!(last.status.is_none());
                } else {
                    assert_eq!(last.received, Some(0));
                    assert_eq!(last.status.as_deref(), Some("timeout"));
                    assert!(last.time.is_none());
                    assert!(last.ttl.is_none());
                }
            }
            "/tool/traceroute" => {
                let rows = capture.rows.iter().map(strict::<TracerouteHop>).collect::<Vec<_>>();
                let last = rows.last().unwrap();
                if capture.case == "success" {
                    assert!(last.address.is_some());
                    assert!(matches!(last.last, Some(TracerouteLatency::Measured(_))));
                } else {
                    assert_eq!(last.last, Some(TracerouteLatency::Timeout));
                    assert!(last.address.is_none());
                    assert_eq!(
                        last.error.as_deref(),
                        if capture.router_os_version.starts_with("7.") {
                            Some("Too many hops")
                        } else {
                            None
                        }
                    );
                }
            }
            "/tool/flood-ping" => {
                let rows = capture
                    .rows
                    .iter()
                    .map(strict::<FloodPingStatistics>)
                    .collect::<Vec<_>>();
                let last = rows.last().unwrap();
                assert_eq!(last.sent, Some(3));
                assert_eq!(last.received, Some(3));
                assert_eq!(
                    last.max_rtt.as_ref().unwrap().as_duration(),
                    if capture.router_os_version.starts_with("6.") {
                        Duration::from_millis(3)
                    } else {
                        Duration::from_micros(4628)
                    }
                );
            }
            "/tool/ping-speed" => {
                let rows = capture
                    .rows
                    .iter()
                    .map(strict::<PingSpeedStatistics>)
                    .collect::<Vec<_>>();
                assert_eq!(rows.last().unwrap().average, Some(0));
                assert_eq!(rows.last().unwrap().current, Some(0));
            }
            "/tool/fetch" => assert_fetch_capture(&capture),
            other => panic!("unexpected fixture command {other}"),
        }
    }
}

#[test]
fn diagnostics_reject_invalid_measurements_and_keep_private_fetch_values_secret() {
    for invalid in ["-1", "101", "NaN", "inf", "1e999", "not-a-number"] {
        assert!(invalid.parse::<PacketLossPercentage>().is_err(), "{invalid}");
    }
    for invalid in ["-1", "NaN", "inf", "1e999", "not-a-number"] {
        assert!(invalid.parse::<RoundTripMilliseconds>().is_err(), "{invalid}");
    }
    let loss = "33.3333".parse::<PacketLossPercentage>().unwrap();
    assert_eq!(serde_json::to_value(loss).unwrap(), json!("33.3333"));
    let latency = "0.123456789".parse::<RoundTripMilliseconds>().unwrap();
    assert_eq!(serde_json::to_value(latency).unwrap(), json!("0.123456789"));
    let fetch: FetchProgress = serde_json::from_value(
        json!({"status":"future-phase", "data":"private-body", "http-headers":"private-cookie"}),
    )
    .unwrap();
    assert_eq!(fetch.status.as_ref().unwrap().as_str(), "future-phase");
    assert!(!format!("{fetch:?}").contains("private-body"));
    assert!(!format!("{fetch:?}").contains("private-cookie"));
    let serialized = serde_json::to_value(fetch).unwrap();
    assert!(serialized.get("data").is_none());
    assert!(serialized.get("http-headers").is_none());
    for row in [
        json!({"host":"bad-address"}),
        json!({"ttl":"256"}),
        json!({"time":"bad-duration"}),
        json!({"packet-loss":"101"}),
    ] {
        assert!(serde_json::from_value::<PingResult>(row).is_err());
    }
}

#[test]
fn flood_ping_latency_preserves_v6_milliseconds_and_v7_precision() {
    for (wire, duration) in [
        ("3", Duration::from_millis(3)),
        ("1ms603us", Duration::from_micros(1603)),
        ("61us", Duration::from_micros(61)),
    ] {
        let latency = wire.parse::<FloodPingLatency>().unwrap();
        assert_eq!(latency.as_duration(), duration);
        assert_eq!(serde_json::to_value(latency).unwrap(), json!(wire));
    }
    for wire in [
        "",
        "+3",
        "-1",
        "never",
        "infinity",
        "NaN",
        "1.5",
        "18446744073709551616",
    ] {
        assert!(wire.parse::<FloodPingLatency>().is_err(), "{wire}");
    }
}

fn assert_fetch_capture(capture: &Capture) {
    let rows = capture.rows.iter().map(strict::<FetchProgress>).collect::<Vec<_>>();
    let last = rows.last().unwrap();
    assert_eq!(last.status, Some(FetchStatus::Finished));
    assert_eq!(
        last.code,
        if capture.router_os_version == "7.24.5" && capture.case != "upload" {
            Some(200)
        } else {
            None
        }
    );
    if capture.case == "user" && capture.router_os_version.starts_with("6.") {
        assert!(last.duration.is_none());
        assert!(last.total.is_none());
    } else {
        assert!(last.duration.is_some());
    }
    if capture.case == "upload" {
        assert_eq!(
            last.uploaded,
            Some(u64::from(!capture.router_os_version.starts_with("6.")))
        );
        assert!(last.downloaded.is_none());
    }
    assert_eq!(
        last.data.is_some(),
        matches!(capture.case.as_str(), "user" | "user-with-headers")
    );
    assert_eq!(last.http_headers.is_some(), capture.case == "user-with-headers");
    let serialized = serde_json::to_value(last).unwrap();
    assert!(serialized.get("data").is_none());
    assert!(serialized.get("http-headers").is_none());
}
