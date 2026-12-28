// SPDX-License-Identifier: MIT OR Apache-2.0

//! Actual v6/v7 traffic-engineering rows and configuration domain boundaries.

use mikrotik_types::api::service::MplsTrafficEngInterface;
use mikrotik_types::api::service::TrafficEngineeringTunnel;
use mikrotik_types::api::tool::RomonPort;
use mikrotik_types::deserialize;
use mikrotik_types::primitives::MplsFloodFactor;
use mikrotik_types::primitives::MplsFloodThreshold;
use mikrotik_types::primitives::MplsTunnelSource;

#[path = "support/versioned_rows.rs"]
mod capture;
use capture::Capture;

#[test]
fn captured_tunnel_and_port_rows_decode_without_losing_wire_fields() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-traffic-engineering.json")).unwrap();
    for capture in captures {
        assert!(["7.24.5", "7.20.7", "6.49.22"].contains(&capture.version.as_str()));
        for row in capture.rows {
            match capture.command.as_str() {
                "/mpls/traffic-eng/interface/print" => {
                    let value = deserialize::<MplsTrafficEngInterface>(&row).unwrap();
                    assert_eq!(value.interface.unwrap().to_string(), "ether2");
                    assert_eq!(value.disabled, Some(true));
                    if capture.version.starts_with("6.") {
                        assert_eq!(value.down_flood_thresholds.len(), 13);
                        assert_eq!(value.refresh_time.unwrap().as_duration().as_secs(), 30);
                        assert_eq!(value.k_factor.unwrap().to_string(), "3");
                    }
                }
                "/mpls/traffic-eng/tunnel/print" | "/interface/traffic-eng/print" => {
                    let value = deserialize::<TrafficEngineeringTunnel>(&row).unwrap();
                    assert!(value.name.unwrap().starts_with("audit-te-"));
                    assert_eq!(value.disabled, Some(true));
                    assert!(value.to_address.unwrap().is_ipv4());
                    if capture.version.starts_with("6.") {
                        assert_eq!(value.mtu, Some(1500));
                        assert_eq!(
                            value.auto_bandwidth_update_interval.unwrap().as_duration().as_secs(),
                            3600
                        );
                    }
                }
                "/tool/romon/port/print" => {
                    let value = deserialize::<RomonPort>(&row).unwrap();
                    assert_eq!(value.cost, Some(100));
                    assert_eq!(value.dynamic, Some(false));
                }
                path => panic!("unexpected captured endpoint {path}"),
            }
        }
    }
}

#[test]
fn automatic_and_explicit_tunnel_sources_round_trip_as_wire_strings() {
    for wire in ["auto", "192.0.2.1", "2001:db8::1"] {
        let value: MplsTunnelSource = wire.parse().unwrap();
        let encoded = serde_json::to_string(&value).unwrap();
        assert_eq!(encoded, format!("\"{wire}\""));
        assert_eq!(serde_json::from_str::<MplsTunnelSource>(&encoded).unwrap(), value);
    }
    for invalid in ["", "automatic", "192.0.2.1/32", "999.1.2.3"] {
        assert!(invalid.parse::<MplsTunnelSource>().is_err());
    }
}

#[test]
fn flood_control_domains_reject_nonfinite_coefficients_and_invalid_percentages() {
    for valid in ["0", "1", "3", "3.5"] {
        assert_eq!(valid.parse::<MplsFloodFactor>().unwrap().to_string(), valid);
    }
    for invalid in ["NaN", "inf", "-1", ""] {
        assert!(invalid.parse::<MplsFloodFactor>().is_err());
    }
    for valid in ["0", "15", "100"] {
        let threshold = valid.parse::<MplsFloodThreshold>().unwrap();
        let encoded = serde_json::to_string(&threshold).unwrap();
        assert_eq!(serde_json::from_str::<MplsFloodThreshold>(&encoded).unwrap(), threshold);
    }
    for invalid in ["-1", "101", "256", "1.5"] {
        assert!(invalid.parse::<MplsFloodThreshold>().is_err());
    }
    assert!(serde_json::from_str::<MplsFloodThreshold>("101").is_err());
}

#[test]
fn enabled_reservation_interfaces_decode_runtime_bandwidth_and_signaling_address() {
    let captures: Vec<Capture> =
        serde_json::from_str(include_str!("fixtures/chr-traffic-engineering-active.json")).unwrap();
    for capture in captures {
        for row in capture.rows {
            match capture.command.as_str() {
                "/mpls/traffic-eng/interface/print" => {
                    let value = deserialize::<MplsTrafficEngInterface>(&row).unwrap();
                    assert_eq!(value.disabled, Some(false));
                    if capture.version.starts_with("7.") {
                        assert_eq!(value.remaining_bw, Some(1_000_000));
                        assert_eq!(value.remaining_bw_prios, vec![1_000_000; 8]);
                        assert!(value.lih.is_some());
                        assert!(value.local_address_ip6.unwrap().is_ipv6());
                    }
                }
                "/mpls/traffic-eng/tunnel/print" | "/interface/traffic-eng/print" => {
                    let value = deserialize::<TrafficEngineeringTunnel>(&row).unwrap();
                    assert_eq!(value.disabled, Some(false));
                    if capture.version.starts_with("7.") {
                        assert!(value.about.is_some());
                    }
                }
                "/tool/romon/port/print" => {
                    deserialize::<RomonPort>(&row).unwrap();
                }
                path => panic!("unexpected enabled capture {path}"),
            }
        }
    }
}
