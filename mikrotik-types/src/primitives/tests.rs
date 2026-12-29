// SPDX-License-Identifier: MIT OR Apache-2.0

//! Regression tests for primitives types.

use alloc::format;
use alloc::string::ToString;

use super::*;

#[test]
fn parse_errors_have_specific_messages() {
    let cases = [
        (ParseError::RouterOsId, "invalid RouterOS row id"),
        (ParseError::NonEmptyString, "value must not be empty"),
        (ParseError::MacAddress, "invalid MAC address"),
        (ParseError::Mtu, "invalid MTU"),
        (ParseError::RouterOsDuration, "invalid RouterOS duration"),
        (ParseError::RouterOsDurationRange, "invalid RouterOS duration range"),
        (ParseError::RouterOsByteSize, "invalid RouterOS byte size"),
        (ParseError::RouterOsTimeZoneOffset, "invalid RouterOS timezone offset"),
        (ParseError::RouterOsDateTime, "invalid RouterOS date/time"),
        (ParseError::RouterOsDate, "invalid RouterOS date"),
        (ParseError::RouterOsTime, "invalid RouterOS time"),
        (ParseError::IpPrefix, "invalid IP prefix"),
        (ParseError::ScopedIpAddress, "invalid scoped IP address"),
        (ParseError::IpEndpointAddress, "invalid IP endpoint address"),
        (ParseError::DeviceStatus, "invalid device status"),
        (ParseError::DeviceKind, "invalid device kind"),
        (ParseError::DeviceRole, "invalid device role"),
        (ParseError::LanHostSource, "invalid LAN host source"),
    ];

    for (error, message) in cases {
        assert_eq!(format!("{error}"), message);
    }
}

#[test]
fn routeros_ids_validate_and_round_trip_through_json() {
    let id = "*8000000D".parse::<RouterOsId>().unwrap();
    assert_eq!(id.as_str(), "*8000000D");
    assert_eq!(id.to_string(), "*8000000D");
    assert_eq!(serde_json::to_string(&id).unwrap(), r#""*8000000D""#);
    assert_eq!(serde_json::from_str::<RouterOsId>(r#""*1""#).unwrap().as_str(), "*1");

    for invalid in ["", "*", "1"] {
        assert_eq!(invalid.parse::<RouterOsId>(), Err(ParseError::RouterOsId));
    }
    assert!(serde_json::from_str::<RouterOsId>(r#""invalid""#).is_err());
}

#[test]
fn non_empty_parser_only_rejects_empty_text() {
    assert_eq!(parse_non_empty("value").unwrap(), "value");
    assert_eq!(parse_non_empty(" ").unwrap(), " ");
    assert_eq!(parse_non_empty(""), Err(ParseError::NonEmptyString));
}

#[test]
fn sniffer_labels_preserve_unrecognized_protocols_and_normalize_direction_arrows() {
    for (input, canonical) in [
        ("<-", "rx"),
        ("->", "tx"),
        ("rx", "rx"),
        ("tx", "tx"),
        ("mirror", "mirror"),
    ] {
        let parsed = input.parse::<SnifferDirection>().unwrap();
        assert_eq!(parsed.to_string(), canonical);
        assert_eq!(
            serde_json::from_value::<SnifferDirection>(input.into()).unwrap(),
            parsed
        );
    }
    for label in ["tcp", "udp", "icmp", "icmpv6", "253"] {
        let value = label.parse::<SnifferIpProtocol>().unwrap();
        assert_eq!(value.to_string(), label);
        assert_eq!(
            serde_json::from_value::<SnifferIpProtocol>(label.into()).unwrap(),
            value
        );
    }
    for label in ["ip", "ipv6", "arp", "0x88b5"] {
        let value = label.parse::<SnifferMacProtocol>().unwrap();
        assert_eq!(value.to_string(), label);
        assert_eq!(
            serde_json::from_value::<SnifferMacProtocol>(label.into()).unwrap(),
            value
        );
    }
    for (points, expected) in [(0, "0.00"), (1, "0.01"), (9999, "99.99"), (10000, "100.00")] {
        let share = SnifferTrafficShare::from_basis_points(points).unwrap();
        assert_eq!(serde_json::to_value(share).unwrap(), expected);
    }
    assert!(SnifferTrafficShare::from_basis_points(10001).is_err());
}

#[test]
fn traceroute_distinguishes_zero_latency_from_timeout_and_rejects_nonfinite_values() {
    for text in ["0", "0.000", "1.250", "timeout"] {
        let latency = serde_json::from_value::<TracerouteLatency>(text.into()).unwrap();
        assert_eq!(serde_json::to_value(&latency).unwrap(), text);
        match latency {
            TracerouteLatency::Timeout => assert_eq!(text, "timeout"),
            TracerouteLatency::Measured(value) => {
                assert!((value.as_milliseconds() - text.parse::<f64>().unwrap()).abs() < f64::EPSILON);
            }
        }
    }
    for bad in ["", "-1", "inf", "NaN", "1e999", "3ms"] {
        assert!(serde_json::from_value::<RoundTripMilliseconds>(bad.into()).is_err());
        assert!(serde_json::from_value::<TracerouteLatency>(bad.into()).is_err());
    }
}

#[test]
fn bgp_names_reject_empty_references_and_unknown_roles_survive() {
    assert!(serde_json::from_value::<BgpPeerName>("".into()).is_err());
    assert!(serde_json::from_value::<BgpSessionName>("".into()).is_err());
    for label in ["uplink-1", "peer.example-2"] {
        let peer = serde_json::from_value::<BgpPeerName>(label.into()).unwrap();
        let session = serde_json::from_value::<BgpSessionName>(label.into()).unwrap();
        assert_eq!(peer.to_string(), label);
        assert_eq!(session.to_string(), label);
    }
    for (wire, role) in [
        ("ebgp", BgpRole::External),
        ("ibgp", BgpRole::Internal),
        ("future", BgpRole::Unknown("future".into())),
    ] {
        assert_eq!(serde_json::from_value::<BgpRole>(wire.into()).unwrap(), role);
        assert_eq!(serde_json::to_value(role).unwrap(), wire);
    }
}

#[test]
fn status_labels_keep_failure_and_in_progress_states_distinct() {
    for wire in [
        "none",
        "connecting",
        "requesting",
        "downloading",
        "uploading",
        "finished",
        "failed",
        "future",
    ] {
        let status = serde_json::from_value::<FetchStatus>(wire.into()).unwrap();
        assert_eq!(matches!(status, FetchStatus::Unknown(_)), wire == "future");
        assert_eq!(serde_json::to_value(status).unwrap(), wire);
    }
    for wire in [
        "connecting",
        "can not start test",
        "can not connect",
        "remote is busy",
        "test unsupported",
        "running",
        "disconnected",
        "authentication failed",
        "done testing",
        "future",
    ] {
        let status = serde_json::from_value::<BandwidthTestStatus>(wire.into()).unwrap();
        assert_eq!(matches!(status, BandwidthTestStatus::Unknown(_)), wire == "future");
        assert_eq!(serde_json::to_value(status).unwrap(), wire);
    }
}
