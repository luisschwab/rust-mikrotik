// SPDX-License-Identifier: MIT OR Apache-2.0

//! Native signed clock rows and strict offset parsing.

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::Row;
use mikrotik_types::api::system::SystemClockManual;
use mikrotik_types::primitives::UtcOffset;
use serde::Deserialize;

#[derive(Deserialize)]
struct Capture {
    router_os_version: String,
    offset: String,
    print: Vec<Row>,
    get_completion: Row,
}

#[test]
fn native_clock_offsets_consume_both_clock_dialects() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-manual-clock-offsets.json")).unwrap();
    assert_eq!(captures.len(), 6);
    for capture in captures {
        let mut ignored = Vec::new();
        let row: SystemClockManual =
            deserialize_with_ignored(&capture.print[0], |key| ignored.push(key.to_owned())).unwrap();
        assert!(ignored.is_empty());
        assert_eq!(row.time_zone.unwrap(), capture.offset.parse::<UtcOffset>().unwrap());
        assert_eq!(row.dst_delta.unwrap().as_seconds(), 0);
        let wire = &capture.get_completion["ret"];
        if capture.offset == "-02:00" {
            assert_eq!(
                wire,
                if capture.router_os_version.starts_with("6.") {
                    "4294960096"
                } else {
                    "-7200"
                }
            );
        }
    }
}

#[test]
fn offsets_preserve_sign_and_minutes_and_reject_malformed_values() {
    for (wire, seconds) in [("+00:00", 0), ("05:30", 19_800), ("-03:30", -12_600)] {
        let offset: UtcOffset = wire.parse().unwrap();
        assert_eq!(offset.as_seconds(), seconds);
        assert_eq!(offset.to_string().parse::<UtcOffset>().unwrap(), offset);
        assert_eq!(
            serde_json::from_value::<UtcOffset>(serde_json::to_value(offset).unwrap()).unwrap(),
            offset
        );
    }
    for invalid in [
        "",
        "+1:00",
        "+01:60",
        "+01:00:00",
        "--01:00",
        " 01:00",
        "01:00 ",
        "3600",
    ] {
        assert!(invalid.parse::<UtcOffset>().is_err(), "accepted {invalid}");
    }
}
