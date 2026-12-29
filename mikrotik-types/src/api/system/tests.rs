// SPDX-License-Identifier: MIT OR Apache-2.0

//! Regression tests for system types.

use alloc::string::ToString as _;
use alloc::vec;
use core::time::Duration;

use super::NtpClient;
use super::Package;
use super::Resource;
use super::ResourceIrq;
use crate::RouterOsId;
use crate::Row;
use crate::primitives::system::RouterOsByteSize;
use crate::primitives::system::RouterOsDate;
use crate::primitives::system::RouterOsDateTime;
use crate::primitives::system::RouterOsDurationRange;
use crate::primitives::system::RouterOsTimeZoneOffset;

#[test]
fn datetime_parses_current_router_os_format() {
    let datetime = "2024-06-26 11:42:37"
        .parse::<RouterOsDateTime>()
        .expect("current RouterOS datetime should parse");

    assert_eq!(datetime.to_string(), "2024-06-26 11:42:37");
}

#[test]
fn datetime_parses_legacy_router_os_format() {
    let datetime = "Oct/17/2022 10:55:40"
        .parse::<RouterOsDateTime>()
        .expect("legacy RouterOS datetime should parse");

    assert_eq!(datetime.to_string(), "2022-10-17 10:55:40");
}

#[test]
fn date_and_datetime_parse_lowercase_legacy_router_os_format() {
    let date = "jun/12/2026"
        .parse::<RouterOsDate>()
        .expect("lowercase legacy RouterOS date should parse");
    let datetime = "jun/12/2026 16:33:24"
        .parse::<RouterOsDateTime>()
        .expect("lowercase legacy RouterOS datetime should parse");

    assert_eq!(date.to_string(), "2026-06-12");
    assert_eq!(datetime.to_string(), "2026-06-12 16:33:24");
}

#[test]
fn resource_deserializes_typed_datetime_and_duration() {
    let mut row = Row::new();
    row.insert("build-time".into(), "Oct/17/2022 10:55:40".into());
    row.insert("uptime".into(), "9w1d1h39m9s".into());
    row.insert("bad-blocks".into(), "0.1".into());

    let resource = crate::deserialize::<Resource>(&row).expect("resource row should deserialize");

    assert_eq!(
        resource.build_time.expect("build time should be present").to_string(),
        "2022-10-17 10:55:40"
    );
    assert_eq!(
        resource.uptime.expect("uptime should be present").as_duration(),
        Duration::from_secs(9 * 7 * 24 * 60 * 60 + 24 * 60 * 60 + 60 * 60 + 39 * 60 + 9)
    );
    assert_eq!(resource.bad_blocks, Some(0.1));
}

#[test]
fn resource_irq_deserializes_per_cpu_count_list() {
    let mut row = Row::new();
    row.insert(".id".into(), "*1".into());
    row.insert("active-cpu".into(), "0".into());
    row.insert("count".into(), "6".into());
    row.insert("cpu".into(), "auto".into());
    row.insert("irq".into(), "1".into());
    row.insert(
        "per-cpu-count".into(),
        "0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,6".into(),
    );
    row.insert("read-only".into(), "false".into());
    row.insert("users".into(), "TILEGx_Serial".into());

    let irq = crate::deserialize::<ResourceIrq>(&row).expect("resource IRQ row should deserialize");

    assert_eq!(irq.id.as_ref().map(RouterOsId::as_str), Some("*1"));
    assert_eq!(irq.irq.as_deref(), Some("1"));
    assert_eq!(irq.count, Some(6));
    assert_eq!(irq.per_cpu_count.len(), 36);
    assert_eq!(irq.per_cpu_count[35], 6);
    assert_eq!(irq.per_cpu_count[..35], vec![0; 35]);
    assert_eq!(irq.read_only, Some(false));
}

#[test]
fn ntp_client_deserializes_decimal_drift_and_offset() {
    let mut row = Row::new();
    row.insert("enabled".into(), "true".into());
    row.insert("freq-drift".into(), "8.003".into());
    row.insert("mode".into(), "unicast".into());
    row.insert("servers".into(), "201.49.148.135,200.160.7.186".into());
    row.insert("status".into(), "synchronized".into());
    row.insert("synced-server".into(), "200.160.7.186".into());
    row.insert("synced-stratum".into(), "1".into());
    row.insert("system-offset".into(), "-0.025".into());
    row.insert("vrf".into(), "main".into());

    let client = crate::deserialize::<NtpClient>(&row).expect("NTP client row should deserialize");

    assert_eq!(client.enabled, Some(true));
    assert_eq!(client.freq_drift, Some(8.003));
    assert_eq!(client.system_offset, Some(-0.025));
    assert_eq!(client.synced_stratum, Some(1));
    assert_eq!(client.servers.len(), 2);
    assert_eq!(client.synced_server.as_deref(), Some("200.160.7.186"));
}

#[test]
fn datetime_rejects_invalid_values() {
    assert!("2024-13-26 11:42:37".parse::<RouterOsDateTime>().is_err());
    assert!("Oct/32/2022 10:55:40".parse::<RouterOsDateTime>().is_err());
}

#[test]
fn persisted_response_models_remain_permissive_for_historical_fields() {
    let identity = serde_json::from_str::<super::Identity>(r#"{"name":"edge","historical-field":"value"}"#)
        .expect("persisted response rows should tolerate fields unknown to this build");

    assert_eq!(identity.name.as_deref(), Some("edge"));
}

#[test]
fn legacy_package_bundle_is_a_package_name() {
    let row = Row::from([("bundle".to_string(), "routeros-x86".to_string())]);

    let package = crate::deserialize::<Package>(&row).expect("legacy package bundle should deserialize");

    assert_eq!(package.bundle.as_deref(), Some("routeros-x86"));
}

#[test]
fn clock_deserializes_date_and_time_types() {
    let mut row = Row::new();
    row.insert("date".into(), "2026-06-10".into());
    row.insert("time".into(), "18:34:08".into());
    row.insert("gmt-offset".into(), "-03:00".into());
    row.insert("dst-active".into(), "false".into());

    let clock = crate::deserialize::<super::Clock>(&row).expect("clock row should deserialize");

    assert_eq!(clock.date.expect("date should be present").to_string(), "2026-06-10");
    assert_eq!(clock.time.expect("time should be present").to_string(), "18:34:08");
    assert_eq!(clock.gmt_offset.expect("offset should be present").minutes(), -180);
    assert_eq!(clock.dst_active, Some(false));
}

#[test]
fn scalar_helpers_parse_ranges_byte_sizes_and_offsets() {
    let range = "0s..1m"
        .parse::<RouterOsDurationRange>()
        .expect("duration range should parse");
    let size = "16k".parse::<RouterOsByteSize>().expect("byte size should parse");
    let offset = "+03:30"
        .parse::<RouterOsTimeZoneOffset>()
        .expect("timezone offset should parse");

    assert_eq!(range.start().to_string(), "0s");
    assert_eq!(range.end().to_string(), "1m");
    assert_eq!(size.bytes(), 16 * 1024);
    assert_eq!(offset.minutes(), 210);
}
