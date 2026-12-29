// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

#[tokio::test]
async fn certificate_physical_response() {
    let row = replay::<Certificate>(
        "/certificate/print",
        &[
            ("akid", "example"),
            ("ca", "example"),
            ("country", "example"),
            ("digest-algorithm", "example"),
            ("locality", "example"),
            ("organization", "example"),
            ("skid", "0123456789abcdef0123456789abcdef01234567"),
            ("state", "example"),
            ("unit", "example"),
        ],
    )
    .await;
    assert_eq!(row.skid.as_deref(), Some("0123456789abcdef0123456789abcdef01234567"));
}

#[tokio::test]
async fn disk_physical_response() {
    let row = replay::<Disk>(
        "/disk/print",
        &[
            (".id", "*1"),
            ("acquired", "false"),
            ("active-time", "300ms"),
            ("block-device", "true"),
            ("compress", "false"),
            ("discard-bytes", "0"),
            ("discard-merges", "0"),
            ("discard-ops", "0"),
            ("discard-time", "0ms"),
            ("disk", "example"),
            ("empty", "false"),
            ("encrypted", "false"),
            ("flush-ops", "0"),
            ("flush-time", "0ms"),
            ("formatting", "false"),
            ("free", "63023087616"),
            ("fs", "fat32"),
            ("fs-label", "example"),
            ("fs-uuid", "1234-ABCD"),
            ("fw-version", "V3.9"),
            ("guid-partition-table", "false"),
            ("in-flight-ops", "0"),
            ("interface", "SATA 6.0 Gbps"),
            ("interface-speed", "4800000000"),
            ("iscsi-export", "false"),
            ("label", "example"),
            ("media-interface", "example"),
            ("media-sharing", "false"),
            ("mount-filesystem", "true"),
            ("mount-point", "example"),
            ("mount-read-only", "false"),
            ("mounted", "true"),
            ("nfs-sharing", "false"),
            ("nvme-tcp-export", "false"),
            ("partition", "false"),
            ("raid-member", "false"),
            ("raid-member-failed", "false"),
            ("read-bytes", "7797760"),
            ("read-merges", "15048"),
            ("read-ops", "134"),
            ("read-ops-per-second", "0"),
            ("read-rate", "0"),
            ("read-time", "547ms"),
            ("sector-size", "512"),
            ("self-encrypted-and-locked", "false"),
            ("self-encryption-enabled", "false"),
            ("self-encryption-supported", "false"),
            ("serial", "EXAMPLE-SERIAL"),
            ("size", "64023257088"),
            ("slot-default", "sata1"),
            ("smb-sharing", "false"),
            ("swap", "false"),
            ("swap-enabled", "false"),
            ("type", "hardware"),
            ("use", "0"),
            ("wait-time", "250ms"),
            ("write-bytes", "512"),
            ("write-merges", "0"),
            ("write-ops", "1"),
            ("write-ops-per-second", "0"),
            ("write-rate", "0"),
            ("write-time", "0ms"),
        ],
    )
    .await;
    assert_eq!(row.read_bytes, Some(7_797_760));
    assert_eq!(row.read_time, Some("547ms".parse().unwrap()));
    assert_eq!(row.mounted, Some(true));
}

#[tokio::test]
async fn file_physical_response() {
    let row = replay::<File>(
        "/file/print",
        &[
            ("contents", "example-secret"),
            ("last-modified", "2026-03-23 10:41:22"),
            ("package-architecture", "example"),
            ("package-build-time", "jun/20/2025 13:45:50"),
            ("package-name", "example"),
            ("package-version", "6.49.19"),
        ],
    )
    .await;
    assert_eq!(row.last_modified, Some("2026-03-23 10:41:22".parse().unwrap()));
}

#[tokio::test]
async fn ppp_profile_physical_response() {
    let row = replay::<PppProfile>(
        "/ppp/profile/print",
        &[("bridge", "bridge-test"), ("remote-ipv6-prefix-pool", "example")],
    )
    .await;
    assert_eq!(row.bridge.unwrap().to_string(), "bridge-test");
}

#[tokio::test]
async fn snmp_community_physical_response() {
    let row = replay::<SnmpCommunity>(
        "/snmp/community/print",
        &[
            ("authentication-password", "example-secret"),
            ("encryption-password", "example-secret"),
        ],
    )
    .await;
    assert!(row.authentication_password.is_some());
}
