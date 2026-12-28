// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

#[tokio::test]
async fn health_physical_response() {
    let row = replay::<Health>(
        "/system/health/print",
        &[
            ("active-fan", "main"),
            ("cpu-overtemp-check", "true"),
            ("cpu-overtemp-startup-delay", "1m"),
            ("cpu-overtemp-threshold", "100"),
            ("cpu-temperature", "51"),
            ("current", "1367"),
            ("fan-mode", "auto"),
            ("fan1-speed", "4078"),
            ("fan2-speed", "4078"),
            ("power-consumption", "32.3"),
            ("psu1-state", "example"),
            ("psu2-state", "example"),
            ("temperature", "37"),
            ("use-fan", "main"),
            ("voltage", "23.7"),
        ],
    )
    .await;
    assert_eq!(row.voltage, Some(23.7));
    assert_eq!(row.fan1_speed, Some(4078));
}

#[tokio::test]
async fn ntp_client_physical_response() {
    let row = replay::<NtpClient>(
        "/system/ntp/client/print",
        &[
            ("active-server", "192.0.2.1"),
            ("last-adjustment", "15ms839us"),
            ("last-bad-packet-before", "11m20s100ms"),
            ("last-bad-packet-from", "192.0.2.2"),
            ("last-bad-packet-reason", "server-ip-mismatch"),
            ("last-update-before", "7m16s"),
            ("last-update-from", "192.0.2.1"),
            ("poll-interval", "15m"),
            ("server-dns-names", "example"),
        ],
    )
    .await;
    assert_eq!(row.last_adjustment.as_deref(), Some("15ms839us"));
    assert_eq!(row.poll_interval, Some("15m".parse().unwrap()));
}

#[tokio::test]
async fn ntp_server_physical_response() {
    let row = replay::<NtpServer>(
        "/system/ntp/server/print",
        &[("broadcast-addresses", "192.0.2.1,192.0.2.2")],
    )
    .await;
    assert!(!row.broadcast_addresses.is_empty());
}

#[tokio::test]
async fn package_update_physical_response() {
    let row = replay::<PackageUpdate>(
        "/system/package/update/print",
        &[("latest-version", "7.21.2"), ("status", "updated")],
    )
    .await;
    assert!(row.status.is_some());
}

#[tokio::test]
async fn resource_physical_response() {
    let row = replay::<Resource>(
        "/system/resource/print",
        &[
            ("board-name", "RB4011iGS+"),
            ("cpu-count", "4"),
            ("minimum-version", "6.43.10"),
            ("version", "7.24.2 (stable)"),
        ],
    )
    .await;
    assert_eq!(row.minimum_version.unwrap().as_str(), "6.43.10");
    assert_eq!(row.cpu_count, Some(4));
}

#[tokio::test]
async fn resource_hardware_physical_response() {
    let row = replay::<ResourceHardware>(
        "/system/resource/hardware/print",
        &[
            ("parent", "example"),
            ("ports", "1"),
            ("serial-number", "EXAMPLE-SERIAL"),
            ("speed", "SATA 6.0 Gbps"),
            ("usb-version", " 2.00"),
        ],
    )
    .await;
    assert_eq!(row.serial_number.as_deref(), Some("EXAMPLE-SERIAL"));
}

#[tokio::test]
async fn routerboard_physical_response() {
    let row = replay::<Routerboard>(
        "/system/routerboard/print",
        &[(".about", "Example diagnostic"), ("minimum-firmware", "6.43.10")],
    )
    .await;
    assert!(row.about.is_some());
    assert_eq!(row.minimum_firmware.unwrap().as_str(), "6.43.10");
}

#[tokio::test]
async fn routerboard_settings_physical_response() {
    let row = replay::<RouterboardSettings>(
        "/system/routerboard/settings/print",
        &[
            ("baud-rate", "115200"),
            ("boot-delay", "2s"),
            ("boot-os", "example"),
            ("disable-pci", "false"),
            ("enable-jumper-reset", "true"),
            ("enter-setup-on", "example"),
            ("init-delay", "0s"),
            ("memory-frequency", "1066DDR"),
            ("regulatory-domain-ce", "false"),
        ],
    )
    .await;
    assert_eq!(row.baud_rate, Some(115_200));
    assert_eq!(row.boot_delay, Some("2s".parse().unwrap()));
}

#[tokio::test]
async fn scheduler_physical_response() {
    let row = replay::<Scheduler>(
        "/system/scheduler/print",
        &[
            ("disabled", "false"),
            ("interval", "5d"),
            ("next-run", "sep/16 00:05:00"),
        ],
    )
    .await;
    assert_eq!(row.next_run.as_deref(), Some("sep/16 00:05:00"));
}

#[tokio::test]
async fn script_physical_response() {
    let row = replay::<Script>(
        "/system/script/print",
        &[
            (".id", "*1"),
            (".nextid", "*2"),
            ("name", "example-script"),
            ("source", ":log info \"example\""),
        ],
    )
    .await;
    assert_eq!(row.nextid.unwrap().to_string(), "*2");
}

#[tokio::test]
async fn script_job_physical_response() {
    let row = replay::<ScriptJob>("/system/script/job/print", &[("script", "example")]).await;
    assert!(row.script.is_some());
}

#[tokio::test]
async fn watchdog_physical_response() {
    let row = replay::<Watchdog>("/system/watchdog/print", &[("no-ping-delay", "5m")]).await;
    assert!(row.no_ping_delay.is_some());
}

#[tokio::test]
async fn sniffer_physical_response() {
    let row = replay::<Sniffer>(
        "/tool/sniffer/print",
        &[("filter-ip-address", "192.0.2.0/24"), ("filter-port", "sip,5062")],
    )
    .await;
    assert!(!row.filter_ip_address.is_empty());
}

#[tokio::test]
async fn active_user_physical_response() {
    let row = replay::<ActiveUser>("/user/active/print", &[("by-romon", "true")]).await;
    assert!(row.by_romon.is_some());
}

#[tokio::test]
async fn ssh_key_physical_response() {
    let row = replay::<SshKey>("/user/ssh-keys/print", &[("DSA", "true"), ("RSA", "false")]).await;
    assert!(row.dsa.is_some());
}

#[tokio::test]
async fn user_physical_response() {
    let row = replay::<User>("/user/print", &[("address", "192.0.2.0/24,2001:db8::/32")]).await;
    assert_eq!(row.address.len(), 2);
    assert_eq!(row.address[1].to_string(), "2001:db8::/32");
}
