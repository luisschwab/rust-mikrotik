// SPDX-License-Identifier: MIT OR Apache-2.0

//! Captured unassigned console and special-login configuration on v6 and v7.

use mikrotik_types::Row;
use mikrotik_types::api::service::SpecialLogin;
use mikrotik_types::api::system::SystemConsole;
use mikrotik_types::deserialize;
use mikrotik_types::primitives::serial::SerialPortReference;
use mikrotik_types::primitives::user::RouterOsUserName;

#[path = "support/versioned_rows.rs"]
mod capture;
use capture::Capture;

#[test]
fn captured_console_and_login_rows_preserve_configuration_and_flags() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-console-login.json")).unwrap();
    for capture in captures {
        assert!(["7.24.5", "7.20.7", "6.49.22"].contains(&capture.version.as_str()));
        for row in capture.rows {
            let disabled = row.get("disabled").map(|value| value == "true");
            match capture.command.as_str() {
                "/special-login/print" => {
                    let value = deserialize::<SpecialLogin>(&row).unwrap();
                    assert!(value.user.unwrap().to_string().starts_with("audit-special-login-"));
                    assert_eq!(value.port, Some(SerialPortReference::Unassigned));
                    assert!(value.channel.unwrap() <= 1);
                    assert_eq!(value.disabled, disabled);
                    assert_eq!(value.next_id.map(|id| id.to_string()), row.get(".nextid").cloned());
                }
                "/system/console/print" => {
                    let value = deserialize::<SystemConsole>(&row).unwrap();
                    assert_eq!(value.disabled, disabled);
                    assert_eq!(
                        value.channel.map(|value| value.to_string()),
                        row.get("channel").cloned()
                    );
                    assert_eq!(value.vcno.map(|value| value.to_string()), row.get("vcno").cloned());
                    assert_eq!(value.free, row.get("free").map(|value| value == "true"));
                    assert_eq!(value.port.map(|value| value.to_string()), row.get("port").cloned());
                    if value.default == Some(false) {
                        assert!(value.term.unwrap().starts_with("audit-batch-console-"));
                    }
                }
                other => panic!("unexpected captured endpoint {other}"),
            }
        }
    }
}

#[test]
fn invalid_channels_and_boolean_flags_are_not_retained_as_unchecked_text() {
    for value in ["-1", "4294967296", "not-a-channel"] {
        let row = Row::from([("channel".into(), value.into())]);
        assert!(deserialize::<SystemConsole>(&row).is_err());
        assert!(deserialize::<SpecialLogin>(&row).is_err());
    }
    assert!(deserialize::<SystemConsole>(&Row::from([("free".into(), "busy".into())])).is_err());
    assert!("".parse::<RouterOsUserName>().is_err());
    let name: RouterOsUserName = "audit-special-login-a".parse().unwrap();
    assert_eq!(
        serde_json::from_str::<RouterOsUserName>(&serde_json::to_string(&name).unwrap()).unwrap(),
        name
    );
}
