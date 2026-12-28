// SPDX-License-Identifier: MIT OR Apache-2.0

//! Owned Dude definitions before and after checked name changes on v6 CHR.

use mikrotik_types::Row;
use mikrotik_types::api::service::DudeDevice;
use mikrotik_types::api::service::DudeDeviceType;
use mikrotik_types::api::service::DudeNotification;
use mikrotik_types::api::service::DudeProbe;
use mikrotik_types::api::service::DudeService;
use mikrotik_types::deserialize;
use mikrotik_types::device::EndpointError;
use mikrotik_types::device::EndpointErrorKind;
use mikrotik_types::device::EndpointSnapshot;
use mikrotik_types::device::RouterOsSnapshot;
use serde::Serialize;
use serde::de::DeserializeOwned;

#[path = "support/versioned_rows.rs"]
mod capture;
use capture::Capture;

fn checked<T: DeserializeOwned + Serialize>(row: &Row) {
    let typed: T = deserialize(row).unwrap();
    let serialized = serde_json::to_value(&typed).unwrap();
    for field in row.keys() {
        assert!(serialized.get(field).is_some(), "unmodeled field {field}");
    }
    let roundtrip: T = serde_json::from_value(serialized.clone()).unwrap();
    assert_eq!(serde_json::to_value(roundtrip).unwrap(), serialized);
}

#[test]
fn owned_dude_objects_decode_with_no_unmodeled_fields() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-dude-owned-objects.json")).unwrap();
    assert_eq!(captures.len(), 10);
    for capture in captures {
        assert_eq!(capture.version, "6.49.22");
        assert_eq!(capture.rows.len(), 2);
        for row in capture.rows {
            match capture.command.as_str() {
                "/dude/device/print" => checked::<DudeDevice>(&row),
                "/dude/service/print" => checked::<DudeService>(&row),
                "/dude/device-type/print" => checked::<DudeDeviceType>(&row),
                "/dude/notification/print" => checked::<DudeNotification>(&row),
                "/dude/probe/print" => checked::<DudeProbe>(&row),
                command => panic!("unexpected captured command {command}"),
            }
        }
    }
}

#[test]
fn new_dude_row_models_reject_invalid_ids_and_preserve_endpoint_failures() {
    let row = Row::from([(".id".into(), "not-an-id".into())]);
    assert!(deserialize::<DudeDevice>(&row).is_err());
    assert!(deserialize::<DudeService>(&row).is_err());
}

#[test]
fn dude_snapshot_keeps_failed_devices_beside_successful_services() {
    let service: DudeService = deserialize(&Row::from([
        (".id".into(), "*4EFF".into()),
        ("name".into(), "owned-service".into()),
    ]))
    .unwrap();
    let mut snapshot = RouterOsSnapshot::default();
    snapshot.dude_devices.error = Some(EndpointError {
        kind: EndpointErrorKind::Unsupported,
        command: "/dude/device/print".into(),
        message: "Dude package unavailable".into(),
    });
    snapshot.dude_services = EndpointSnapshot::success(vec![service]);
    let restored: RouterOsSnapshot = serde_json::from_value(serde_json::to_value(&snapshot).unwrap()).unwrap();
    assert_eq!(restored.dude_devices.error, snapshot.dude_devices.error);
    assert_eq!(restored.dude_services, snapshot.dude_services);
    assert_eq!(restored.dude_devices.error.unwrap().command, "/dude/device/print");
}
