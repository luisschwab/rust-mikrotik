// SPDX-License-Identifier: MIT OR Apache-2.0

//! Decode built-in Dude rows returned by a disposable 6.49.22 CHR.

use std::collections::BTreeMap;
use std::collections::BTreeSet;

use mikrotik_types::Row;
use mikrotik_types::api::service::DudeDeviceType;
use mikrotik_types::api::service::DudeNotification;
use mikrotik_types::api::service::DudeProbe;
use mikrotik_types::api::service::DudeSettings;
use mikrotik_types::deserialize;

#[test]
fn built_in_dude_rows_decode_on_enabled_chr() {
    let fixtures =
        serde_json::from_str::<BTreeMap<String, Vec<Row>>>(include_str!("fixtures/chr_v6_dude_rows.json")).unwrap();
    let mut covered = BTreeSet::new();
    macro_rules! check {
        ($path:literal, $model:ty) => {{
            let rows = &fixtures[$path];
            assert!(!rows.is_empty(), "{} has no fixture rows", $path);
            for row in rows {
                deserialize::<$model>(row).unwrap();
            }
            covered.insert($path);
        }};
    }
    check!("/dude/device-type/print", DudeDeviceType);
    check!("/dude/notification/print", DudeNotification);
    check!("/dude/probe/print", DudeProbe);
    check!("/dude/settings/print", DudeSettings);
    assert_eq!(covered.len(), fixtures.len());
    assert_eq!(fixtures["/dude/device-type/print"].len(), 17);
    assert_eq!(fixtures["/dude/notification/print"].len(), 5);
    assert_eq!(fixtures["/dude/probe/print"].len(), 27);
    assert!(fixtures["/dude/settings/print"][0].is_empty());

    let device_type = deserialize::<DudeDeviceType>(&fixtures["/dude/device-type/print"][0]).unwrap();
    assert_eq!(device_type.name.as_deref(), Some("MikroTik Device"));
    assert!(device_type.next_id.is_some());
}

#[test]
fn built_in_dude_rows_reject_invalid_identifiers() {
    let invalid = Row::from([(".nextid".to_owned(), "not-an-id".to_owned())]);
    assert!(deserialize::<DudeDeviceType>(&invalid).is_err());
}
