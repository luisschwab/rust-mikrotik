// SPDX-License-Identifier: MIT OR Apache-2.0

//! Native field projections from disposable CHRs, including package metadata without file contents.

use core::any::type_name;

use mikrotik_audit::schema_audit::replay::ResponseCapture;
use mikrotik_audit::schema_audit::replay::replay;
use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::api::ip::FirewallRule;
use mikrotik_types::api::ip::KidControlDevice;
use mikrotik_types::api::ip::ProxyAccess;
use mikrotik_types::api::service::File;
use mikrotik_types::deserialize;

fn captures() -> Vec<ResponseCapture> {
    serde_json::from_str(include_str!("fixtures/chr-field-replay.json")).unwrap()
}

#[test]
fn native_projections_decode_without_ignored_fields() {
    let mut rows = captures();
    rows.retain(|r| r.command != "/file/print");
    let report = replay(&rows);
    assert!(report.failures.is_empty(), "{:?}", report.failures);
    assert!(report.synthetic_fields.is_empty());
    assert_eq!(report.passed_rows, 15);
    for capture in rows {
        let row = &capture.row;
        match capture.command.as_str() {
            "/ip/kid-control/device/print" => {
                let device = deserialize::<KidControlDevice>(row).unwrap();
                assert_eq!(device.ip_address.unwrap().to_string(), "fe80::2,fec0::2");
            }
            "/ip/proxy/access/print" => {
                let rule = deserialize::<ProxyAccess>(row).unwrap();
                assert_eq!(rule.redirect_to.as_deref(), Some("lab18.invalid"));
                assert_eq!(rule.action_data, None);
            }
            "/ip/firewall/filter/print" => assert_eq!(deserialize::<FirewallRule>(row).unwrap().hw_offload, Some(true)),
            "/ip/dns/cache/all/print" | "/ip/vrf/print" => {}
            other => panic!("unexpected command {other}"),
        }
    }
}

#[test]
fn package_metadata_decodes_without_opening_general_file_capture() {
    let mut rows = captures();
    rows.retain(|r| r.command == "/file/print");
    assert_eq!(rows.len(), 2);
    assert_eq!(replay(&rows).failures.len(), rows.len());
    for capture in rows {
        assert_eq!(capture.model, type_name::<File>());
        assert_eq!(capture.row.len(), 4);
        assert!(capture.row.keys().all(|key| key.starts_with("package-")));
        let file = deserialize_with_ignored::<File, _>(&capture.row, |_| panic!("ignored package field")).unwrap();
        assert_eq!(file.package_architecture.as_deref(), Some("i386"));
        assert_eq!(file.package_name.as_ref(), capture.row.get("package-name"));
        assert_eq!(
            file.package_version.unwrap().to_string(),
            capture.row["package-version"]
        );
        assert!(file.package_build_time.is_some());
        assert!(file.contents.is_none());
    }
}

#[test]
fn replay_rejects_unrecognized_properties_and_invalid_address_lists() {
    let mut rows = captures();
    rows.retain(|r| r.command == "/ip/kid-control/device/print");
    rows[0].row.insert("ip-address".into(), "fe80::2,".into());
    rows[1].row.insert("unknown-property".into(), "true".into());
    let report = replay(&rows);
    assert_eq!(report.passed_rows, 0);
    assert_eq!(report.failures.len(), 2);
    assert!(report.failures[0].message.contains("invalid IP address"));
    assert!(report.failures[1].message.contains("unknown-property"));
}

#[test]
fn stored_model_paths_migrate_only_for_the_original_family_and_type() {
    let archived = include_str!("fixtures/chr-field-replay.json");
    let old = "mikrotik_types::api::ip::access::ProxyAccess";
    let mut rows: Vec<ResponseCapture> = serde_json::from_str(archived).unwrap();
    rows.retain(|row| row.command == "/ip/proxy/access/print");
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|row| row.model == type_name::<ProxyAccess>()));

    for other in [
        "mikrotik_types::api::ip::unknown::ProxyAccess",
        "mikrotik_types::api::system::access::ProxyAccess",
    ] {
        let modified = archived.replace(old, other);
        let mut rows: Vec<ResponseCapture> = serde_json::from_str(&modified).unwrap();
        rows.retain(|row| row.command == "/ip/proxy/access/print");
        assert!(rows.iter().all(|row| row.model == other));
        assert_eq!(replay(&rows).failures.len(), 2);
    }
}

#[test]
fn legacy_model_paths_round_trip_through_stable_ids() {
    let mut capture = captures()
        .into_iter()
        .find(|row| row.command == "/ip/kid-control/device/print")
        .unwrap();
    capture.model = type_name::<KidControlDevice>().to_owned();
    let mut legacy = serde_json::to_value(&capture).unwrap();
    legacy["model"] = capture.model.clone().into();
    let decoded: ResponseCapture = serde_json::from_value(legacy).unwrap();
    let stable = serde_json::to_value(decoded).unwrap();
    assert_eq!(stable["model"], "ip.kid-control-device");
    let restored: ResponseCapture = serde_json::from_value(stable).unwrap();
    assert_eq!(restored.model, capture.model);
    assert_eq!(replay(&[restored]).passed_rows, 1);
}
