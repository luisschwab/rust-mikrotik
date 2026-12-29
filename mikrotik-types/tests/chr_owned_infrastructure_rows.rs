// SPDX-License-Identifier: MIT OR Apache-2.0

//! Native infrastructure constructors retain all API fields on both CHR architectures.

use std::collections::BTreeMap;
use std::collections::BTreeSet;

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::Row;
use mikrotik_types::api::interface::Bridge;
use mikrotik_types::api::interface::Dot1xClient;
use mikrotik_types::api::interface::InterfaceBridgeMsti;
use mikrotik_types::api::interface::MacsecInterface;
use mikrotik_types::api::interface::MacsecProfile;
use mikrotik_types::api::ip::DnsForwarder;
use mikrotik_types::api::ip::IpPacking;
use mikrotik_types::api::ip::Socksify;
use mikrotik_types::api::system::SystemNtpClientServers;
use mikrotik_types::api::tool::ToolGraphingInterface;
use serde::Deserialize;
use serde::de::DeserializeOwned;

#[path = "support/command_rows.rs"]
mod capture;
use capture::Capture;
fn strict<T: DeserializeOwned>(row: &Row) {
    let mut ignored = Vec::new();
    let _: T = deserialize_with_ignored(row, |field| ignored.push(field.to_owned())).unwrap();
    assert!(ignored.is_empty(), "{ignored:?}");
}
#[test]
fn captured_infrastructure_rows_are_strictly_typed_on_v6_and_v7() {
    let captures: Vec<Capture> =
        serde_json::from_str(include_str!("fixtures/chr-owned-infrastructure-row-families.json")).unwrap();
    let mut menus = BTreeSet::new();
    for capture in captures {
        assert!(!capture.rows.is_empty());
        menus.insert(capture.command.clone());
        for row in capture.rows {
            match capture.command.as_str() {
                "/interface/bridge/msti/print" => strict::<InterfaceBridgeMsti>(&row),
                "/interface/dot1x/client/print" => strict::<Dot1xClient>(&row),
                "/interface/macsec/print" => strict::<MacsecInterface>(&row),
                "/ip/dns/forwarders/print" => strict::<DnsForwarder>(&row),
                "/ip/packing/print" => strict::<IpPacking>(&row),
                "/ip/socksify/print" => strict::<Socksify>(&row),
                "/system/ntp/client/servers/print" => strict::<SystemNtpClientServers>(&row),
                "/tool/graphing/interface/print" => strict::<ToolGraphingInterface>(&row),
                _ => panic!("unexpected fixture endpoint"),
            }
        }
    }
    assert_eq!(menus.len(), 8);
}

#[test]
fn captured_mstp_and_macsec_parents_keep_every_native_field() {
    let captures: Vec<Capture> =
        serde_json::from_str(include_str!("fixtures/chr-owned-infrastructure-parents.json")).unwrap();
    let mut regions = 0;
    let mut profiles = 0;
    for capture in captures {
        for row in capture.rows {
            match capture.command.as_str() {
                "/interface/bridge/print" => {
                    strict::<Bridge>(&row);
                    let bridge: Bridge =
                        deserialize_with_ignored(&row, |field| panic!("unexpected field {field}")).unwrap();
                    if let Some(region) = row.get("region-name") {
                        assert_eq!(bridge.region_name.as_ref(), Some(region));
                        regions += 1;
                    }
                }
                "/interface/macsec/profile/print" => {
                    strict::<MacsecProfile>(&row);
                    profiles += 1;
                }
                _ => panic!("unexpected parent endpoint"),
            }
        }
    }
    assert!(regions >= 3);
    assert!(profiles >= 2);
}

#[derive(Deserialize)]
struct ResetCapture {
    version: String,
    command: String,
    rows: Vec<Row>,
    traps: Vec<Row>,
}

#[test]
fn captured_macsec_resets_restore_comments_without_changing_other_fields() {
    let captures: Vec<ResetCapture> =
        serde_json::from_str(include_str!("fixtures/chr-macsec-comment-reset.json")).unwrap();
    let mut changed = BTreeMap::new();
    let mut restored = 0;
    for capture in captures {
        assert!(capture.traps.is_empty());
        if capture.command != "/interface/macsec/print" {
            continue;
        }
        for row in capture.rows {
            strict::<MacsecInterface>(&row);
            let key = (capture.version.clone(), row.get(".id").unwrap().clone());
            if row
                .get("comment")
                .is_some_and(|comment| comment == "auditCaptureChanged")
            {
                changed.insert(key, row);
            } else if let Some(mut before) = changed.remove(&key) {
                let suffix = before.get("name").unwrap().strip_prefix("auditCaptureReset").unwrap();
                let expected = format!("auditCaptureResetComment{suffix}");
                before.insert("comment".into(), expected);
                assert_eq!(row, before);
                restored += 1;
            }
        }
    }
    assert!(changed.is_empty());
    assert_eq!(restored, 4);
}

#[test]
fn captured_macsec_activation_diagnostics_decode_without_publishing_keys() {
    let capture: Capture = serde_json::from_str(include_str!("fixtures/chr-macsec-diagnostic-rows.json")).unwrap();
    assert_eq!(capture.command, "/interface/macsec/print");
    assert_eq!(capture.rows.len(), 2);
    for row in capture.rows {
        strict::<MacsecInterface>(&row);
        let interface: MacsecInterface =
            deserialize_with_ignored(&row, |field| panic!("unexpected field {field}")).unwrap();
        assert_eq!(interface.about.as_ref(), row.get(".about"));
        assert!(interface.about.is_some());
        let public = serde_json::to_value(interface).unwrap();
        assert!(public.get("cak").is_none());
        assert!(public.get("ckn").is_none());
    }
}
