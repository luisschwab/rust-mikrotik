// SPDX-License-Identifier: MIT OR Apache-2.0

//! Decode `CAPsMAN` control-plane rows returned by a disposable 6.49.22 CHR.

use std::collections::BTreeMap;
use std::collections::BTreeSet;

use mikrotik_types::Row;
use mikrotik_types::api::service::CapsManAccessList;
use mikrotik_types::api::service::CapsManChannel;
use mikrotik_types::api::service::CapsManConfiguration;
use mikrotik_types::api::service::CapsManDatapath;
use mikrotik_types::api::service::CapsManManagerInterface;
use mikrotik_types::api::service::CapsManProvisioning;
use mikrotik_types::api::service::CapsManRates;
use mikrotik_types::api::service::CapsManSecurity;
use mikrotik_types::deserialize;

#[test]
fn configured_caps_man_rows_decode_on_chr() {
    let fixtures =
        serde_json::from_str::<BTreeMap<String, Vec<Row>>>(include_str!("fixtures/chr_v6_caps_man_rows.json")).unwrap();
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
    check!("/caps-man/channel/print", CapsManChannel);
    check!("/caps-man/datapath/print", CapsManDatapath);
    check!("/caps-man/security/print", CapsManSecurity);
    check!("/caps-man/rates/print", CapsManRates);
    check!("/caps-man/configuration/print", CapsManConfiguration);
    check!("/caps-man/access-list/print", CapsManAccessList);
    check!("/caps-man/provisioning/print", CapsManProvisioning);
    check!("/caps-man/manager/interface/print", CapsManManagerInterface);
    assert_eq!(covered.len(), fixtures.len());

    let access = deserialize::<CapsManAccessList>(&fixtures["/caps-man/access-list/print"][0]).unwrap();
    assert_eq!(access.mac_address.unwrap().to_string(), "02:00:00:00:00:31");
    let disabled_access = deserialize::<CapsManAccessList>(&fixtures["/caps-man/access-list/print"][1]).unwrap();
    assert_eq!(disabled_access.disabled, Some(true));
    assert_eq!(disabled_access.action.as_deref(), Some("reject"));
    let datapath = deserialize::<CapsManDatapath>(&fixtures["/caps-man/datapath/print"][0]).unwrap();
    assert_eq!(datapath.local_forwarding, Some(true));
    let manager = deserialize::<CapsManManagerInterface>(&fixtures["/caps-man/manager/interface/print"][1]).unwrap();
    assert_eq!(manager.comment.as_deref(), Some("audit"));
}

#[test]
fn caps_man_secrets_are_redacted_and_invalid_mac_is_rejected() {
    let row = Row::from([
        ("name".to_owned(), "audit-security".to_owned()),
        ("passphrase".to_owned(), "test-only-passphrase".to_owned()),
    ]);
    let security = deserialize::<CapsManSecurity>(&row).unwrap();
    assert!(!format!("{security:?}").contains("test-only-passphrase"));
    assert!(
        !serde_json::to_string(&security)
            .unwrap()
            .contains("test-only-passphrase")
    );
    let invalid = Row::from([("mac-address".to_owned(), "not-a-mac".to_owned())]);
    assert!(deserialize::<CapsManAccessList>(&invalid).is_err());
}
