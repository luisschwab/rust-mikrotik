// SPDX-License-Identifier: MIT OR Apache-2.0

//! Native v6/v7 peers and security associations, including private-key handling.

use mikrotik_common::row::Row;
use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::api::ip::IpsecActivePeer;
use mikrotik_types::api::ip::IpsecInstalledSa;
use mikrotik_types::api::ip::IpsecSaState;
use mikrotik_types::primitives::IkeSpi;
use mikrotik_types::primitives::IpsecSaLifetime;
use mikrotik_types::primitives::IpsecSpi;
use serde::Deserialize;

#[derive(Deserialize)]
struct Capture {
    router_os_version: String,
    command: String,
    row: Row,
}

#[test]
fn native_v6_and_v7_runtime_rows_consume_every_field() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-ipsec-runtime-rows.json")).unwrap();
    assert_eq!(captures.len(), 14);
    let mut established = 0;
    let mut starting = 0;
    let mut sas = 0;
    for capture in captures {
        assert!(matches!(capture.router_os_version.as_str(), "6.49.20" | "7.24.5"));
        let mut ignored = Vec::new();
        if capture.command == "/ip/ipsec/active-peers/print" {
            let peer =
                deserialize_with_ignored::<IpsecActivePeer, _>(&capture.row, |field| ignored.push(field.to_string()))
                    .unwrap();
            let state = peer.state.as_ref().unwrap();
            established += usize::from(state.is_established());
            starting += usize::from(state.as_str() == "starting");
            assert!(peer.row_id.is_some());
            assert!(peer.local_address.is_some());
            assert!(peer.remote_address.is_some());
            assert!(peer.spii.is_some());
            assert!(peer.spir.is_some());
        } else {
            assert_eq!(capture.command, "/ip/ipsec/installed-sa/print");
            let sa =
                deserialize_with_ignored::<IpsecInstalledSa, _>(&capture.row, |field| ignored.push(field.to_string()))
                    .unwrap();
            if sa.state == Some(IpsecSaState::Larval) {
                assert_eq!(sa.spi.as_ref().unwrap().as_u32(), 0);
                assert_eq!(sa.src_address.as_ref().unwrap().port(), Some(8));
                assert!(sa.current_bytes.is_none());
                assert!(ignored.is_empty());
                continue;
            }
            assert_eq!(sa.state, Some(IpsecSaState::Mature));
            assert_eq!(sa.esp, Some(true));
            assert_eq!(sa.enc_key_size, Some(128));
            assert!(sa.spi.as_ref().unwrap().as_u32() > 0);
            assert!(sa.add_lifetime.is_some());
            assert!(sa.addtime.is_some());
            assert!(sa.current_bytes.unwrap() > 0);
            let serialized = serde_json::to_string(&sa).unwrap();
            assert!(!serialized.contains("auth-key"));
            assert!(!serialized.contains("enc-key\""));
            sas += 1;
        }
        assert!(ignored.is_empty());
    }
    assert_eq!(sas, 8);
    assert!(established > 0);
    assert!(starting > 0);
}

#[test]
fn runtime_scalars_preserve_width_and_reject_malformed_values() {
    assert_eq!("0x82CFAE6B".parse::<IpsecSpi>().unwrap().as_u32(), 0x82cf_ae6b);
    assert_eq!(
        "bdc7db3f1a446e35".parse::<IkeSpi>().unwrap().as_u64(),
        0xbdc7_db3f_1a44_6e35
    );
    for invalid in ["", "0x", "-1", "0x100000000", "not-hex"] {
        assert!(invalid.parse::<IpsecSpi>().is_err());
    }
    assert!("10000000000000000".parse::<IkeSpi>().is_err());
    let lifetime = "24m20s/30m26s".parse::<IpsecSaLifetime>().unwrap();
    assert_eq!(lifetime.soft().to_string(), "24m20s");
    assert_eq!(lifetime.hard().to_string(), "30m26s");
    for invalid in ["1m", "1m/garbage", "1m/2m/3m"] {
        assert!(invalid.parse::<IpsecSaLifetime>().is_err());
    }
}

#[test]
fn installed_keys_never_escape_debug_or_serialization() {
    let row = Row::from([
        ("auth-key".into(), "private-auth-fixture".into()),
        ("enc-key".into(), "private-encryption-fixture".into()),
    ]);
    let sa = deserialize_with_ignored::<IpsecInstalledSa, _>(&row, |_| {}).unwrap();
    for representation in [format!("{sa:?}"), serde_json::to_string(&sa).unwrap()] {
        assert!(!representation.contains("private-auth-fixture"));
        assert!(!representation.contains("private-encryption-fixture"));
    }
    assert_eq!(
        sa.enc_key.as_ref().unwrap().expose_secret(),
        "private-encryption-fixture"
    );
}
