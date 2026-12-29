// SPDX-License-Identifier: MIT OR Apache-2.0

//! Preserve explicitly selected VTEP addresses through typed decoding.

use core::net::IpAddr;

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::Row;
use mikrotik_types::api::interface::VxlanInterface;

#[test]
fn vxlan_consumes_and_validates_the_local_vtep_address() {
    let mut row = Row::from([
        (".id".into(), "*1".into()),
        ("name".into(), "audit-batch-interface-vxlan-0".into()),
        ("vni".into(), "4000".into()),
        ("mtu".into(), "1500".into()),
        ("disabled".into(), "true".into()),
        ("local-address".into(), "192.0.2.60".into()),
    ]);
    let mut ignored = Vec::new();
    let decoded: VxlanInterface = deserialize_with_ignored(&row, |field| ignored.push(field.to_owned())).unwrap();
    assert!(ignored.is_empty());
    assert_eq!(decoded.local_address, Some("192.0.2.60".parse::<IpAddr>().unwrap()));
    row.insert("local-address".into(), "not-an-address".into());
    assert!(deserialize_with_ignored::<VxlanInterface, _>(&row, |_| {}).is_err());
    row.remove("local-address");
    let automatic: VxlanInterface = deserialize_with_ignored(&row, |_| {}).unwrap();
    assert_eq!(automatic.local_address, None);
}
