// SPDX-License-Identifier: MIT OR Apache-2.0

//! MST overrides on local CHR bridge ports preserve numeric port settings.

use mikrotik_types::Row;
use mikrotik_types::api::interface::BridgePortMstOverride;
use mikrotik_types::api::interface::MstPortPriority;
use mikrotik_types::deserialize;

fn row(fields: &[(&str, &str)]) -> Row {
    fields
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect()
}

#[test]
fn bridge_port_mst_override_decodes_configured_and_dynamic_rows() {
    let override_row = deserialize::<BridgePortMstOverride>(&row(&[
        (".id", "*1"),
        ("interface", "audit-mst-if"),
        ("identifier", "1"),
        ("internal-path-cost", "200000"),
        ("priority", "0x80"),
        ("disabled", "true"),
        ("dynamic", "false"),
        ("comment", "audit-mst-override"),
    ]))
    .unwrap();
    assert_eq!(override_row.identifier, Some(1));
    assert_eq!(override_row.internal_path_cost, Some(200_000));
    assert_eq!(override_row.priority.map(MstPortPriority::value), Some(128));
    assert_eq!(override_row.disabled, Some(true));
    assert_eq!(serde_json::to_value(&override_row).unwrap()["priority"], "0x80");

    let dynamic = deserialize::<BridgePortMstOverride>(&row(&[("dynamic", "true")])).unwrap();
    assert_eq!(dynamic.dynamic, Some(true));
    let decimal = deserialize::<BridgePortMstOverride>(&row(&[("priority", "64")])).unwrap();
    assert_eq!(decimal.priority.map(MstPortPriority::value), Some(64));
    assert!(deserialize::<BridgePortMstOverride>(&row(&[("priority", "0xff")])).is_err());
    assert!(deserialize::<BridgePortMstOverride>(&row(&[("internal-path-cost", "invalid")])).is_err());
}
