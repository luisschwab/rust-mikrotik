// SPDX-License-Identifier: MIT OR Apache-2.0

//! Decode PIM-SM rows populated by the CHR routing fixture.

use mikrotik_types::Row;
use mikrotik_types::api::routing::PimsmAddressFamily;
use mikrotik_types::api::routing::PimsmInstance;
use mikrotik_types::api::routing::PimsmInterfaceTemplate;
use mikrotik_types::deserialize;

#[test]
fn pimsm_instance_decodes_address_family_and_state() {
    let row = Row::from([
        (".id".to_owned(), "*1".to_owned()),
        ("name".to_owned(), "audit-pimsm".to_owned()),
        ("afi".to_owned(), "ip".to_owned()),
        ("disabled".to_owned(), "false".to_owned()),
        ("inactive".to_owned(), "true".to_owned()),
    ]);
    let instance = deserialize::<PimsmInstance>(&row).unwrap();
    assert_eq!(instance.name.as_deref(), Some("audit-pimsm"));
    assert_eq!(instance.afi, Some(PimsmAddressFamily::Ip));
    assert_eq!(instance.disabled, Some(false));
    assert_eq!(instance.inactive, Some(true));

    let bad = Row::from([("afi".to_owned(), "unknown".to_owned())]);
    assert!(deserialize::<PimsmInstance>(&bad).is_err());
}

#[test]
fn pimsm_interface_template_decodes_configured_selector() {
    let row = Row::from([
        (".id".to_owned(), "*2".to_owned()),
        ("instance".to_owned(), "audit-pimsm".to_owned()),
        ("interfaces".to_owned(), "ether1".to_owned()),
        ("disabled".to_owned(), "true".to_owned()),
        ("inactive".to_owned(), "true".to_owned()),
    ]);
    let template = deserialize::<PimsmInterfaceTemplate>(&row).unwrap();
    assert_eq!(template.instance.as_deref(), Some("audit-pimsm"));
    assert_eq!(template.interfaces.as_deref(), Some("ether1"));
    assert_eq!(template.disabled, Some(true));
}
