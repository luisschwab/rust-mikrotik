// SPDX-License-Identifier: MIT OR Apache-2.0

//! CHR response rows for software-only IS-IS and RIP key configuration.

use mikrotik_types::api::routing::RoutingIsisInstance;
use mikrotik_types::api::routing::RoutingIsisInterface;
use mikrotik_types::api::routing::RoutingIsisInterfaceTemplate;
use mikrotik_types::api::routing::RoutingIsisLsp;
use mikrotik_types::api::routing::RoutingRipKey;
use mikrotik_types::primitives::SensitiveString;
use serde_json::json;

#[test]
fn configured_isis_and_rip_key_rows_decode() {
    let instance: RoutingIsisInstance = serde_json::from_value(json!({
        ".id": "*1", "name": "audit-isis", "afi": "ip", "areas": "49.0001",
        "system-id": "0000.0000.0001", "disabled": "true", "inactive": "true",
        "comment": "audit-isis"
    }))
    .unwrap();
    assert_eq!(instance.system_id.as_deref(), Some("0000.0000.0001"));

    let interface: RoutingIsisInterfaceTemplate = serde_json::from_value(json!({
        ".id": "*2", ".about": "interface not active", "instance": "audit-isis",
        "interfaces": "ether1", "levels": "l1", "disabled": "true",
        "inactive": "true", "comment": "audit-isis-template"
    }))
    .unwrap();
    assert_eq!(interface.levels.as_deref(), Some("l1"));

    let operational: RoutingIsisInterface = serde_json::from_value(json!({
        ".id": "*4", "instance": "audit-isis-active", "interface": "ether1",
        "dynamic": "true", "l1.csnp-interval": "10s",
        "l1.hello-dr-interval": "3s", "l1.hello-interval": "10s",
        "l1.hello-multiplier": "3", "l1.metric": "10",
        "l1.priority": "64", "l1.psnp-interval": "2s"
    }))
    .unwrap();
    assert_eq!(operational.l1_metric, Some(10));

    let lsp: RoutingIsisLsp = serde_json::from_value(json!({
        ".id": "*5", "instance": "audit-isis-active", "lsp-id": "0000.0000.0002.00-00",
        "level": "l1", "age": "1s", "sequence": "0x00000001",
        "checksum": "0x1234", "body": "", "dynamic": "true", "inactive": "false"
    }))
    .unwrap();
    assert_eq!(lsp.level.as_deref(), Some("l1"));

    let key: RoutingRipKey = serde_json::from_value(json!({
        ".id": "*3", "chain": "audit-rip-key", "key-id": "1",
        "key": "audit-test-key", "disabled": "true"
    }))
    .unwrap();
    assert_eq!(key.key_id, Some(1));
    assert_eq!(
        key.key.as_ref().map(SensitiveString::expose_secret),
        Some("audit-test-key")
    );
    assert!(!format!("{key:?}").contains("audit-test-key"));
    assert!(serde_json::to_value(&key).unwrap().get("key").is_none());
}

#[test]
fn invalid_wire_scalars_are_rejected() {
    assert!(serde_json::from_value::<RoutingRipKey>(json!({"key-id": "not-a-number"})).is_err());
    assert!(serde_json::from_value::<RoutingIsisInstance>(json!({"disabled": "invalid"})).is_err());
    assert!(serde_json::from_value::<RoutingIsisInterfaceTemplate>(json!({"inactive": "invalid"})).is_err());
    assert!(serde_json::from_value::<RoutingIsisInterface>(json!({"l1.metric": "invalid"})).is_err());
    assert!(serde_json::from_value::<RoutingIsisLsp>(json!({"dynamic": "invalid"})).is_err());
}
