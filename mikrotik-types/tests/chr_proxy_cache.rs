// SPDX-License-Identifier: MIT OR Apache-2.0

//! Software cache policies consume their matchers and preserve collection failures.

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::Row;
use mikrotik_types::api::ip::ProxyCacheAction;
use mikrotik_types::api::ip::ProxyCacheRule;
use mikrotik_types::device::EndpointError;
use mikrotik_types::device::EndpointErrorKind;
use mikrotik_types::device::IpSnapshot;

#[test]
fn cache_policy_matchers_are_typed_without_consuming_unknown_fields() {
    let mut row = Row::from([
        (".id".into(), "*1".into()),
        ("dst-host".into(), "audit-batch-ip-proxy-cache-0.invalid".into()),
        ("dst-address".into(), "198.51.100.0/24".into()),
        ("src-address".into(), "192.0.2.0/24".into()),
        ("action".into(), "deny".into()),
        ("hits".into(), "0".into()),
        ("disabled".into(), "true".into()),
    ]);
    let mut ignored = Vec::new();
    let rule: ProxyCacheRule = deserialize_with_ignored(&row, |field| ignored.push(field.to_owned())).unwrap();
    assert!(ignored.is_empty());
    assert_eq!(rule.action, Some(ProxyCacheAction::Deny));
    assert_eq!(rule.dst_address.unwrap().to_string(), "198.51.100.0/24");
    assert_eq!(rule.src_address.unwrap().to_string(), "192.0.2.0/24");
    assert_eq!(rule.disabled, Some(true));
    assert_eq!(rule.hits, Some(0));
    row.insert("unexpected".into(), "value".into());
    ignored.clear();
    let _: ProxyCacheRule = deserialize_with_ignored(&row, |field| ignored.push(field.to_owned())).unwrap();
    assert_eq!(ignored, ["unexpected"]);
    row.remove("unexpected");
    for (field, invalid) in [("action", "discard"), ("dst-address", "198.51.100.0/33")] {
        let mut malformed = row.clone();
        malformed.insert(field.into(), invalid.into());
        assert!(deserialize_with_ignored::<ProxyCacheRule, _>(&malformed, |_| {}).is_err());
    }
}

#[test]
fn cache_policy_endpoint_failures_survive_snapshot_serialization() {
    let mut snapshot = IpSnapshot::default();
    snapshot.proxy_cache_rules.error = Some(EndpointError {
        kind: EndpointErrorKind::PermissionDenied,
        command: "/ip/proxy/cache/print".into(),
        message: "not enough permissions".into(),
    });
    let wire = serde_json::to_string(&snapshot).unwrap();
    let restored: IpSnapshot = serde_json::from_str(&wire).unwrap();
    assert!(restored.proxy_cache_rules.data.is_empty());
    assert_eq!(restored.proxy_cache_rules.error, snapshot.proxy_cache_rules.error);
}
