// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

#[test]
fn builder_from_target_uses_protocol_ports_for_standard_api_ports() {
    let target = DeviceTarget::parse(
        "192.0.2.1:8728",
        Credentials::new("read-only", Some("secret".to_owned())),
    )
    .unwrap();

    let ssl_builder = builder_from_target(&target, Protocol::ApiSsl, DEFAULT_CONNECT_TIMEOUT);
    assert_eq!(ssl_builder.host(), "192.0.2.1");
    assert_eq!(ssl_builder.protocol(), Protocol::ApiSsl);
    assert_eq!(ssl_builder.port(), Protocol::ApiSsl.default_port());

    let api_target = DeviceTarget::parse(
        "192.0.2.1:8729",
        Credentials::new("read-only", Some("secret".to_owned())),
    )
    .unwrap();
    let api_builder = builder_from_target(&api_target, Protocol::Api, DEFAULT_CONNECT_TIMEOUT);
    assert_eq!(api_builder.host(), "192.0.2.1");
    assert_eq!(api_builder.protocol(), Protocol::Api);
    assert_eq!(api_builder.port(), Protocol::Api.default_port());
}

#[test]
fn builder_from_target_preserves_custom_forwarded_ports() {
    let target = DeviceTarget::parse("127.0.0.1:54038", Credentials::new("admin", None)).unwrap();

    let builder = builder_from_target(&target, Protocol::ApiSsl, DEFAULT_CONNECT_TIMEOUT);

    assert_eq!(builder.host(), "127.0.0.1");
    assert_eq!(builder.protocol(), Protocol::ApiSsl);
    assert_eq!(builder.port(), 54038);
}

#[test]
fn legacy_failure_reports_keep_the_diagnostic_and_default_to_other() {
    let failure: CrawlFailure = serde_json::from_str(r#"{"address":"router","error":"offline"}"#).unwrap();
    assert_eq!(failure.failure.kind, FailureKind::Other);
    let value = serde_json::to_value(failure).unwrap();
    assert_eq!(value["error"], "offline");
    assert!(value.get("kind").is_some());
}
