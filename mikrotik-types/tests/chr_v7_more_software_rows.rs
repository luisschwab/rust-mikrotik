// SPDX-License-Identifier: MIT OR Apache-2.0

//! Typed software-only rows discovered on `RouterOS` 7 CHR.

use mikrotik_types::api::interface::L2tpEtherInterface;
use mikrotik_types::api::ip::Ipv6NdProxy;
use mikrotik_types::api::ip::Socksify;
use mikrotik_types::api::service::MplsMangleChain;
use mikrotik_types::api::service::MplsMangleRule;
use mikrotik_types::primitives::Mtu;
use serde_json::json;

#[test]
fn configured_software_rows_decode() {
    let tunnel: L2tpEtherInterface = serde_json::from_value(json!({
        ".id": "*1", "name": "audit-l2tp-ether", "connect-to": "192.0.2.99",
        "circuit-id": "audit-l2tp-circuit",
        "allow-fast-path": "true", "cookie-length": "0", "digest-hash": "none",
        "l2tp-proto-version": "l2tpv3", "mac-address": "02:00:00:00:00:01",
        "mtu": "auto", "running": "false", "unmanaged": "false",
        "use-ipsec": "false", "use-l2-specific-sublayer": "false", "disabled": "true"
    }))
    .unwrap();
    assert_eq!(tunnel.name.unwrap().as_str(), "audit-l2tp-ether");
    assert_eq!(tunnel.cookie_length, Some(0));
    assert_eq!(tunnel.circuit_id.as_deref(), Some("audit-l2tp-circuit"));
    assert_eq!(tunnel.mtu, Some(Mtu::Auto));
    assert_eq!(tunnel.running, Some(false));

    let proxy: Ipv6NdProxy = serde_json::from_value(json!({
        ".id": "*2", "address": "2001:db8:4090::99", "interface": "audit-loop",
        "disabled": "true", "comment": "audit-nd-proxy"
    }))
    .unwrap();
    assert_eq!(proxy.address.unwrap().to_string(), "2001:db8:4090::99");

    let socksify: Socksify = serde_json::from_value(json!({
        ".id": "*3", "name": "audit-socksify", "socks5-server": "192.0.2.99",
        "socks5-port": "1080", "port": "1080", "connection-timeout": "10s",
        "socks5-password": "not-for-logs", "dynamic": "false", "disabled": "true"
    }))
    .unwrap();
    assert_eq!(socksify.socks5_port, Some(1080));
    assert!(socksify.connection_timeout.is_some());
    let serialized = serde_json::to_string(&socksify).unwrap();
    assert!(!serialized.contains("not-for-logs"));
    assert!(!format!("{socksify:?}").contains("not-for-logs"));

    let mangle: MplsMangleRule = serde_json::from_value(json!({
        ".id": "*4", "chain": "forward", "set-exp": "3",
        "packets": "0", "disabled": "true", "comment": "audit-mpls-mangle"
    }))
    .unwrap();
    assert_eq!(mangle.chain, Some(MplsMangleChain::Forward));
    assert_eq!(mangle.set_exp, Some(3));
}

#[test]
fn malformed_proxy_address_and_port_reject_decoding() {
    assert!(serde_json::from_value::<Ipv6NdProxy>(json!({ "address": "not-an-ipv6-address" })).is_err());
    assert!(serde_json::from_value::<Socksify>(json!({ "socks5-port": "too-many" })).is_err());
    assert!(serde_json::from_value::<MplsMangleRule>(json!({ "chain": "prerouting" })).is_err());
}
