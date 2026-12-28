// SPDX-License-Identifier: MIT OR Apache-2.0

//! Decode configured IPv6 firewall and pool rows from CHR fixtures.

use mikrotik_types::Row;
use mikrotik_types::api::ip::FirewallConnection;
use mikrotik_types::api::ip::Ipv6DhcpClient;
use mikrotik_types::api::ip::Ipv6DhcpClientOption;
use mikrotik_types::api::ip::Ipv6DhcpRelay;
use mikrotik_types::api::ip::Ipv6DhcpRelayOption;
use mikrotik_types::api::ip::Ipv6DhcpServer;
use mikrotik_types::api::ip::Ipv6DhcpServerBinding;
use mikrotik_types::api::ip::Ipv6DhcpServerOption;
use mikrotik_types::api::ip::Ipv6DhcpServerOptionSet;
use mikrotik_types::api::ip::Ipv6FirewallAddressListEntry;
use mikrotik_types::api::ip::Ipv6FirewallFilterRule;
use mikrotik_types::api::ip::Ipv6FirewallMangleRule;
use mikrotik_types::api::ip::Ipv6FirewallNatRule;
use mikrotik_types::api::ip::Ipv6FirewallRawRule;
use mikrotik_types::api::ip::Ipv6Pool;
use mikrotik_types::deserialize;
use mikrotik_types::primitives::DhcpDuid;
use mikrotik_types::primitives::SensitiveString;

fn row(fields: &[(&str, &str)]) -> Row {
    fields
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect()
}

#[test]
fn ipv6_firewall_rows_decode_state_and_counters() {
    let address = deserialize::<Ipv6FirewallAddressListEntry>(&row(&[
        (".id", "*1"),
        ("address", "2001:db8:4090::/64"),
        ("list", "audit-ipv6"),
        ("disabled", "true"),
        ("dynamic", "false"),
        ("comment", "audit-ipv6-list"),
    ]))
    .unwrap();
    assert_eq!(address.list.as_deref(), Some("audit-ipv6"));
    assert_eq!(address.disabled, Some(true));
    assert!(deserialize::<Ipv6FirewallAddressListEntry>(&row(&[("disabled", "maybe")])).is_err());

    let filter = deserialize::<Ipv6FirewallFilterRule>(&row(&[
        (".id", "*2"),
        ("chain", "input"),
        ("action", "accept"),
        ("src-address", "2001:db8:4090::/64"),
        ("bytes", "2048"),
        ("packets", "2"),
        ("disabled", "true"),
    ]))
    .unwrap();
    assert_eq!(filter.bytes, Some(2048));
    assert_eq!(filter.packets, Some(2));
    assert!(deserialize::<Ipv6FirewallFilterRule>(&row(&[("packets", "not-a-number")])).is_err());

    let reject = deserialize::<Ipv6FirewallFilterRule>(&row(&[
        ("action", "reject"),
        ("reject-with", "icmp-admin-prohibited"),
        ("protocol", "tcp"),
        ("dst-port", "443"),
        ("log", "true"),
        ("log-prefix", "audit"),
    ]))
    .unwrap();
    assert_eq!(reject.reject_with.as_deref(), Some("icmp-admin-prohibited"));
    assert_eq!(reject.log, Some(true));
    assert_eq!(reject.dst_port.as_deref(), Some("443"));
    assert!(deserialize::<Ipv6FirewallFilterRule>(&row(&[("log", "maybe")])).is_err());
}

#[test]
fn ipv6_pool_decodes_prefix_and_state() {
    let pool = deserialize::<Ipv6Pool>(&row(&[
        (".id", "*3"),
        ("name", "audit-ipv6-pool"),
        ("prefix", "2001:db8:4090:5::/64"),
        ("actual-prefix", "2001:db8:4090:5::/64"),
        ("prefix-length", "64"),
        ("dynamic", "false"),
        ("inactive", "false"),
    ]))
    .unwrap();
    assert_eq!(pool.name.as_deref(), Some("audit-ipv6-pool"));
    assert_eq!(pool.prefix_length, Some(64));
    assert!(deserialize::<Ipv6Pool>(&row(&[("prefix-length", "129x")])).is_err());

    // RouterOS 7.20.7 omits these fields, while 7.24.5 reports them.
    let older = deserialize::<Ipv6Pool>(&row(&[
        ("name", "audit-ipv6-pool"),
        ("prefix", "2001:db8:4090:5::/64"),
        ("prefix-length", "64"),
        ("dynamic", "false"),
    ]))
    .unwrap();
    assert_eq!(older.actual_prefix, None);
    assert_eq!(older.inactive, None);
}

#[test]
fn ipv6_firewall_mangle_nat_and_raw_rows_decode() {
    let mangle = deserialize::<Ipv6FirewallMangleRule>(&row(&[
        (".id", "*1"),
        ("action", "mark-connection"),
        ("chain", "prerouting"),
        ("src-address", "2001:db8:4090::/64"),
        ("new-connection-mark", "audit_v6"),
        ("passthrough", "true"),
        ("log", "false"),
        ("bytes", "0"),
        ("packets", "0"),
        ("disabled", "true"),
        ("comment", "audit-ipv6-mangle"),
    ]))
    .unwrap();
    assert_eq!(mangle.new_connection_mark.as_deref(), Some("audit_v6"));
    assert_eq!(mangle.passthrough, Some(true));
    assert_eq!(mangle.log, Some(false));
    assert!(deserialize::<Ipv6FirewallMangleRule>(&row(&[("passthrough", "maybe")])).is_err());
    let marked_packet = deserialize::<Ipv6FirewallMangleRule>(&row(&[
        ("action", "mark-packet"),
        ("new-packet-mark", "audit_v6_packet"),
        ("passthrough", "false"),
        ("protocol", "tcp"),
        ("dst-port", "80"),
    ]))
    .unwrap();
    assert_eq!(marked_packet.new_packet_mark.as_deref(), Some("audit_v6_packet"));
    assert_eq!(marked_packet.passthrough, Some(false));
    assert_eq!(marked_packet.dst_port.as_deref(), Some("80"));

    let nat = deserialize::<Ipv6FirewallNatRule>(&row(&[
        (".id", "*2"),
        ("action", "masquerade"),
        ("chain", "srcnat"),
        ("src-address", "2001:db8:4090::/64"),
        ("bytes", "0"),
        ("packets", "0"),
        ("disabled", "true"),
        ("comment", "audit-ipv6-nat"),
    ]))
    .unwrap();
    assert_eq!(nat.action.as_deref(), Some("masquerade"));
    assert_eq!(nat.disabled, Some(true));
    assert!(deserialize::<Ipv6FirewallNatRule>(&row(&[("bytes", "not-a-counter")])).is_err());
    let dst_nat = deserialize::<Ipv6FirewallNatRule>(&row(&[
        ("action", "dst-nat"),
        ("dst-address", "2001:db8:4091::1"),
        ("to-address", "2001:db8:4091::10"),
        ("protocol", "tcp"),
        ("dst-port", "8080"),
        ("to-ports", "80"),
    ]))
    .unwrap();
    assert_eq!(dst_nat.to_address.as_deref(), Some("2001:db8:4091::10"));
    assert_eq!(dst_nat.to_ports.as_deref(), Some("80"));

    let raw = deserialize::<Ipv6FirewallRawRule>(&row(&[
        (".id", "*3"),
        ("action", "drop"),
        ("chain", "prerouting"),
        ("src-address", "2001:db8:4090::/64"),
        ("protocol", "tcp"),
        ("dst-port", "443"),
        ("bytes", "0"),
        ("packets", "0"),
        ("disabled", "true"),
        ("comment", "audit-ipv6-raw-secondary"),
    ]))
    .unwrap();
    assert_eq!(raw.action.as_deref(), Some("drop"));
    assert_eq!(raw.packets, Some(0));
    assert_eq!(raw.dst_port.as_deref(), Some("443"));
    assert!(deserialize::<Ipv6FirewallRawRule>(&row(&[("disabled", "maybe")])).is_err());
}

#[test]
fn ipv6_firewall_connection_reuses_the_ip_connection_wire_model() {
    let connection = deserialize::<FirewallConnection>(&row(&[
        (".id", "*1"),
        ("protocol", "udp"),
        ("src-address", "fe80::1"),
        ("dst-address", "ff02::1"),
        ("src-port", "546"),
        ("dst-port", "547"),
        ("orig-bytes", "72"),
        ("orig-packets", "1"),
        ("assured", "false"),
        ("confirmed", "true"),
    ]))
    .unwrap();
    assert_eq!(connection.src_address.unwrap().as_str(), "fe80::1");
    assert_eq!(connection.orig_bytes, Some(72));
    assert!(deserialize::<FirewallConnection>(&row(&[("src-port", "invalid")])).is_err());
}

#[test]
fn disabled_ipv6_dhcp_client_decodes_lease_state_and_options() {
    let client = deserialize::<Ipv6DhcpClient>(&row(&[
        (".id", "*1"),
        ("interface", "audit-dhcp6-bridge"),
        ("request", "prefix"),
        ("pool-name", "audit-dhcp6-pool"),
        ("pool-prefix-length", "64"),
        ("disabled", "true"),
        ("invalid", "false"),
        ("status", "stopped"),
        ("use-peer-dns", "true"),
        ("custom-duid", "0x00030001020000004090"),
        ("custom-iana-id", "4090"),
        ("custom-iapd-id", "4091"),
        ("default-route-distance", "9"),
        ("dhcp-options", "audit-dhcp6-client-opt"),
        ("prefix-address-lists", "audit-ipv6"),
        ("rapid-commit", "true"),
        ("script", ":put secret-dhcp6-fixture"),
        ("use-interface-duid", "false"),
        ("comment", "audit-dhcp6-client"),
    ]))
    .unwrap();
    assert_eq!(client.interface.as_deref(), Some("audit-dhcp6-bridge"));
    assert_eq!(client.pool_prefix_length, Some(64));
    assert_eq!(client.disabled, Some(true));
    assert_eq!(
        client.custom_duid.as_ref().map(DhcpDuid::as_str),
        Some("0x00030001020000004090")
    );
    assert_eq!(client.custom_iana_id, Some(4090));
    assert_eq!(client.custom_iapd_id, Some(4091));
    assert_eq!(client.default_route_distance, Some(9));
    assert_eq!(client.dhcp_options.as_deref(), Some("audit-dhcp6-client-opt"));
    assert_eq!(client.prefix_address_lists.as_deref(), Some("audit-ipv6"));
    assert_eq!(client.rapid_commit, Some(true));
    assert_eq!(client.use_interface_duid, Some(false));
    assert_eq!(
        client.script.as_ref().map(SensitiveString::expose_secret),
        Some(":put secret-dhcp6-fixture")
    );
    assert!(!format!("{client:?}").contains("secret-dhcp6-fixture"));
    assert!(!serde_json::to_string(&client).unwrap().contains("secret-dhcp6-fixture"));
    assert!(deserialize::<Ipv6DhcpClient>(&row(&[("pool-prefix-length", "invalid")])).is_err());
    assert!(deserialize::<Ipv6DhcpClient>(&row(&[("disabled", "invalid")])).is_err());
    assert!(deserialize::<Ipv6DhcpClient>(&row(&[("rapid-commit", "invalid")])).is_err());
    assert!(deserialize::<Ipv6DhcpClient>(&row(&[("custom-iapd-id", "invalid")])).is_err());
}

#[test]
fn ipv6_dhcp_server_and_relay_decode_configured_state() {
    let server = deserialize::<Ipv6DhcpServer>(&row(&[
        (".id", "*1"),
        ("name", "audit-dhcp6-server"),
        ("interface", "audit-bridge"),
        ("prefix-pool", "audit-dhcp6-pool"),
        ("preference", "42"),
        ("route-distance", "1"),
        ("disabled", "true"),
        ("dynamic", "false"),
        ("ignore-ia-na-bindings", "false"),
    ]))
    .unwrap();
    assert_eq!(server.preference, Some(42));
    assert_eq!(server.route_distance, Some(1));
    assert_eq!(server.disabled, Some(true));
    assert!(deserialize::<Ipv6DhcpServer>(&row(&[("preference", "invalid")])).is_err());

    let relay = deserialize::<Ipv6DhcpRelay>(&row(&[
        (".id", "*1"),
        ("name", "audit-dhcp6-relay"),
        ("interface", "audit-bridge"),
        ("dhcp-server", "2001:db8:4094::1"),
        ("disabled", "true"),
        ("invalid", "false"),
        ("store-relayed-bindings", "false"),
    ]))
    .unwrap();
    assert_eq!(relay.dhcp_server.as_deref(), Some("2001:db8:4094::1"));
    assert_eq!(relay.store_relayed_bindings, Some(false));
    assert!(deserialize::<Ipv6DhcpRelay>(&row(&[("disabled", "invalid")])).is_err());
}

#[test]
fn ipv6_dhcp_server_binding_decodes_static_identity_and_state() {
    let binding = deserialize::<Ipv6DhcpServerBinding>(&row(&[
        (".id", "*1"),
        ("server", "audit-dhcp6-server"),
        ("duid", "0x00030001020304050607"),
        ("iaid", "1"),
        ("address", "2001:db8:4094::10/128"),
        ("disabled", "true"),
        ("dynamic", "false"),
        ("radius", "false"),
        ("comment", "audit-dhcp6-binding"),
    ]))
    .unwrap();
    assert_eq!(binding.server.as_deref(), Some("audit-dhcp6-server"));
    assert!(binding.address.is_some_and(|address| address.is_host()));
    assert_eq!(binding.iaid, Some(1));
    assert_eq!(binding.dynamic, Some(false));
    assert!(deserialize::<Ipv6DhcpServerBinding>(&row(&[("iaid", "invalid")])).is_err());
    assert!(deserialize::<Ipv6DhcpServerBinding>(&row(&[("address", "2001:db8::1")])).is_err());
}

#[test]
fn ipv6_dhcp_options_decode_codes_values_and_sets() {
    let fields = row(&[
        (".id", "*1"),
        ("name", "audit-dhcp6-option"),
        ("code", "65000"),
        ("value", "0x01020304"),
        ("raw-value", "0x01020304"),
        ("comment", "audit-dhcp6-option"),
    ]);
    let client = deserialize::<Ipv6DhcpClientOption>(&fields).unwrap();
    let server = deserialize::<Ipv6DhcpServerOption>(&fields).unwrap();
    assert_eq!(client.code, Some(65000));
    assert_eq!(server.code, Some(65000));
    assert!(deserialize::<Ipv6DhcpClientOption>(&row(&[("code", "invalid")])).is_err());
    assert!(deserialize::<Ipv6DhcpServerOption>(&row(&[("code", "65536")])).is_err());

    let set = deserialize::<Ipv6DhcpServerOptionSet>(&row(&[
        (".id", "*2"),
        ("name", "audit-dhcp6-server-opt-set"),
        ("options", "audit-dhcp6-option"),
    ]))
    .unwrap();
    assert_eq!(set.options.as_deref(), Some("audit-dhcp6-option"));
    assert_eq!(set.comment, None);
    let newer_set = deserialize::<Ipv6DhcpServerOptionSet>(&row(&[("comment", "newer RouterOS release")])).unwrap();
    assert_eq!(newer_set.comment.as_deref(), Some("newer RouterOS release"));

    let relay = deserialize::<Ipv6DhcpRelayOption>(&row(&[
        (".id", "*3"),
        ("name", "audit-dhcp6-relay-opt"),
        ("code", "65002"),
        ("only-if-mac-available", "false"),
        ("value", "0x090a0b0c"),
        ("comment", "audit-dhcp6-relay-opt"),
    ]))
    .unwrap();
    assert_eq!(relay.code, Some(65002));
    assert_eq!(relay.only_if_mac_available, Some(false));
    assert_eq!(relay.comment.as_deref(), Some("audit-dhcp6-relay-opt"));
    assert!(deserialize::<Ipv6DhcpRelayOption>(&row(&[("only-if-mac-available", "invalid")])).is_err());
}
