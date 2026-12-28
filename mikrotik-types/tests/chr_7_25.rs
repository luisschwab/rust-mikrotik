// SPDX-License-Identifier: MIT OR Apache-2.0

//! Field shapes observed on `RouterOS` 7.25 CHR guests.

use mikrotik_types::Row;
use mikrotik_types::api::interface::BridgePort;
use mikrotik_types::api::interface::EoipInterface;
use mikrotik_types::api::interface::EthernetInterface;
use mikrotik_types::api::interface::MacvlanInterface;
use mikrotik_types::api::interface::VlanInterface;
use mikrotik_types::api::interface::VxlanInterface;
use mikrotik_types::api::ip::IpTftpSettings;
use mikrotik_types::api::ip::Ipv6Address;
use mikrotik_types::api::ip::Ipv6DhcpClientOption;
use mikrotik_types::api::ip::Ipv6DhcpServer;
use mikrotik_types::api::ip::Ssh;
use mikrotik_types::api::routing::IgmpProxy;
use mikrotik_types::api::snmp::SnmpCommunity;
use mikrotik_types::api::system::ResourceHardware;
use mikrotik_types::deserialize;
use mikrotik_types::primitives::system::RouterOsDuration;

/// Build a projection of an observed API row.
fn row(fields: &[(&str, &str)]) -> Row {
    fields
        .iter()
        .map(|(key, value)| ((*key).into(), (*value).into()))
        .collect()
}

#[test]
fn arp_flags_are_distinct_from_missing_fields() {
    let arp = row(&[("arp-accept", "false")]);
    assert_eq!(deserialize::<EthernetInterface>(&arp).unwrap().arp_accept, Some(false));
    assert_eq!(deserialize::<MacvlanInterface>(&arp).unwrap().arp_accept, Some(false));
    assert_eq!(deserialize::<EoipInterface>(&arp).unwrap().arp_accept, Some(false));
    assert_eq!(deserialize::<VlanInterface>(&arp).unwrap().arp_accept, Some(false));
    assert_eq!(deserialize::<VxlanInterface>(&arp).unwrap().arp_accept, Some(false));
    let bridge = deserialize::<BridgePort>(&row(&[("trusted-arp", "false")])).unwrap();
    assert_eq!(bridge.trusted_arp, Some(false));
    assert_eq!(deserialize::<EthernetInterface>(&Row::new()).unwrap().arp_accept, None);
}

#[test]
fn ipv6_lifetimes_keep_wire_spelling_and_finite_values() {
    let address = deserialize::<Ipv6Address>(&row(&[("preferred", "forever"), ("valid", "1h")])).unwrap();
    assert_eq!(address.preferred, Some(RouterOsDuration::Forever));
    assert_eq!(address.preferred.unwrap().to_string(), "forever");
    assert_eq!(address.valid, Some("1h".parse().unwrap()));
    assert!(deserialize::<Ipv6Address>(&row(&[("valid", "invalid")])).is_err());
    let client = deserialize::<Ipv6DhcpClientOption>(&row(&[("default", "true")])).unwrap();
    assert_eq!(client.default, Some(true));
    let server = deserialize::<Ipv6DhcpServer>(&row(&[("add-dns-entries-suffix", "lan")])).unwrap();
    assert_eq!(server.add_dns_entries_suffix.as_deref(), Some("lan"));
}

#[test]
fn service_and_hardware_fields_decode() {
    let ssh = deserialize::<Ssh>(&row(&[
        ("host-key-fingerprint", "SHA256:example"),
        ("known-hosts-trusted-subnets", ""),
        ("known-hosts-validation", "true"),
    ]))
    .unwrap();
    assert_eq!(ssh.host_key_fingerprint.as_deref(), Some("SHA256:example"));
    assert!(ssh.known_hosts_trusted_subnets.is_empty());
    assert_eq!(ssh.known_hosts_validation, Some(true));
    let proxy = deserialize::<IgmpProxy>(&row(&[("last-member-query-interval", "1s"), ("robustness", "2")])).unwrap();
    assert_eq!(proxy.last_member_query_interval, Some("1s".parse().unwrap()));
    assert_eq!(proxy.robustness, Some(2));
    let snmp = deserialize::<SnmpCommunity>(&row(&[("denied-oids", "")])).unwrap();
    assert!(snmp.denied_oids.is_empty());
    let hardware = deserialize::<ResourceHardware>(&row(&[("device-name", "0000:00:00.0")])).unwrap();
    assert_eq!(hardware.device_name.as_deref(), Some("0000:00:00.0"));
    let tftp = deserialize::<IpTftpSettings>(&row(&[("vrf", "main")])).unwrap();
    assert_eq!(tftp.vrf.unwrap().as_str(), "main");
}
