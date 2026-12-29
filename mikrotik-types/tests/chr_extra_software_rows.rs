// SPDX-License-Identifier: MIT OR Apache-2.0

//! Decode configured software rows returned by a disposable 7.24.5 CHR.

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::net::IpAddr;

use mikrotik_types::Row;
use mikrotik_types::api::ip::DnsForwarder;
use mikrotik_types::api::ip::KidControl;
use mikrotik_types::api::routing::RoutingFilterNumList;
use mikrotik_types::deserialize;

#[test]
fn configured_software_rows_decode_without_losing_their_typed_values() {
    let fixtures =
        serde_json::from_str::<BTreeMap<String, Vec<Row>>>(include_str!("fixtures/chr_extra_software_rows.json"))
            .unwrap();
    let covered = BTreeSet::from([
        "/ip/dns/forwarders/print",
        "/ip/kid-control/print",
        "/routing/filter/num-list/print",
    ]);
    assert_eq!(fixtures.keys().map(String::as_str).collect::<BTreeSet<_>>(), covered);

    let forwarder = deserialize::<DnsForwarder>(&fixtures["/ip/dns/forwarders/print"][0]).unwrap();
    assert_eq!(forwarder.dns_servers, vec!["192.0.2.53".parse::<IpAddr>().unwrap()]);
    assert_eq!(forwarder.disabled, Some(true));

    let kid = deserialize::<KidControl>(&fixtures["/ip/kid-control/print"][0]).unwrap();
    assert_eq!(kid.paused, Some(false));
    assert_eq!(kid.mon.as_deref(), Some("7h-21h"));

    let number = deserialize::<RoutingFilterNumList>(&fixtures["/routing/filter/num-list/print"][0]).unwrap();
    assert_eq!(number.range.as_deref(), Some("64512-64520"));
    assert_eq!(number.disabled, Some(true));
}

#[test]
fn configured_software_rows_reject_invalid_typed_scalars() {
    let invalid_dns = Row::from([("dns-servers".to_owned(), "invalid-ip".to_owned())]);
    assert!(deserialize::<DnsForwarder>(&invalid_dns).is_err());
    let invalid_kid = Row::from([("paused".to_owned(), "perhaps".to_owned())]);
    assert!(deserialize::<KidControl>(&invalid_kid).is_err());
    let invalid_number = Row::from([("disabled".to_owned(), "perhaps".to_owned())]);
    assert!(deserialize::<RoutingFilterNumList>(&invalid_number).is_err());
}
