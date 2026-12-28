// SPDX-License-Identifier: MIT OR Apache-2.0

//! Established BGP session replies captured across owned virtual peers.

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::Row;
use mikrotik_types::api::routing::BgpPeer;
use mikrotik_types::api::routing::BgpSession;
use mikrotik_types::api::routing::RoutingRoute;
use mikrotik_types::primitives::BgpAddressFamily;
use mikrotik_types::primitives::BgpOrigin;
use mikrotik_types::primitives::BgpSessionName;
use mikrotik_types::primitives::FirewallAddressListName;
use serde::Deserialize;
use serde::de::DeserializeOwned;

#[derive(Deserialize)]
struct Capture {
    router_os_version: String,
    side: String,
    command: String,
    rows: Vec<Row>,
}
fn strict<T: DeserializeOwned>(row: &Row) -> T {
    let mut ignored = Vec::new();
    let typed = deserialize_with_ignored(row, |field| ignored.push(field.to_owned())).unwrap();
    assert!(ignored.is_empty(), "unmodeled BGP fields: {ignored:?}");
    typed
}
#[test]
fn established_sessions_decode_negotiated_parameters_and_v7_origination_list() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-bgp-peers.json")).unwrap();
    assert_eq!(captures.len(), 4);
    for capture in captures {
        assert!(matches!(capture.side.as_str(), "client" | "server"));
        assert_eq!(capture.rows.len(), 1);
        if capture.router_os_version == "6.49.22" {
            assert_eq!(capture.command, "/routing/bgp/peer/print");
            let peer: BgpPeer = strict(&capture.rows[0]);
            assert_eq!(peer.established, Some(true));
            assert_eq!(peer.prefix_count, Some(1));
            assert_eq!(peer.address_families, [BgpAddressFamily::Ipv4]);
            assert_eq!(peer.as4_capability, Some(true));
            assert_eq!(peer.refresh_capability, Some(true));
            assert!(peer.used_hold_time.is_some());
            assert!(peer.remote_id.is_some());
        } else {
            assert_eq!(capture.router_os_version, "7.24.5");
            assert_eq!(capture.command, "/routing/bgp/session/print");
            let session: BgpSession = strict(&capture.rows[0]);
            assert_eq!(session.established, Some(true));
            assert_eq!(session.local_afi, [BgpAddressFamily::Ipv4]);
            assert_eq!(session.remote_afi, [BgpAddressFamily::Ipv4]);
            assert_eq!(
                session.output_network.as_ref().map(FirewallAddressListName::as_str),
                Some("audit-bgp-originate")
            );
            assert!(session.local_capabilities.iter().any(|capability| capability == "as4"));
            assert!(session.remote_capabilities.iter().any(|capability| capability == "as4"));
            assert!(session.last_started.is_some());
            assert_eq!(
                serde_json::from_value::<BgpSession>(serde_json::to_value(&session).unwrap()).unwrap(),
                session
            );
        }
    }
}
#[test]
fn origination_list_names_preserve_spelling_and_reject_empty_names() {
    for name in ["audit-bgp-originate", "Mixed Case", " "] {
        let typed: FirewallAddressListName = name.parse().unwrap();
        assert_eq!(typed.as_str(), name);
        assert_eq!(
            serde_json::from_str::<FirewallAddressListName>(&serde_json::to_string(&typed).unwrap()).unwrap(),
            typed
        );
    }
    assert!("".parse::<FirewallAddressListName>().is_err());
    assert!(serde_json::from_str::<FirewallAddressListName>("\"\"").is_err());
}

#[test]
fn learned_and_synthesized_bgp_routes_consume_the_original_failure_fields() {
    let rows: Vec<Row> = serde_json::from_str(include_str!("fixtures/chr-bgp-route-failures.json")).unwrap();
    assert_eq!(rows.len(), 2);
    for raw in rows {
        let route: RoutingRoute = strict(&raw);
        if route.bgp_net == Some(true) {
            assert!(route.belongs_to.as_deref().unwrap().starts_with("bgp-output-"));
            assert_eq!(route.distance, Some(255));
        } else {
            assert_eq!(route.bgp, Some(true));
            assert_eq!(route.active, Some(true));
            assert_eq!(route.bgp_origin, Some(BgpOrigin::Igp));
            assert_eq!(route.bgp_as_path.as_deref(), Some("65001"));
            assert_eq!(
                route.bgp_session.as_ref().map(BgpSessionName::as_str),
                Some("audit-live-peer-1")
            );
        }
        assert_eq!(
            serde_json::from_value::<RoutingRoute>(serde_json::to_value(&route).unwrap()).unwrap(),
            route
        );
    }
    for wire in ["igp", "egp", "incomplete", "future-origin"] {
        let origin: BgpOrigin = wire.parse().unwrap();
        assert_eq!(origin.to_string(), wire);
        assert_eq!(
            serde_json::from_str::<BgpOrigin>(&serde_json::to_string(&origin).unwrap()).unwrap(),
            origin
        );
    }
    assert!("".parse::<BgpSessionName>().is_err());
}

#[test]
fn stopped_sessions_keep_timestamps_and_allow_absent_protocol_counters() {
    let rows: Vec<Row> = serde_json::from_str(include_str!("fixtures/chr-bgp-stopped.json")).unwrap();
    assert_eq!(rows.len(), 1);
    let session: BgpSession = strict(&rows[0]);
    assert!(session.last_started.is_some());
    assert!(session.last_stopped.is_some());
    assert!(session.established.is_none());
    assert!(session.local_messages.is_none());
    assert!(session.remote_messages.is_none());
    let mut malformed = rows[0].clone();
    malformed.insert("last-stopped".to_owned(), "not-a-timestamp".to_owned());
    assert!(mikrotik_types::deserialize::<BgpSession>(&malformed).is_err());
}

#[test]
fn retained_advertisement_sessions_decode_the_original_unknown_field() {
    let rows: Vec<Row> = serde_json::from_str(include_str!("fixtures/chr-bgp-saved-attributes.json")).unwrap();
    assert_eq!(rows.len(), 2);
    for raw in rows {
        let session: BgpSession = strict(&raw);
        assert_eq!(session.output_keep_sent_attributes, Some(true));
        assert_eq!(session.established, Some(true));
        assert_eq!(session.local_afi, [BgpAddressFamily::Ipv4]);
        assert_eq!(session.remote_afi, [BgpAddressFamily::Ipv4]);
        assert_eq!(
            serde_json::from_value::<BgpSession>(serde_json::to_value(&session).unwrap()).unwrap(),
            session
        );
        let mut malformed = raw;
        malformed.insert("output.keep-sent-attributes".to_owned(), "sometimes".to_owned());
        assert!(mikrotik_types::deserialize::<BgpSession>(&malformed).is_err());
    }
}
