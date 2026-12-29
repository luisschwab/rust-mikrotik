// SPDX-License-Identifier: MIT OR Apache-2.0

//! Actual populated v6 PPP routes and ignored SOCKS comments.

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::Row;
use mikrotik_types::api::ip::SocksAccess;
use mikrotik_types::api::service::PppSecret;
use serde::Deserialize;

#[derive(Deserialize)]
struct Capture {
    command: String,
    rows: Vec<Row>,
    completion: Row,
    traps: Vec<Row>,
}

#[test]
fn populated_secret_routes_decode_and_ignored_comments_preserve_rows() {
    let calls: Vec<Capture> =
        serde_json::from_str(include_str!("fixtures/chr-v6-secret-socks-contracts.json")).unwrap();
    let mut prints = Vec::new();
    let mut secrets = 0;
    let mut comments = 0;
    let mut getters = 0;
    for call in calls {
        assert!(call.traps.is_empty());
        if call.command == "/ip/socks/access/comment" {
            comments += 1;
            assert!(call.completion.is_empty());
        }
        if call.command == "/ip/socks/access/get" {
            getters += 1;
            assert_eq!(call.completion["ret"], "");
        }
        for row in call.rows {
            let mut ignored = Vec::new();
            if call.command == "/ppp/secret/print" {
                let typed: PppSecret = deserialize_with_ignored(&row, |field| ignored.push(field.to_owned())).unwrap();
                assert_eq!(typed.caller_id.as_deref(), Some("audit-caller"));
                assert_eq!(typed.routes.len(), 1);
                assert_eq!(typed.routes[0].metric(), 1);
                assert_eq!(typed.routes[0].destination().as_str(), "192.0.2.0/24");
                assert_eq!(typed.ipv6_routes[0].as_str(), "2001:db8::/64");
                assert!(!serde_json::to_string(&typed).unwrap().contains("audit-public-fixture"));
                secrets += 1;
            } else if call.command == "/ip/socks/access/print" {
                let typed: SocksAccess =
                    deserialize_with_ignored(&row, |field| ignored.push(field.to_owned())).unwrap();
                assert!(typed.comment.is_none());
                prints.push(typed);
            }
            assert!(ignored.is_empty(), "{ignored:?}");
        }
    }
    assert_eq!(secrets, 1);
    assert_eq!(comments, 2);
    assert_eq!(getters, 2);
    assert_eq!(prints.len(), 4);
    assert_eq!(prints[0], prints[1]);
    assert_eq!(prints[1], prints[2]);
    assert_eq!(prints[3].src_port.as_deref(), Some("8081"));
}
