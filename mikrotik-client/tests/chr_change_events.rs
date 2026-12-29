// SPDX-License-Identifier: MIT OR Apache-2.0

//! Listener changes and sparse removals through strict client decoding.

use core::slice;

use mikrotik_client::Client;
use mikrotik_client::Error;
use mikrotik_types::Row;
use mikrotik_types::api::events::RowChange;
use mikrotik_types::api::interface::Bridge;
use mikrotik_types::api::interface::Interface;

#[test]
fn interface_changes_and_sparse_removals_have_distinct_typed_states() {
    let rows = [
        Row::from([
            (".id".to_owned(), "*2".to_owned()),
            ("name".to_owned(), "audit-change".to_owned()),
            ("comment".to_owned(), "audit-created".to_owned()),
            ("type".to_owned(), "bridge".to_owned()),
            ("mtu".to_owned(), "auto".to_owned()),
            ("running".to_owned(), "true".to_owned()),
        ]),
        Row::from([
            (".id".to_owned(), "*2".to_owned()),
            ("name".to_owned(), "audit-change".to_owned()),
            ("comment".to_owned(), "audit-changed".to_owned()),
        ]),
        Row::from([
            (".id".to_owned(), "*2".to_owned()),
            (".dead".to_owned(), "true".to_owned()),
        ]),
    ];
    let events = Client::decode_change_rows::<Interface>("/interface/listen", &rows).unwrap();
    let [
        RowChange::Changed(created),
        RowChange::Changed(changed),
        RowChange::Removed(removed),
    ] = events.as_slice()
    else {
        panic!("expected create/change/remove events");
    };
    assert_eq!(created.comment.as_deref(), Some("audit-created"));
    assert_eq!(changed.comment.as_deref(), Some("audit-changed"));
    assert_eq!(created.id.as_ref(), Some(removed.id()));
}

#[test]
fn false_markers_keep_updates_and_errors_retain_original_indices() {
    let valid = Row::from([
        (".id".to_owned(), "*3".to_owned()),
        (".dead".to_owned(), "false".to_owned()),
        ("name".to_owned(), "audit-change".to_owned()),
    ]);
    assert!(matches!(
        Client::decode_change_rows::<Bridge>("/interface/bridge/listen", slice::from_ref(&valid)).unwrap()[0],
        RowChange::Changed(_)
    ));
    for invalid in [
        Row::from([(".dead".to_owned(), "true".to_owned())]),
        Row::from([
            (".id".to_owned(), "bad-id".to_owned()),
            (".dead".to_owned(), "true".to_owned()),
        ]),
        Row::from([
            (".id".to_owned(), "*3".to_owned()),
            (".dead".to_owned(), "invalid".to_owned()),
        ]),
        Row::from([(".id".to_owned(), "*3".to_owned()), (".dead".to_owned(), String::new())]),
        Row::from([
            (".id".to_owned(), "*3".to_owned()),
            (".dead".to_owned(), "true".to_owned()),
            ("password".to_owned(), "private-event-value".to_owned()),
        ]),
        Row::from([
            (".id".to_owned(), "*3".to_owned()),
            (".dead".to_owned(), "false".to_owned()),
            ("password".to_owned(), "private-event-value".to_owned()),
        ]),
    ] {
        let marker = invalid.get(".dead").cloned();
        let error =
            Client::decode_change_rows::<Bridge>("/interface/bridge/listen", &[valid.clone(), invalid]).unwrap_err();
        let Error::Decode(error) = error else {
            panic!("expected structured decoding error");
        };
        assert_eq!(error.row_index(), 1);
        assert_eq!(error.command(), "/interface/bridge/listen");
        assert_eq!(error.row().get(".dead"), marker.as_ref());
        assert!(!format!("{error:?}").contains("private-event-value"));
        assert!(!error.to_string().contains("private-event-value"));
    }
}
