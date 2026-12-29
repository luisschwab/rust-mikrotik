// SPDX-License-Identifier: MIT OR Apache-2.0

//! Native protocol regressions for responses arriving after an initial failed assertion.

use std::collections::BTreeMap;

use mikrotik_common::row::Row;

use super::ResponseExpectation;
use crate::test_router::Exchange;
use crate::test_router::Router;

async fn poll_reply(extra: &str) -> crate::Result<Vec<crate::BootstrapResponseAudit>> {
    let router = Router::start(vec![Exchange::reply(
        "/disk/print",
        &[&["!re", "=.id=*1", "=mounted=true", extra]],
    )])
    .await;
    let client = router.client().await;
    let expectation = ResponseExpectation {
        select: BTreeMap::new(),
        count: 1,
        at_least: false,
        within_seconds: 2,
        fields: vec![".id".into()],
        absent_fields: Vec::new(),
        values: BTreeMap::from([("mounted".into(), "true".into())]),
        different_values: BTreeMap::new(),
        positive_fields: Vec::new(),
    };
    let result = expectation
        .check_eventually(
            &client,
            "owned",
            "/disk/print",
            &[],
            vec![Row::from([("mounted".into(), "false".into())])],
        )
        .await;
    assert_eq!(router.requests().await.len(), 1);
    result
}

#[tokio::test]
async fn later_poll_retains_new_native_fields_after_strict_decoding() {
    let audits = poll_reply("=free=1234").await.unwrap();
    assert_eq!(audits.len(), 1);
    assert_eq!(audits[0].command(), "/disk/print");
    assert!(audits[0].observed_fields().contains("free"));
    assert!(!format!("{audits:?}").contains("1234"));
}

#[tokio::test]
async fn successful_state_assertion_cannot_hide_unknown_fields_on_a_later_poll() {
    assert!(poll_reply("=future-unmodeled-field=private-marker").await.is_err());
}
