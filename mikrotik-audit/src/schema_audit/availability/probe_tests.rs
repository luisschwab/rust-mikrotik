// SPDX-License-Identifier: MIT OR Apache-2.0

//! Check the evidence boundary between missing, empty, and untyped endpoints.

use std::collections::BTreeSet;

use super::*;
use crate::schema_audit::inventory::CommandOrigin;
use crate::schema_audit::inventory::LocalPropertyGrammar;
use crate::schema_audit::inventory::empty_coverage;
use crate::schema_audit::test_router::Exchange;
use crate::schema_audit::test_router::Router;

const PRINT: &str = "/ip/pool/print";
const GET: &str = "/ip/pool/get";
const INVALID: &[&[&str]] = &[&["!trap", "=message=input does not match any value of value-name"]];

#[tokio::test]
async fn empty_read_needs_a_rejected_control_visible_property_and_fresh_empty_print() {
    let inspect = "/console/inspect";
    let router = Router::start(vec![
        Exchange::reply(PRINT, &[]),
        Exchange::reply(inspect, &[]),
        Exchange::reply(
            inspect,
            &[
                &[
                    "!re",
                    "=type=completion",
                    "=style=none",
                    "=show=true",
                    "=offset=0",
                    "=preference=0",
                    "=completion=name",
                ],
                &[
                    "!re",
                    "=type=completion",
                    "=style=none",
                    "=show=false",
                    "=offset=0",
                    "=preference=0",
                    "=completion=hidden",
                ],
            ],
        ),
        Exchange::reply(GET, INVALID),
        Exchange::returning(GET, ""),
        Exchange::reply(PRINT, &[]),
    ])
    .await;
    let mut entry = empty_coverage(GET.into(), CommandOrigin::Candidate);
    let mut calls = 0;
    let outcome = empty_get::probe(
        &router.client().await,
        "7.24.5",
        &mut entry,
        &mut SchemaAuditReport::default(),
        &mut calls,
        None,
    )
    .await;
    assert_eq!(outcome, ProbeOutcome::Completed);
    assert!(matches!(entry.exercise, CommandExercise::Read { rows: 0 }));
    assert_eq!(entry.readable_properties, BTreeSet::from(["name".into()]));
    assert!(entry.verified_properties.is_empty());
    assert_eq!(calls, 6);
    let requests = router.requests().await;
    assert!(requests[1].contains(&"=path=ip,pool,get,value-name".into()));
    assert!(requests[3].contains(&"=value-name=__audit_absent_property__".into()));
    assert!(requests[4].contains(&"=value-name=name".into()));
}

#[tokio::test]
async fn invalid_empty_getter_evidence_never_earns_credit_or_leaks_a_value() {
    let grammar = LocalPropertyGrammar::Fields(BTreeSet::from(["name".into()]));
    let broken = LocalPropertyGrammar::Failed("truncated".into());
    for (metadata, tail) in [
        (None, vec![]),
        (Some(&broken), vec![]),
        (Some(&grammar), vec![Exchange::reply(GET, &[])]),
        (
            Some(&grammar),
            vec![Exchange::reply(GET, INVALID), Exchange::returning(GET, "private-value")],
        ),
        (
            Some(&grammar),
            vec![
                Exchange::reply(GET, INVALID),
                Exchange::reply(GET, &[]),
                Exchange::reply(PRINT, &[&["!re", "=name=private-value"]]),
            ],
        ),
    ] {
        let mut script = vec![Exchange::reply(PRINT, &[])];
        script.extend(tail);
        let router = Router::start(script).await;
        let mut entry = empty_coverage(GET.into(), CommandOrigin::Candidate);
        let mut calls = 0;
        let outcome = empty_get::probe(
            &router.client().await,
            "6.49.22",
            &mut entry,
            &mut SchemaAuditReport::default(),
            &mut calls,
            metadata,
        )
        .await;
        assert_eq!(outcome, ProbeOutcome::InvalidResult);
        assert!(matches!(&entry.exercise,CommandExercise::Failed(e) if e.command==GET));
        assert_eq!(entry.assertions, 0);
        assert!(!serde_json::to_string(&entry).unwrap().contains("private-value"));
        assert_eq!(router.requests().await.len(), calls);
    }
}

#[tokio::test]
async fn populated_print_and_missing_item_remain_fixture_work() {
    let monitor = "/interface/monitor";
    let router = Router::start(vec![
        Exchange::reply(PRINT, &[&["!re", "=name=private-value"]]),
        Exchange::reply(monitor, &[&["!trap", "=message=no such item"]]),
        Exchange::reply(GET, &[&["!trap", "=message=no such command"]]),
    ])
    .await;
    let client = router.client().await;
    let mut entry = empty_coverage(PRINT.into(), CommandOrigin::Candidate);
    assert_eq!(
        probe(&client, &mut entry, ProbeKind::Print).await,
        ProbeOutcome::Completed
    );
    assert_eq!(entry.observed_fields, BTreeSet::from(["name".into()]));
    assert!(matches!(entry.exercise, CommandExercise::NeedsFixture(_)));
    let mut item = empty_coverage(monitor.into(), CommandOrigin::Candidate);
    item.arguments.insert("numbers".into());
    probe(&client, &mut item, ProbeKind::MissingCommand).await;
    assert!(matches!(item.exercise, CommandExercise::NeedsFixture(_)));
    let mut get = empty_coverage(GET.into(), CommandOrigin::Candidate);
    probe(&client, &mut get, ProbeKind::MissingCommand).await;
    assert!(matches!(get.exercise, CommandExercise::Unavailable(_)));
    let requests = router.requests().await;
    assert!(requests[1].contains(&format!("=numbers={ABSENT_ID}")));
    assert!(requests[1].contains(&"=once=".into()));
    assert!(requests[2].contains(&format!("=number={ABSENT_ID}")));
}
