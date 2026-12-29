// SPDX-License-Identifier: MIT OR Apache-2.0

//! Exercise the full menu lifecycle against finite local API transcripts.

use super::*;
use crate::schema_audit::inventory::CommandExercise;
use crate::schema_audit::test_router::Exchange;
use crate::schema_audit::test_router::Router;

const PRINT: &str = "/interface/list/print";
const ADD: &str = "/interface/list/add";
const REMOVE: &str = "/interface/list/remove";
const FIRST: &[&str] = &["!re", "=.id=*A", "=name=audit-batch-interface-list-0"];
const SECOND: &[&str] = &["!re", "=.id=*B", "=name=audit-batch-interface-list-1"];

async fn probe(family: MenuFamily, script: Vec<Exchange>, operations: &[&str]) -> (FamilyResult, Vec<Vec<String>>) {
    let router = Router::start(script).await;
    let result = Box::pin(run(
        &router.client().await,
        "6.49.22",
        family,
        &operations.iter().map(ToString::to_string).collect(),
        &FamilyMetadata::default(),
    ))
    .await;
    let requests = router.requests().await;
    assert_eq!(result.statistics.api_calls, requests.len());
    (result, requests)
}

fn entry<'a>(result: &'a FamilyResult, command: &str) -> &'a CommandCoverage {
    result.commands.iter().find(|e| e.command == command).unwrap()
}

#[tokio::test]
async fn clearing_requires_restoration_and_cleanup_runs_even_after_mismatch() {
    for restored in [true, false] {
        let changed = ["!re", "=.id=*A", "=comment=audit-batch-before-unset"];
        let (result, requests) = probe(
            MenuFamily::InterfaceList,
            vec![
                Exchange::reply(PRINT, &[]),
                Exchange::returning(ADD, "*A"),
                Exchange::reply(PRINT, &[FIRST]),
                Exchange::returning(ADD, "*B"),
                Exchange::reply(PRINT, &[FIRST, SECOND]),
                Exchange::reply("/interface/list/unset", &[]),
                Exchange::reply(PRINT, &[FIRST, SECOND]),
                Exchange::reply("/interface/list/set", &[]),
                Exchange::reply(PRINT, &[&changed, SECOND]),
                Exchange::reply("/interface/list/unset", &[]),
                Exchange::reply(PRINT, &[if restored { FIRST } else { &changed }, SECOND]),
                Exchange::reply(REMOVE, &[]),
                Exchange::reply(REMOVE, &[]),
                Exchange::reply(PRINT, &[]),
            ],
            &["unset"],
        )
        .await;
        assert_eq!(requests[5], requests[9]);
        assert!(requests[5].contains(&"=value-name=comment".into()));
        assert_eq!(requests[11], [REMOVE, "=numbers=*A"]);
        assert_eq!(requests[12], [REMOVE, "=numbers=*B"]);
        assert_eq!(result.statistics.failed_commands, usize::from(!restored));
        assert!(matches!(
            entry(&result, REMOVE).exercise,
            CommandExercise::ProbedMutation { assertions: 2 }
        ));
        let unset = &entry(&result, "/interface/list/unset").exercise;
        if restored {
            assert!(matches!(unset, CommandExercise::ProbedMutation { .. }));
        } else {
            assert!(matches!(unset,CommandExercise::Failed(e) if e.kind==CommandFailureKind::ValueMismatch));
        }
    }
}

#[tokio::test]
async fn ownership_collisions_never_authorize_removal() {
    for returned in ["*C", "invalid"] {
        let (result, requests) = probe(
            MenuFamily::InterfaceList,
            vec![
                Exchange::reply(PRINT, &[&["!re", "=.id=*C", "=name=existing"]]),
                Exchange::returning(ADD, returned),
            ],
            &["set"],
        )
        .await;
        assert_eq!(requests.len(), 2);
        assert_eq!(result.statistics.api_calls, 2);
        assert!(
            matches!(&entry(&result,ADD).exercise,CommandExercise::Failed(e) if e.kind==CommandFailureKind::ValueMismatch)
        );
    }
    let (result, _) = probe(
        MenuFamily::InterfaceList,
        vec![Exchange::reply(PRINT, &[FIRST])],
        &["add"],
    )
    .await;
    assert_eq!(result.statistics.api_calls, 1);
    assert!(result.report.target_failures[0].message.contains("ownership marker"));
}

#[tokio::test]
async fn parent_is_checked_before_child_creation_and_cleanup_failure_is_separate() {
    let parent = "/ip/kid-control/print";
    let wrong = [
        "!re",
        "=.id=*9",
        "=name=audit-batch-kid-device-parent",
        "=disabled=false",
    ];
    let (result, requests) = probe(
        MenuFamily::KidControlDevice,
        vec![
            Exchange::reply("/ip/kid-control/device/print", &[]),
            Exchange::reply(parent, &[]),
            Exchange::returning("/ip/kid-control/add", "*9"),
            Exchange::reply(parent, &[&wrong]),
            Exchange::reply("/ip/kid-control/remove", &[]),
            Exchange::reply(parent, &[&wrong]),
        ],
        &["add"],
    )
    .await;
    assert_eq!(requests[4], ["/ip/kid-control/remove", "=numbers=*9"]);
    assert_eq!(result.statistics.failed_commands, 2);
    for command in ["/ip/kid-control/add", "/ip/kid-control/remove"] {
        assert!(matches!(entry(&result, command).exercise, CommandExercise::Failed(_)));
    }
}

#[tokio::test]
async fn rejected_batch_retries_each_field_and_credits_only_verified_fields() {
    let set = "/interface/list/set";
    let rejection: &[&[&str]] = &[&["!trap", "=message=unknown parameter"]];
    let router = Router::start(vec![
        Exchange::reply(set, rejection),
        Exchange::reply(set, &[]),
        Exchange::reply(PRINT, &[&["!re", "=.id=*1", "=name=renamed"]]),
        Exchange::reply(set, rejection),
    ])
    .await;
    let client = router.client().await;
    let mut context = Context {
        client: &client,
        model: TypedRowModel::new::<InterfaceList>(),
        version: "7.24.5",
        family: MenuFamily::InterfaceList,
        report: SchemaAuditReport::default(),
        commands: BTreeMap::new(),
        failed_commands: BTreeSet::new(),
        calls: 0,
        metadata: &FamilyMetadata::default(),
        dependencies: vec![],
    };
    let failure = operations::change(
        &mut context,
        "*1",
        &[("name", "renamed".into()), ("comment", "new".into())],
    )
    .await
    .unwrap_err();
    assert_eq!(failure.kind, CommandFailureKind::Trap);
    let evidence = &context.commands[set];
    assert_eq!(
        evidence.verified_arguments,
        BTreeSet::from(["name".into(), "numbers".into()])
    );
    assert_eq!(evidence.argument_failures[0].argument, "comment");
    let requests = router.requests().await;
    assert_eq!(requests[1], [set, "=numbers=*1", "=name=renamed"]);
    assert_eq!(requests[3], [set, "=numbers=*1", "=comment=new"]);
}
