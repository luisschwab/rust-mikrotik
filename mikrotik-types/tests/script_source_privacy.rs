// SPDX-License-Identifier: MIT OR Apache-2.0

//! Program text can embed credentials even when its surrounding metadata is public.

use mikrotik_types::Row;
use mikrotik_types::api::system::Scheduler;
use mikrotik_types::api::system::Script;
use mikrotik_types::api::tool::TrafficMonitor;

#[test]
fn script_and_scheduler_code_decode_privately_without_losing_values() {
    let source = ":local password \"private-fixture-secret\"; :put $password;";
    let script: Script = mikrotik_common::serde::deserialize_with_ignored(
        &Row::from([("name".into(), "audit-code".into()), ("source".into(), source.into())]),
        |field| panic!("unexpected field {field}"),
    )
    .unwrap();
    let scheduler: Scheduler = mikrotik_common::serde::deserialize_with_ignored(
        &Row::from([
            ("name".into(), "audit-event".into()),
            ("on-event".into(), source.into()),
        ]),
        |field| panic!("unexpected field {field}"),
    )
    .unwrap();
    let monitor: TrafficMonitor = mikrotik_common::serde::deserialize_with_ignored(
        &Row::from([
            ("name".into(), "audit-monitor".into()),
            ("on-event".into(), source.into()),
        ]),
        |field| panic!("unexpected field {field}"),
    )
    .unwrap();
    assert_eq!(script.source.as_ref().unwrap().expose_secret(), source.as_bytes());
    assert_eq!(scheduler.on_event.as_ref().unwrap().expose_secret(), source);
    assert_eq!(monitor.on_event.as_ref().unwrap().expose_secret(), source);
    assert!(!format!("{script:?} {scheduler:?}").contains("private-fixture-secret"));
    assert!(serde_json::to_value(script).unwrap().get("source").is_none());
    assert!(serde_json::to_value(scheduler).unwrap().get("on-event").is_none());
    assert!(!format!("{monitor:?}").contains("private-fixture-secret"));
    assert!(serde_json::to_value(monitor).unwrap().get("on-event").is_none());
}
