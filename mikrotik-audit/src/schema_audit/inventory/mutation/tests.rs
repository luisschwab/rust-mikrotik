// SPDX-License-Identifier: MIT OR Apache-2.0

use core::slice;
use std::collections::BTreeMap;
use std::collections::BTreeSet;

use mikrotik_common::row::Row;

use super::super::CommandExercise;
use super::super::CommandFailure;
use super::super::CommandFailureKind;
use super::super::FixtureRequirement;
use super::super::PrintSample;
use super::comments::comment_has_print_readback;
use super::comments::initial_mutation_failure;
use super::comments::returned_scalar;
use super::comments::uncommented_fixture_id;
use super::fields::fixture_field_changed;
use super::fields::fixture_field_restored;
use super::fields::fixture_set_fields;
use super::fields::record_set_assertions;
use super::fields::unset_fixture_field;
use super::fields::unsettable_properties;
use super::ordering::movable_commands;
use super::ordering::movable_fixture_pair;
use super::removal::removable_fixture_id;
use super::reset::reset_changed_row;
use super::reset::reset_preserved_attributes;
use super::toggles::builtin_service_port_row;
use super::toggles::row_has_disabled;
use super::*;
use crate::schema_audit::inventory::CommandOrigin;
use crate::schema_audit::inventory::empty_coverage;
use crate::schema_audit::ordering::MoveDestination;
use crate::schema_audit::ordering::move_restore_destination;
use crate::schema_audit::ordering::moved_before;
use crate::schema_audit::ordering::restored_move;
use crate::schema_audit::ordering::row_precedes;
use crate::schema_audit::ordering::static_row_order;

#[test]
fn availability_probe_selects_only_unresolved_item_mutation_candidates() {
    let mut commands = BTreeMap::new();
    for (path, origin, numbers) in [
        ("/ip/test/reset", CommandOrigin::Candidate, true),
        ("/ip/known/reset", CommandOrigin::Discovered, true),
        ("/ip/all/reset", CommandOrigin::Candidate, false),
        ("/ip/test/remove", CommandOrigin::Candidate, true),
        ("/ip/test/add", CommandOrigin::Candidate, true),
    ] {
        let mut entry = empty_coverage(path.to_owned(), origin);
        entry.exercise = CommandExercise::NeedsFixture(FixtureRequirement::Configuration);
        if numbers {
            entry.arguments.insert("numbers".to_owned());
        }
        commands.insert(path.to_owned(), entry);
    }
    assert_eq!(
        candidate_item_mutation_paths(&commands),
        vec!["/ip/test/remove", "/ip/test/reset"]
    );
}

#[test]
fn built_in_service_port_probe_requires_a_named_boolean_row() {
    let rows = [
        Row::from([
            (".id".to_owned(), "*1".to_owned()),
            ("name".to_owned(), "audit-helper".to_owned()),
            ("disabled".to_owned(), "false".to_owned()),
        ]),
        Row::from([
            (".id".to_owned(), "*2".to_owned()),
            ("name".to_owned(), "ftp".to_owned()),
            ("disabled".to_owned(), "false".to_owned()),
        ]),
    ];
    assert_eq!(builtin_service_port_row(&rows), Some(("*2", "false")));
    assert_eq!(builtin_service_port_row(&rows[..1]), None);
    assert_eq!(
        builtin_service_port_row(&[Row::from([
            (".id".to_owned(), "*3".to_owned()),
            ("name".to_owned(), "sip".to_owned()),
            ("disabled".to_owned(), "invalid".to_owned()),
        ])]),
        None
    );
}

#[test]
fn comment_probe_requires_printed_readback() {
    assert!(comment_has_print_readback("/interface/bridge"));
    assert!(!comment_has_print_readback("/ip/socksify"));
    assert!(!comment_has_print_readback("/ip/ipsec/policy/group"));
    assert!(!comment_has_print_readback("/ipv6/nd"));
    assert!(!comment_has_print_readback("/tool/graphing/interface"));
    assert!(!comment_has_print_readback("/tool/graphing/queue"));
    assert!(!comment_has_print_readback("/tool/graphing/resource"));
}

#[test]
fn reversible_toggle_checks_the_same_row_and_restored_state() {
    let rows = vec![Row::from([
        (".id".to_owned(), "*2".to_owned()),
        ("disabled".to_owned(), "false".to_owned()),
    ])];
    assert!(row_has_disabled(&rows, "*2", "false"));
    assert!(!row_has_disabled(&rows, "*1", "false"));
    assert!(!row_has_disabled(&rows, "*2", "true"));
}

#[test]
fn plans_only_noop_mutations_on_audit_rows() {
    let rows = vec![
        Row::from([
            (".id".to_owned(), "*1".to_owned()),
            ("name".to_owned(), "user-owned".to_owned()),
            ("comment".to_owned(), "private".to_owned()),
        ]),
        Row::from([
            (".id".to_owned(), "*2".to_owned()),
            ("name".to_owned(), "audit-example".to_owned()),
            ("comment".to_owned(), "audit-fixture".to_owned()),
            ("disabled".to_owned(), "true".to_owned()),
        ]),
        Row::from([
            (".id".to_owned(), "*3".to_owned()),
            ("name".to_owned(), "audit-generated".to_owned()),
            ("dynamic".to_owned(), "true".to_owned()),
        ]),
    ];
    let sample = PrintSample::from_rows(&rows);
    assert_eq!(sample.fixture_rows.len(), 2);
    assert_eq!(removable_fixture_id(&sample).map(String::as_str), Some("*2"));
    let entry = empty_coverage("/example/set".to_owned(), CommandOrigin::Candidate);
    let set = plan(&entry, "set", &sample).unwrap();
    assert_eq!(set.id, "*2");
    assert_eq!(
        set.attributes,
        vec![("comment", "audit-fixture".to_owned()), ("numbers", "*2".to_owned())]
    );
    let named = PrintSample::from_rows(&[Row::from([
        (".id".to_owned(), "*4".to_owned()),
        ("name".to_owned(), "audit-named".to_owned()),
    ])]);
    assert!(plan(&entry, "set", &named).is_some());
    let file = empty_coverage("/file/set".to_owned(), CommandOrigin::Candidate);
    assert!(plan(&file, "set", &named).is_none());
    let mut discovered = empty_coverage("/example/set".to_owned(), CommandOrigin::Discovered);
    discovered.arguments.insert("name".to_owned());
    assert_eq!(
        plan(&discovered, "set", &named).map(|plan| plan.attributes),
        Some(vec![("name", "audit-named".to_owned()), ("numbers", "*4".to_owned())])
    );
    assert!(plan(&entry, "enable", &sample).is_none());
    assert!(plan(&entry, "disable", &sample).is_some());
    assert!(plan(&entry, "unset", &sample).is_none());
    assert!(plan(&entry, "remove", &sample).is_none());
    assert_eq!(movable_fixture_pair("/example", &sample), None);
    assert!(is_fixture_row(&Row::from([
        (".id".to_owned(), "*4".to_owned()),
        ("name".to_owned(), "aaaa.audit.invalid".to_owned()),
    ])));
    for field in ["bridge", "prefix", "service-name"] {
        assert!(is_fixture_row(&Row::from([
            (".id".to_owned(), "*5".to_owned()),
            (field.to_owned(), "audit-fixture".to_owned()),
        ])));
    }
    assert!(!is_fixture_row(&Row::from([
        (".id".to_owned(), "*6".to_owned()),
        ("bridge".to_owned(), "audit-fixture".to_owned()),
        ("dynamic".to_owned(), "true".to_owned()),
    ])));
    for command in [
        "/ip/dhcp-relay/reset-counters",
        "/ipv6/dhcp-relay/reset-counters",
        "/radius/reset-counters",
    ] {
        let entry = empty_coverage(command.to_owned(), CommandOrigin::Candidate);
        let reset = plan(&entry, "reset-counters", &sample).unwrap();
        assert!(reset.attributes.is_empty());
        assert!(reset.expected.matches(&sample.fixture_rows[0]));
    }
}

#[test]
fn radius_fixture_is_eligible_for_early_removal() {
    let sample = PrintSample::from_rows(&[Row::from([
        (".id".to_owned(), "*3".to_owned()),
        ("comment".to_owned(), "audit-radius".to_owned()),
        ("disabled".to_owned(), "true".to_owned()),
    ])]);
    assert_eq!(removable_fixture_id(&sample).map(String::as_str), Some("*3"));
}

#[test]
fn field_sweep_uses_only_advertised_nonsecret_fixture_values() {
    let sample = PrintSample::from_rows(&[Row::from([
        (".id".to_owned(), "*1".to_owned()),
        ("name".to_owned(), "audit-example".to_owned()),
        ("comment".to_owned(), "audit".to_owned()),
        ("password".to_owned(), "redacted-value".to_owned()),
        ("disabled".to_owned(), "false".to_owned()),
    ])]);
    let mut entry = empty_coverage("/example/set".to_owned(), CommandOrigin::Discovered);
    entry.arguments = BTreeSet::from(["name", "comment", "password", "disabled", "numbers"])
        .into_iter()
        .map(str::to_owned)
        .collect();
    entry.verified_arguments.insert("comment".to_owned());
    let fields = fixture_set_fields(&entry, &sample);
    assert_eq!(
        fields,
        vec![
            ("*1".to_owned(), "disabled".to_owned(), "false".to_owned()),
            ("*1".to_owned(), "name".to_owned(), "audit-example".to_owned()),
        ]
    );
}

#[test]
fn menu_wide_counter_reset_without_readable_postcondition_stays_unplanned() {
    let entry = empty_coverage("/radius/reset-counters".to_owned(), CommandOrigin::Discovered);
    let sample = PrintSample::from_rows(&[Row::from([
        (".id".to_owned(), "*1".to_owned()),
        ("comment".to_owned(), "audit-radius".to_owned()),
    ])]);
    assert!(plan(&entry, "reset-counters", &sample).is_none());
}

#[test]
fn counter_resets_verify_zero_or_a_stable_audit_row() {
    let entry = empty_coverage(
        "/ip/firewall/filter/reset-counters".to_owned(),
        CommandOrigin::Discovered,
    );
    let no_counters = PrintSample::from_rows(&[Row::from([
        (".id".to_owned(), "*1".to_owned()),
        ("comment".to_owned(), "audit".to_owned()),
    ])]);
    let row_expected = plan(&entry, "reset-counters", &no_counters)
        .map(|plan| plan.expected)
        .unwrap();
    assert!(row_expected.matches(&no_counters.fixture_rows[0]));
    assert!(!row_expected.matches(&Row::new()));

    let with_counters = PrintSample::from_rows(&[Row::from([
        (".id".to_owned(), "*1".to_owned()),
        ("comment".to_owned(), "audit".to_owned()),
        ("bytes".to_owned(), "0".to_owned()),
        ("packets".to_owned(), "0".to_owned()),
    ])]);
    let expected = plan(&entry, "reset-counters", &with_counters)
        .map(|plan| plan.expected)
        .unwrap();
    assert!(expected.matches(&with_counters.fixture_rows[0]));
    let nonzero = Row::from([
        ("bytes".to_owned(), "1".to_owned()),
        ("packets".to_owned(), "0".to_owned()),
    ]);
    assert!(!expected.matches(&nonzero));

    let queue = empty_coverage("/queue/simple/reset-counters".to_owned(), CommandOrigin::Discovered);
    let queue_expected = plan(&queue, "reset-counters", &with_counters)
        .map(|plan| plan.expected)
        .unwrap();
    let active_queue = Row::from([
        ("comment".to_owned(), "audit".to_owned()),
        ("bytes".to_owned(), "64".to_owned()),
    ]);
    assert!(queue_expected.matches(&active_queue));
}

#[test]
fn singleton_settings_are_selected_only_when_no_item_id_exists() {
    let settings = PrintSample::from_rows(&[Row::from([("enabled".to_owned(), "false".to_owned())])]);
    assert_eq!(
        settings
            .singleton_row
            .as_ref()
            .and_then(|row| row.get("enabled"))
            .map(String::as_str),
        Some("false")
    );
    let item = PrintSample::from_rows(&[Row::from([(".id".to_owned(), "*1".to_owned())])]);
    assert!(item.singleton_row.is_none());
    let multiple = PrintSample::from_rows(&[
        Row::from([("enabled".to_owned(), "false".to_owned())]),
        Row::from([("enabled".to_owned(), "true".to_owned())]),
    ]);
    assert!(multiple.singleton_row.is_none());
}

#[test]
fn moves_cover_any_discovered_menu_with_two_fixture_rows() {
    let sample = PrintSample::from_rows(&[
        Row::from([
            (".id".to_owned(), "*1".to_owned()),
            ("name".to_owned(), "audit-first".to_owned()),
        ]),
        Row::from([
            (".id".to_owned(), "*2".to_owned()),
            ("name".to_owned(), "audit-second".to_owned()),
        ]),
    ]);
    let mut commands = BTreeMap::new();
    let command = "/example/rules/move".to_owned();
    commands.insert(
        command.clone(),
        empty_coverage(command.clone(), CommandOrigin::Discovered),
    );
    let samples = BTreeMap::from([("/example/rules".to_owned(), sample)]);
    assert_eq!(movable_commands(&commands, &samples), vec![command]);
}

#[test]
fn move_postcondition_checks_the_actual_rule_order() {
    let first = Row::from([
        (".id".to_owned(), "*1".to_owned()),
        ("name".to_owned(), "audit-first".to_owned()),
    ]);
    let second = Row::from([
        (".id".to_owned(), "*2".to_owned()),
        ("name".to_owned(), "audit-second".to_owned()),
    ]);
    let sample = PrintSample::from_rows(&[first.clone(), second.clone()]);
    assert_eq!(movable_fixture_pair("/example/rules", &sample), Some(("*1", "*2")));
    assert!(row_precedes(&[second.clone(), first.clone()], "*2", "*1"));
    assert!(!row_precedes(&[first, second], "*2", "*1"));
}

#[test]
fn isis_moves_require_changed_successor_metadata_and_restoration() {
    let menu = "/routing/isis/interface-template";
    let before = ["*1", "*2"].map(|id| Row::from([(".id".to_owned(), id.to_owned())]));
    assert!(!moved_before(menu, &before, "*2", "*1"));
    let mut moved = before.clone();
    moved[1].insert(".nextid".to_owned(), "*1".to_owned());
    assert!(moved_before(menu, &moved, "*2", "*1"));
    assert!(!row_precedes(&moved, "*2", "*1"));
    assert!(!restored_move(menu, &moved, &before, "*2", &MoveDestination::End));
    moved[1].insert(".nextid".to_owned(), "*FFFFFFFF".to_owned());
    assert!(restored_move(menu, &moved, &before, "*2", &MoveDestination::End));
    assert!(!restored_move(menu, &before, &before, "*2", &MoveDestination::End));
    moved[0].insert(".nextid".to_owned(), "*2".to_owned());
    assert!(!restored_move(menu, &moved, &before, "*2", &MoveDestination::End));
}

#[test]
fn comment_scalar_preserves_empty_values_and_rejects_missing_results() {
    assert_eq!(
        returned_scalar(&[Row::from([("ret".to_owned(), String::new())])]),
        Some("")
    );
    assert_eq!(
        returned_scalar(&[Row::from([("ret".to_owned(), "audit-original".to_owned())])]),
        Some("audit-original")
    );
    assert_eq!(returned_scalar(&[Row::new()]), None);
    assert_eq!(returned_scalar(&[]), None);
}

#[test]
fn move_restoration_preserves_intervening_and_unowned_static_rows() {
    let rows = ["*1", "*9", "*2", "*3"].map(|id| Row::from([(".id".to_owned(), id.to_owned())]));
    assert_eq!(
        move_restore_destination(&rows, "*1", "*2"),
        Some(MoveDestination::Before("*3"))
    );
    assert_eq!(move_restore_destination(&rows, "*1", "*3"), Some(MoveDestination::End));
    assert_eq!(move_restore_destination(&rows, "*2", "*1"), None);
    assert_eq!(move_restore_destination(&rows, "*1", "*4"), None);
    // Restoring only the selected pair leaves *9 in the wrong position.
    let wrong = [rows[0].clone(), rows[2].clone(), rows[1].clone(), rows[3].clone()];
    assert!(row_precedes(&wrong, "*1", "*2"));
    assert_ne!(static_row_order(&wrong), static_row_order(&rows));
    let mut dynamic = Row::from([(".id".to_owned(), "*A".to_owned())]);
    dynamic.insert("dynamic".to_owned(), "true".to_owned());
    let mut observed = rows.to_vec();
    observed.insert(2, dynamic);
    assert_eq!(static_row_order(&observed), static_row_order(&rows));
}

#[test]
fn bridge_port_move_requires_two_rows_on_the_same_bridge() {
    let first = Row::from([
        (".id".to_owned(), "*1".to_owned()),
        ("bridge".to_owned(), "audit-bridge".to_owned()),
        ("interface".to_owned(), "audit-eoip".to_owned()),
        ("comment".to_owned(), "audit-first-port".to_owned()),
    ]);
    let other_bridge = Row::from([
        (".id".to_owned(), "*2".to_owned()),
        ("bridge".to_owned(), "audit-mst".to_owned()),
        ("interface".to_owned(), "audit-mst-if".to_owned()),
        ("comment".to_owned(), "audit-mst-port".to_owned()),
    ]);
    let sample = PrintSample::from_rows(&[first.clone(), other_bridge]);
    assert_eq!(movable_fixture_pair("/interface/bridge/port", &sample), None);

    let same_bridge = Row::from([
        (".id".to_owned(), "*3".to_owned()),
        ("bridge".to_owned(), "audit-bridge".to_owned()),
        ("interface".to_owned(), "audit-second-port".to_owned()),
        ("comment".to_owned(), "audit-second-port".to_owned()),
    ]);
    let sample = PrintSample::from_rows(&[first, same_bridge]);
    assert_eq!(
        movable_fixture_pair("/interface/bridge/port", &sample),
        Some(("*1", "*3"))
    );
}

#[test]
fn isis_template_move_requires_two_rows_in_the_same_instance() {
    let first = Row::from([
        (".id".to_owned(), "*1".to_owned()),
        ("instance".to_owned(), "audit-isis".to_owned()),
        ("comment".to_owned(), "audit-first".to_owned()),
    ]);
    let other_instance = Row::from([
        (".id".to_owned(), "*2".to_owned()),
        ("instance".to_owned(), "audit-isis-active".to_owned()),
        ("comment".to_owned(), "audit-other".to_owned()),
    ]);
    let second = Row::from([
        (".id".to_owned(), "*3".to_owned()),
        ("instance".to_owned(), "audit-isis".to_owned()),
        ("comment".to_owned(), "audit-second".to_owned()),
    ]);
    let sample = PrintSample::from_rows(&[first, other_instance, second]);
    assert_eq!(
        movable_fixture_pair("/routing/isis/interface-template", &sample),
        Some(("*1", "*3"))
    );
}

#[test]
fn unset_postconditions_require_clearing_and_restoring_the_same_fixture_row() {
    let original = Row::from([
        (".id".to_owned(), "*1".to_owned()),
        ("name".to_owned(), "audit-gre".to_owned()),
        ("keepalive".to_owned(), "10s,3".to_owned()),
    ]);
    let cleared = Row::from([(".id".to_owned(), "*1".to_owned())]);
    let other = Row::from([
        (".id".to_owned(), "*2".to_owned()),
        ("name".to_owned(), "audit-other".to_owned()),
    ]);
    let sample = PrintSample::from_rows(&[original.clone(), other.clone()]);
    let syntax = [Row::from([
        ("symbol-type".to_owned(), "definition".to_owned()),
        ("text".to_owned(), "ipsec-secret | keepalive".to_owned()),
    ])];
    let allowed = unsettable_properties(&syntax);
    let set_arguments = BTreeSet::from(["keepalive".to_owned()]);
    assert_eq!(
        unset_fixture_field("/interface/gre", &sample, &allowed, &set_arguments),
        Some(("*1", "keepalive", "10s,3"))
    );
    assert!(fixture_field_changed(
        &[cleared.clone(), other.clone()],
        "*1",
        "keepalive",
        "10s,3"
    ));
    assert!(!fixture_field_changed(
        &[original.clone(), other],
        "*1",
        "keepalive",
        "10s,3"
    ));
    assert!(fixture_field_restored(&[original], "*1", "keepalive", "10s,3"));
    assert!(!fixture_field_restored(&[cleared], "*1", "keepalive", "10s,3"));
    assert_eq!(
        unset_fixture_field("/interface/gre", &sample, &BTreeSet::new(), &set_arguments),
        None
    );
    assert_eq!(
        unset_fixture_field("/interface/gre", &sample, &allowed, &BTreeSet::new()),
        None
    );
    let abbreviated = [
        Row::from([
            ("symbol-type".to_owned(), "definition".to_owned()),
            ("text".to_owned(), "all | connection-bytes | ...".to_owned()),
        ]),
        Row::from([
            ("symbol-type".to_owned(), "explanation".to_owned()),
            ("symbol".to_owned(), "dst-port".to_owned()),
        ]),
    ];
    assert!(unsettable_properties(&abbreviated).contains("dst-port"));
    assert!(!unsettable_properties(&abbreviated).contains("..."));
}

#[test]
fn unset_can_clear_and_restore_an_audit_owned_comment() {
    let row = Row::from([
        (".id".to_owned(), "*1".to_owned()),
        ("name".to_owned(), "audit-gre".to_owned()),
        ("comment".to_owned(), "audit-comment".to_owned()),
    ]);
    let sample = PrintSample::from_rows(&[row]);
    let fields = BTreeSet::from(["comment".to_owned()]);
    assert_eq!(
        unset_fixture_field("/interface/gre", &sample, &fields, &fields),
        Some(("*1", "comment", "audit-comment"))
    );
}

#[test]
fn comment_probe_selects_only_an_audit_owned_row() {
    let foreign = Row::from([
        (".id".to_owned(), "*1".to_owned()),
        ("name".to_owned(), "operator-row".to_owned()),
    ]);
    let audit = Row::from([
        (".id".to_owned(), "*2".to_owned()),
        ("name".to_owned(), "audit-channel".to_owned()),
    ]);
    let dynamic = Row::from([
        (".id".to_owned(), "*3".to_owned()),
        ("name".to_owned(), "audit-dynamic".to_owned()),
        ("dynamic".to_owned(), "true".to_owned()),
    ]);
    let sample = PrintSample::from_rows(&[foreign, dynamic, audit]);
    assert_eq!(uncommented_fixture_id(&sample), Some("*2"));
}

#[test]
fn unsupported_serial_help_comment_is_api_unavailable() {
    let failure = CommandFailure {
        command: "/ip/dhcp-server/comment".to_owned(),
        kind: CommandFailureKind::Unsupported,
        message: "no such command".to_owned(),
    };
    assert!(matches!(
        initial_mutation_failure(failure),
        CommandExercise::Unavailable(_)
    ));
}

#[test]
fn caps_man_unset_probe_is_limited_to_audit_profiles() {
    let row = Row::from([
        (".id".to_owned(), "*1".to_owned()),
        ("name".to_owned(), "audit-channel".to_owned()),
        ("frequency".to_owned(), "2412".to_owned()),
    ]);
    let sample = PrintSample::from_rows(&[row]);
    let fields = BTreeSet::from(["frequency".to_owned()]);
    assert_eq!(
        unset_fixture_field("/caps-man/channel", &sample, &fields, &fields),
        Some(("*1", "frequency", "2412"))
    );
    assert_eq!(
        unset_fixture_field("/interface/wireless", &sample, &fields, &fields),
        None
    );
}

#[test]
fn successful_set_field_recovers_a_failed_generic_probe() {
    let mut entry = empty_coverage("/file/set".to_owned(), CommandOrigin::Discovered);
    entry.exercise = CommandExercise::Failed(CommandFailure {
        command: entry.command.clone(),
        kind: CommandFailureKind::Trap,
        message: "name is not writable".to_owned(),
    });
    record_set_assertions(&mut entry, 1);
    assert_eq!(entry.exercise, CommandExercise::ProbedMutation { assertions: 1 });
}

#[test]
fn isolate_resets_only_on_affected_releases() {
    for version in ["7.24.7", "7.24.8", "7.25.2", "7.25.3"] {
        assert_eq!(Cleanup::for_release(version), Cleanup::Remove);
    }
    for version in ["6.49.24", "7.24.6", "7.25", "7.25.1"] {
        assert_eq!(Cleanup::for_release(version), Cleanup::ResetAndRemove);
    }
}

#[test]
fn reset_probe_uses_only_a_static_fixture_and_distinguishes_noop_from_change() {
    let foreign = Row::from([
        (".id".to_owned(), "*1".to_owned()),
        ("name".to_owned(), "operator-row".to_owned()),
    ]);
    let dynamic = Row::from([
        (".id".to_owned(), "*2".to_owned()),
        ("name".to_owned(), "audit-dynamic".to_owned()),
        ("dynamic".to_owned(), "true".to_owned()),
    ]);
    let audit = Row::from([
        (".id".to_owned(), "*3".to_owned()),
        ("name".to_owned(), "audit-static".to_owned()),
        ("disabled".to_owned(), "true".to_owned()),
    ]);
    let sample = PrintSample::from_rows(&[foreign, dynamic, audit.clone()]);
    assert_eq!(removable_fixture_id(&sample).map(String::as_str), Some("*3"));
    let resettable_fields = BTreeSet::from(["disabled".to_owned(), "numbers".to_owned()]);
    assert!(!reset_changed_row(
        &audit,
        slice::from_ref(&audit),
        "*3",
        &resettable_fields
    ));
    let mut changed = audit.clone();
    changed.insert("disabled".to_owned(), "false".to_owned());
    assert!(reset_changed_row(&audit, &[changed], "*3", &resettable_fields));
    let mut drifted = audit.clone();
    drifted.insert("bytes".to_owned(), "100".to_owned());
    assert!(!reset_changed_row(&audit, &[drifted], "*3", &resettable_fields));
    assert!(reset_changed_row(&audit, &[], "*3", &resettable_fields));
}

#[test]
fn interface_reset_fallback_omits_names_that_trap_on_older_releases() {
    let row = Row::from([
        ("name".to_owned(), "audit-reset-interface".to_owned()),
        ("user".to_owned(), "audit-client".to_owned()),
        ("disabled".to_owned(), "true".to_owned()),
    ]);
    for command in [
        "/interface/ovpn-client/reset",
        "/interface/pppoe-client/reset",
        "/interface/vpls/reset",
    ] {
        let mut entry = empty_coverage(command.to_owned(), CommandOrigin::Discovered);
        entry.arguments = BTreeSet::from(["numbers", "name", "user", "disabled"].map(str::to_owned));
        let attributes = reset_preserved_attributes(&entry, &row, "*3");
        assert!(!attributes.iter().any(|(field, _)| *field == "name"));
        assert!(attributes.contains(&("numbers", Some("*3"))));
        assert!(attributes.contains(&("disabled", Some("true"))));
        assert!(attributes.contains(&("user", Some("audit-client"))));
    }
}

#[test]
fn reset_fallback_preserves_printed_required_fields_without_secrets() {
    let mut entry = empty_coverage("/ip/dhcp-client/option/reset".to_owned(), CommandOrigin::Discovered);
    entry.arguments = BTreeSet::from([
        "numbers".to_owned(),
        "name".to_owned(),
        "code".to_owned(),
        "password".to_owned(),
        "running".to_owned(),
    ]);
    let row = Row::from([
        (".id".to_owned(), "*3".to_owned()),
        ("name".to_owned(), "audit-option".to_owned()),
        ("code".to_owned(), "42".to_owned()),
        ("password".to_owned(), "private-value".to_owned()),
        ("running".to_owned(), "false".to_owned()),
    ]);
    let attributes = reset_preserved_attributes(&entry, &row, "*3");
    let names = attributes.iter().map(|(name, _)| *name).collect::<BTreeSet<_>>();
    assert_eq!(names, BTreeSet::from(["numbers", "name", "code"]));
    assert!(!names.contains("password"));
}
