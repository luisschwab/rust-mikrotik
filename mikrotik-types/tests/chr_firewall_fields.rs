// SPDX-License-Identifier: MIT OR Apache-2.0

//! Actual disabled firewall matcher and action rows from both CHR heads.

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::Row;
use mikrotik_types::api::ip::FirewallRule;
use mikrotik_types::primitives::FirewallDscpMatch;
use mikrotik_types::primitives::FirewallPriorityMatch;

#[path = "support/router_os_rows.rs"]
mod capture;
use capture::Capture;

#[test]
fn configured_matchers_and_mangle_outputs_decode_without_ignored_fields() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-firewall-fields.json")).unwrap();
    assert_eq!(captures.len(), 4);
    for capture in captures {
        assert!(matches!(capture.router_os_version.as_str(), "6.49.22" | "7.24.5"));
        assert!(matches!(
            capture.command.as_str(),
            "/ip/firewall/filter/print" | "/ip/firewall/mangle/print"
        ));
        for row in capture.rows {
            let mut ignored = Vec::new();
            let rule: FirewallRule = deserialize_with_ignored(&row, |field| ignored.push(field.to_owned())).unwrap();
            assert!(ignored.is_empty(), "unmodeled fields: {ignored:?}");
            assert_eq!(rule.disabled, Some(true));
            match rule.comment.as_deref().unwrap() {
                "audit-field-matchers" => {
                    let priority = rule.priority.unwrap();
                    assert_eq!(priority.value(), 7);
                    assert!(priority.is_negated());
                    let dscp = rule.dscp.unwrap();
                    assert_eq!(dscp.value(), 8);
                    assert!(!dscp.is_negated());
                    assert_eq!(rule.psd.as_ref().unwrap().weight_threshold, 21);
                    assert_eq!(rule.ipsec_policy.as_deref(), Some("in,none"));
                    assert_eq!(rule.limit.as_deref(), Some("10,20:packet"));
                    assert_eq!(rule.src_port.as_deref(), Some("1000-1003"));
                    assert_eq!(rule.hotspot.as_deref(), Some("auth"));
                    assert_eq!(rule.address_list_timeout.as_deref(), Some("1m"));
                }
                "audit-field-interface-list" => {
                    assert_eq!(rule.in_interface_list.as_deref(), Some("audit-field-ingress"));
                }
                "audit-field-orphan" => {
                    assert!(
                        rule.in_interface
                            .as_deref()
                            .unwrap()
                            .parse::<mikrotik_types::RouterOsId>()
                            .is_ok()
                    );
                    assert_eq!(rule.invalid, Some(false));
                    assert!(rule.about.is_none());
                }
                "audit-field-icmp" => assert_eq!(rule.icmp_options.as_deref(), Some("8:0")),
                "audit-field-dscp" => assert_eq!(rule.new_dscp, Some(8)),
                "audit-field-priority" => assert_eq!(rule.new_priority.as_deref(), Some("3")),
                "audit-field-routing" => assert_eq!(rule.new_routing_mark.as_deref(), Some("main")),
                unexpected => panic!("unexpected owned fixture {unexpected}"),
            }
            let roundtrip: FirewallRule = serde_json::from_value(serde_json::to_value(&rule).unwrap()).unwrap();
            assert_eq!(roundtrip, rule);
        }
    }
}

#[test]
fn numeric_matchers_preserve_negation_and_reject_malformed_or_out_of_range_values() {
    for wire in ["0", "8", "63", "!0", "!7", "!63"] {
        let dscp: FirewallDscpMatch = wire.parse().unwrap();
        let priority: FirewallPriorityMatch = wire.parse().unwrap();
        assert_eq!(dscp.to_string(), wire);
        assert_eq!(priority.to_string(), wire);
        assert_eq!(
            serde_json::from_str::<FirewallDscpMatch>(&serde_json::to_string(&dscp).unwrap()).unwrap(),
            dscp
        );
    }
    for wire in ["", "!", "!!7", "64", "!64", "256", "-1", "+7", "7-8", " 7", "0x7"] {
        assert!(wire.parse::<FirewallDscpMatch>().is_err(), "{wire}");
        assert!(wire.parse::<FirewallPriorityMatch>().is_err(), "{wire}");
    }
    assert!(FirewallDscpMatch::new(64, false).is_err());
    assert!(FirewallPriorityMatch::new(64, true).is_err());
    assert_eq!(FirewallDscpMatch::new(63, true).unwrap().value(), 63);
    for field in ["dscp", "priority"] {
        let row = Row::from([(field.to_owned(), "!64".to_owned())]);
        assert!(mikrotik_types::deserialize::<FirewallRule>(&row).is_err());
    }
}
