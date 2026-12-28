// SPDX-License-Identifier: MIT OR Apache-2.0

//! Actual batch-discovered queue comments and compact pool ranges.

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::Row;
use mikrotik_types::api::interface::Bridge;
use mikrotik_types::api::queue::SimpleQueue;
use mikrotik_types::primitives::DhcpAgentIdTemplate;
use mikrotik_types::primitives::Ipv4PoolRanges;

#[path = "support/router_os_row.rs"]
mod capture;
use capture::Capture;

#[test]
fn bridge_agent_expressions_preserve_variables_and_bound_the_configured_text() {
    for text in ["", "audit-batch-circuit", "$(INTERFACE):$(VID)", "$(BRIDGEMAC)"] {
        let template: DhcpAgentIdTemplate = text.parse().unwrap();
        assert_eq!(template.as_str(), text);
        assert_eq!(
            serde_json::to_string(&template).unwrap(),
            serde_json::to_string(text).unwrap()
        );
    }
    assert!("a".repeat(255).parse::<DhcpAgentIdTemplate>().is_ok());
    assert!("a".repeat(256).parse::<DhcpAgentIdTemplate>().is_err());
    assert!("é".repeat(255).parse::<DhcpAgentIdTemplate>().is_ok());
    assert!("é".repeat(256).parse::<DhcpAgentIdTemplate>().is_err());
}

#[test]
fn bridge_agent_fields_are_typed_and_consume_advertised_names() {
    let row = Row::from([
        ("dhcp-agent-circuit-id".into(), "audit-batch-circuit".into()),
        ("dhcp-agent-remote-id".into(), "$(BRIDGEMAC)".into()),
        ("dhcpv6-agent-circuit-id".into(), "$(INTERFACE):$(VID)".into()),
        ("dhcpv6-agent-remote-id".into(), "$(HOSTNAME)".into()),
    ]);
    let mut ignored = Vec::new();
    let bridge: Bridge = deserialize_with_ignored(&row, |field| ignored.push(field.to_owned())).unwrap();
    assert!(ignored.is_empty());
    assert_eq!(bridge.dhcp_agent_circuit_id.unwrap().as_str(), "audit-batch-circuit");
    assert_eq!(bridge.dhcp_agent_remote_id.unwrap().as_str(), "$(BRIDGEMAC)");
    assert_eq!(bridge.dhcpv6_agent_circuit_id.unwrap().as_str(), "$(INTERFACE):$(VID)");
    assert_eq!(bridge.dhcpv6_agent_remote_id.unwrap().as_str(), "$(HOSTNAME)");
}

#[test]
fn both_heads_queue_comments_consume_every_captured_field() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-menu-batch-queues.json")).unwrap();
    for version in ["6.49.22", "7.24.5"] {
        let mut seen = 0;
        for capture in captures.iter().filter(|capture| capture.router_os_version == version) {
            let mut ignored = Vec::new();
            let queue: SimpleQueue =
                deserialize_with_ignored(&capture.row, |field| ignored.push(field.to_owned())).unwrap();
            assert!(ignored.is_empty(), "{version}: {ignored:?}");
            assert!(queue.comment.unwrap().starts_with("audit-batch-"));
            seen += 1;
        }
        assert!(seen > 0);
    }
}

#[test]
fn prefix_and_interval_pool_spellings_have_the_same_addresses() {
    let interval: Ipv4PoolRanges = "192.0.2.20-192.0.2.21".parse().unwrap();
    let prefix: Ipv4PoolRanges = "192.0.2.20/31".parse().unwrap();
    assert!(interval.same_intervals(&prefix));
    assert_eq!(prefix.to_string(), "192.0.2.20/31");
    assert_eq!(prefix.intervals()[0].first().to_string(), "192.0.2.20");
    assert_eq!(prefix.intervals()[0].last().to_string(), "192.0.2.21");
    assert!(!interval.same_intervals(&"192.0.2.20/32".parse().unwrap()));
    let all: Ipv4PoolRanges = "0.0.0.0/0".parse().unwrap();
    assert_eq!(all.intervals()[0].last().to_string(), "255.255.255.255");
    assert!("".parse::<Ipv4PoolRanges>().unwrap().intervals().is_empty());
    assert_eq!(
        "192.0.2.1,192.0.2.20/31"
            .parse::<Ipv4PoolRanges>()
            .unwrap()
            .intervals()
            .len(),
        2
    );
    for invalid in [
        "192.0.2.2-192.0.2.1",
        "192.0.2.1/33",
        "2001:db8::/64",
        "192.0.2.1,",
        "invalid",
    ] {
        assert!(invalid.parse::<Ipv4PoolRanges>().is_err(), "{invalid}");
    }
}
