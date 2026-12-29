// SPDX-License-Identifier: MIT OR Apache-2.0

//! Exact console metadata shapes used by checked negative contracts.

use mikrotik_types::api::console::ConsoleSyntax;

/// Do not treat missing metadata, abbreviated help, or an unexplained empty response as proof.
pub(super) fn empty_unset_definition(syntax: &[ConsoleSyntax]) -> bool {
    matches!(syntax, [entry] if entry.kind.as_deref() == Some("syntax")
        && entry.symbol_type.as_deref() == Some("definition") && entry.nested == Some(0)
        && entry.nonorm == Some(false) && entry.symbol.as_deref().is_none_or(str::is_empty)
        && entry.text.as_deref().is_none_or(str::is_empty))
}

#[cfg(test)]
mod tests {
    use mikrotik_common::row::Row;
    use mikrotik_common::serde::deserialize_with_ignored;
    use serde::Deserialize;

    use super::*;

    #[derive(Deserialize)]
    struct Capture {
        path: String,
        rows: Vec<Row>,
    }

    #[test]
    fn native_routing_clear_grammars_advertise_optional_fields() {
        let captures: Vec<Capture> =
            serde_json::from_str(include_str!("../../tests/fixtures/chr-routing-clearing-grammar.json")).unwrap();
        assert_optional_fields(captures);
    }

    #[test]
    fn native_wifi_clear_grammars_advertise_optional_fields() {
        let captures: Vec<Capture> =
            serde_json::from_str(include_str!("../../tests/fixtures/chr-wifi-clearing-grammar.json")).unwrap();
        assert_optional_fields(captures);
    }

    #[test]
    fn native_identity_and_beacon_grammars_pin_release_local_alternatives() {
        let captures: Vec<Capture> = serde_json::from_str(include_str!(
            "../../tests/fixtures/chr-network-client-clearing-grammar.json"
        ))
        .unwrap();
        assert_eq!(captures.len(), 4);
        let mut identity_grammars = 0;
        let mut prefix_length_grammars = 0;
        for capture in captures {
            let syntax: Vec<ConsoleSyntax> = capture
                .rows
                .iter()
                .map(|row| {
                    let mut ignored = Vec::new();
                    let syntax = deserialize_with_ignored(row, |field| ignored.push(field.to_string())).unwrap();
                    assert!(ignored.is_empty());
                    syntax
                })
                .collect();
            assert!(!empty_unset_definition(&syntax));
            let text = syntax
                .iter()
                .filter_map(|entry| entry.text.as_deref())
                .collect::<Vec<_>>()
                .join(" | ");
            match capture.path.as_str() {
                "ipv6,dhcp-client,unset,value-name" => {
                    assert!(text.contains("custom-iapd-id"));
                    identity_grammars += 1;
                    prefix_length_grammars += usize::from(text.contains("pool-prefix-length"));
                }
                "interface,wifi,network,unset,value-name" => assert!(text.contains("beacon-interval")),
                "interface,wifi,network,set,beacon-interval" => assert_eq!(text, "100ms..1s    (time interval)"),
                other => panic!("unexpected captured grammar {other}"),
            }
        }
        assert_eq!(identity_grammars, 2);
        assert_eq!(prefix_length_grammars, 1);
    }

    fn assert_optional_fields(captures: Vec<Capture>) {
        assert_eq!(captures.len(), 3);
        for capture in captures {
            let property = match capture.path.as_str() {
                "interface,wifi,access-list,unset,value-name" => "allow-signal-out-of-range",
                "interface,wifi,provisioning,unset,value-name" => "identity-regexp",
                "interface,wifi,security,multi-passphrase,unset,value-name" => "vlan-id",
                "routing,bfd,configuration,unset,value-name" => "min-rx",
                "routing,bgp,template,unset,value-name" => "hold-time",
                "routing,isis,instance,unset,value-name" => "l1.lsp-max-size",
                other => panic!("unexpected captured grammar {other}"),
            };
            let syntax = capture
                .rows
                .iter()
                .map(|row| {
                    let mut ignored = Vec::new();
                    let syntax = deserialize_with_ignored::<ConsoleSyntax, _>(row, |field| {
                        ignored.push(field.to_string());
                    })
                    .unwrap();
                    assert!(ignored.is_empty());
                    syntax
                })
                .collect::<Vec<_>>();
            assert!(!empty_unset_definition(&syntax));
            assert!(syntax.iter().any(|entry| {
                entry
                    .text
                    .as_deref()
                    .is_some_and(|text| text.split(" | ").any(|alternative| alternative == property))
            }));
        }
    }

    #[test]
    fn native_lease_and_nd_alternatives_are_distinct_from_empty_relay_grammar() {
        let captures: Vec<Capture> =
            serde_json::from_str(include_str!("../../tests/fixtures/chr-dhcp-nd-unset-grammar.json")).unwrap();
        for capture in captures {
            let syntax = capture
                .rows
                .iter()
                .map(|row| {
                    let mut ignored = Vec::new();
                    let syntax =
                        deserialize_with_ignored::<ConsoleSyntax, _>(row, |field| ignored.push(field.to_string()))
                            .unwrap();
                    assert!(ignored.is_empty());
                    syntax
                })
                .collect::<Vec<_>>();
            assert_eq!(
                empty_unset_definition(&syntax),
                capture.path == "ip,dhcp-relay,unset,value-name"
            );
            if capture.path.starts_with("ip,dhcp-server,lease,") {
                assert!(syntax.iter().any(|entry| entry.text.as_deref()
                    == Some("allow-dual-stack-queue | insert-queue-before | parent-queue | queue-type")));
            } else if capture.path.starts_with("ipv6,nd,") {
                assert!(syntax.iter().any(|entry| entry.text.as_deref() == Some("dns | pref64")));
            }
        }
    }
}
