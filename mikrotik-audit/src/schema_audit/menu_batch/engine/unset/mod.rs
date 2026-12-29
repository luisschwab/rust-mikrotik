// SPDX-License-Identifier: MIT OR Apache-2.0

//! Verify clearing a writable property or the exact rejection of an empty grammar.
mod bridge_host;
mod dhcp_client;
mod dhcp_lease;
mod flags;
mod selection;
mod vpls;
use mikrotik_common::row::Row;
use mikrotik_types::api::console::ConsoleSyntax;
use tokio::time::timeout;

use super::CALL_TIMEOUT;
use super::Context;
use super::family_wire_matches;
use super::find;
use super::operations::change;
use super::wire_matches;
use crate::schema_audit::grammar::empty_unset_definition;
use crate::schema_audit::inventory::CommandExercise;
use crate::schema_audit::inventory::CommandFailure;
use crate::schema_audit::inventory::CommandFailureKind;
use crate::schema_audit::menu_batch::MenuFamily;
use crate::schema_audit::menu_batch::resource_grammar::SerialUnsetGrammar;
use crate::schema_audit::peers::record;

/// Ordinary clearing needs an actual transition and restoration to the observed default.
pub(super) async fn exercise(context: &mut Context<'_>, owned: &[String]) -> Result<(), CommandFailure> {
    if context.family == MenuFamily::BridgeHostClearing && context.version.starts_with("6.") {
        return bridge_host::exercise(context, owned).await;
    }
    if context.family == MenuFamily::Vpls && context.version.starts_with("6.") {
        return vpls::required_id(context, owned).await;
    }
    if matches!(
        context.family,
        MenuFamily::CertificateTemplate | MenuFamily::KidControlDevice
    ) && context.version.starts_with("7.")
    {
        return flags::exercise(context, owned).await;
    }
    if context.family == MenuFamily::RoutingFilterSelectRule {
        return selection::required_action(context, owned).await;
    }
    let static_mpls_grammar = serial_grammar(context);
    if context.version.starts_with("6.") && static_mpls_grammar == SerialUnsetGrammar::Unmodeled {
        // An exact absent-command reply is useful even when CLI completion
        // returned parent verbs. A property trap remains an unresolved grammar.
        context
            .call(
                "unset",
                &[
                    ("numbers", owned[0].clone()),
                    ("value-name", "audit-batch-unknown-property".into()),
                ],
            )
            .await?;
        return Err(context.mismatch("unset", "unmodeled CLI grammar accepted an unknown property"));
    }
    if (context.family == MenuFamily::Ethernet && context.metadata.serial_empty_unset)
        || context.family == MenuFamily::Dot1xServer && context.metadata.serial_dot1x == SerialUnsetGrammar::Empty
        || context.family == MenuFamily::SerialRemoteAccess
            && context.metadata.serial_remote == SerialUnsetGrammar::Empty
        || context.family == MenuFamily::LegacyTeInterface && context.metadata.serial_te == SerialUnsetGrammar::Empty
        || context.family == MenuFamily::LegacyTePath && context.metadata.serial_path == SerialUnsetGrammar::Empty
        || static_mpls_grammar == SerialUnsetGrammar::Empty
        || context.version.starts_with("7.") && inspect_empty_unset_definition(context).await?
    {
        return checked_rejection(context, owned).await;
    }
    if context.family == MenuFamily::DhcpLease && context.version.starts_with("6.") {
        return dhcp_lease::exercise(context, owned).await;
    }
    if context.family == MenuFamily::DhcpClient && context.version.starts_with("6.") {
        return dhcp_client::exercise(context, owned).await;
    }
    let id = &owned[0];
    let (field, nondefault) = optional_property(context, static_mpls_grammar)?;
    context
        .call("unset", &[("numbers", id.clone()), ("value-name", field.into())])
        .await?;
    let before = context.read().await?;
    let original = find(&before, id).and_then(|row| row.get(field)).cloned();
    if !differs_from_default(context.family, field, original.as_deref(), nondefault) {
        return Err(context.mismatch(
            "unset",
            "probe value equals the observed default; no clear transition was established",
        ));
    }
    change(context, id, &[(field, nondefault.into())]).await?;
    context
        .call("unset", &[("numbers", id.clone()), ("value-name", field.into())])
        .await?;
    let mut rows = context.read().await?;
    let restored = find(&rows, id).is_some_and(|row| match (&original, row.get(field)) {
        (Some(original), Some(actual)) => wire_matches(field, actual, original),
        (None, actual) => actual.is_none_or(String::is_empty),
        (Some(original), None) => original.is_empty(),
    });
    if !restored {
        return Err(context.mismatch("unset", "optional field did not return to its original default"));
    }
    restore_effective_mac(context, id, field, original.as_ref(), &before, &mut rows).await?;
    let peer_assertions = verify_peers(context, owned, field, &before, &rows)?;
    if context.family == MenuFamily::RoutingRule {
        // Clearing src-address makes the rule global. Restore its private documentation
        // prefix before later enable/move operations can affect management routing.
        let scoped = context
            .attributes(0)
            .into_iter()
            .find(|(key, _)| *key == field)
            .ok_or_else(|| context.mismatch("unset", "owned routing rule scope is missing"))?;
        change(context, id, &[scoped]).await?;
    }
    context.mutation("unset", 2 + peer_assertions, ["numbers", "value-name"]);
    Ok(())
}

/// Preserve each release-local grammar independently of the ordinary clearing workflow.
fn serial_grammar(context: &Context<'_>) -> SerialUnsetGrammar {
    if let Some((index, _)) = crate::schema_audit::menu_batch::family::legacy_clearing::serial_choice(context.family) {
        return context.metadata.serial_legacy_clearing[index];
    }
    match context.family {
        MenuFamily::OspfInstance => context.metadata.serial_ospf_instance,
        MenuFamily::DhcpRelay => context.metadata.serial_dhcp_relay,
        MenuFamily::DhcpLease => context.metadata.serial_dhcp_lease,
        MenuFamily::DhcpClient => context.metadata.serial_dhcp_client,
        MenuFamily::HotspotUserProfile => context.metadata.serial_hotspot_profile,
        MenuFamily::BgpInstanceClearing => context.metadata.serial_bgp_instance,
        MenuFamily::Ipv6RouteControls => context.metadata.serial_ipv6_route,
        MenuFamily::MplsLdpNeighbor => context.metadata.serial_neighbor,
        MenuFamily::LegacyMplsLocalBinding => context.metadata.serial_local_binding,
        MenuFamily::LegacyMplsRemoteBinding => context.metadata.serial_remote_binding,
        family => crate::schema_audit::menu_batch::family::software::ospf::serial_index(family)
            .map_or(SerialUnsetGrammar::Unknown, |index| {
                context.metadata.serial_routing_children[index]
            }),
    }
}

/// An actual clear transition requires a value different from the observed default.
fn differs_from_default(family: MenuFamily, field: &str, default: Option<&str>, probe: &str) -> bool {
    match default {
        Some(actual) => !family_wire_matches(family, field, actual, probe),
        None => !probe.is_empty(),
    }
}

/// Independent constructor fields and the cleared property must survive unchanged.
fn verify_peers(
    context: &Context<'_>,
    owned: &[String],
    field: &str,
    before: &[Row],
    rows: &[Row],
) -> Result<usize, CommandFailure> {
    let mut peer_assertions = 0;
    if matches!(
        context.family,
        MenuFamily::Bonding
            | MenuFamily::SixToFour
            | MenuFamily::Vpls
            | MenuFamily::WirelessAccessList
            | MenuFamily::DhcpLease
            | MenuFamily::DhcpClient
            | MenuFamily::IsisInstance
            | MenuFamily::LegacyBgpPeerClearing
            | MenuFamily::LegacyRouteVrfClearing
            | MenuFamily::LegacyBgpVplsClearing
            | MenuFamily::LegacyCiscoBgpVplsClearing
            | MenuFamily::LegacyRoutingFilterClearing
            | MenuFamily::LegacyPrefixListClearing
            | MenuFamily::UpnpInterfaceClearing
            | MenuFamily::CapsManAccessListClearing
            | MenuFamily::CapsManInterfaceClearing
            | MenuFamily::BridgeHostClearing
            | MenuFamily::TrafficRawPacketTemplate
            | MenuFamily::TrafficGeneratorStream
            | MenuFamily::Ipv6DhcpClientClearing
            | MenuFamily::WifiNetworkClearing
            | MenuFamily::WifiAccessListClearing
            | MenuFamily::WifiProvisioningClearing
            | MenuFamily::WifiMultiPassphraseClearing
            | MenuFamily::Ipv6RouteControls
            | MenuFamily::BgpConnectionClearing
            | MenuFamily::BgpInstanceClearing
            | MenuFamily::BgpTemplateClearing
            | MenuFamily::BfdConfigurationOrdering
            | MenuFamily::HotspotUserProfile
            | MenuFamily::DhcpRelay
            | MenuFamily::Ipv6Nd
    ) {
        for (index, peer) in owned.iter().enumerate().skip(1) {
            let fields =
                context
                    .attributes(index)
                    .into_iter()
                    .map(|(key, _)| key)
                    .chain([field, "comment", "mac-address"]);
            if !unchanged(before, rows, peer, fields) {
                return Err(context.mismatch("unset", "clearing changed the independent owned peer"));
            }
            peer_assertions += 1;
        }
    }
    Ok(peer_assertions)
}

/// Clearing an override can retain the active bond MAC; restore both observed defaults.
async fn restore_effective_mac(
    context: &mut Context<'_>,
    id: &str,
    field: &'static str,
    original: Option<&String>,
    before: &[Row],
    rows: &mut Vec<Row>,
) -> Result<(), CommandFailure> {
    if context.family == MenuFamily::Bonding
        && find(before, id).and_then(|row| row.get("mac-address"))
            != find(rows, id).and_then(|row| row.get("mac-address"))
    {
        // V6 and current v7 clear the configured override while retaining the active MAC.
        // Restore the effective address explicitly, then leave the override cleared again.
        let effective = find(before, id)
            .and_then(|row| row.get("mac-address"))
            .cloned()
            .ok_or_else(|| context.mismatch("unset", "original effective bond MAC is missing"))?;
        change(context, id, &[(field, effective.clone())]).await?;
        context
            .call("unset", &[("numbers", id.to_owned()), ("value-name", field.into())])
            .await?;
        *rows = context.read().await?;
        if find(rows, id).and_then(|row| row.get("mac-address")) != Some(&effective)
            || !find(rows, id).is_some_and(|row| match (original, row.get(field)) {
                (Some(original), Some(actual)) => wire_matches(field, actual, original),
                (None, actual) => actual.is_none_or(String::is_empty),
                (Some(original), None) => original.is_empty(),
            })
        {
            return Err(context.mismatch("unset", "effective bond MAC or cleared override was not restored"));
        }
    }
    Ok(())
}

/// Choose a property from the observed release grammar and its checked fixture value.
fn optional_property(
    context: &Context<'_>,
    static_mpls_grammar: SerialUnsetGrammar,
) -> Result<(&'static str, &'static str), CommandFailure> {
    Ok(
        if context.family == MenuFamily::DhcpRelay && context.version.starts_with("6.") {
            if static_mpls_grammar.property() != Some("relay-info-remote-id") {
                return Err(context.mismatch("unset", "legacy relay optional property was not advertised"));
            }
            ("relay-info-remote-id", "audit-batch-relay-remote-id")
        } else if context.family == MenuFamily::Ipv6RouteControls && context.version.starts_with("6.") {
            if static_mpls_grammar.property() != Some("distance") {
                return Err(context.mismatch("unset", "legacy IPv6 route CLI did not advertise distance clearing"));
            }
            ("distance", "9")
        } else if context.family == MenuFamily::BgpInstanceClearing && context.version.starts_with("6.") {
            if static_mpls_grammar.property() != Some("cluster-id") {
                return Err(context.mismatch("unset", "legacy BGP CLI did not advertise cluster-id clearing"));
            }
            ("cluster-id", "192.0.2.220")
        } else if context.family == MenuFamily::Vpls && context.version.starts_with("6.") {
            ("vpls-id", "64512:4242")
        } else if context.version.starts_with("6.")
            && crate::schema_audit::menu_batch::family::software::ospf::serial_index(context.family).is_some()
        {
            match static_mpls_grammar.property() {
                Some("comment") => ("comment", "audit-batch-before-unset"),
                Some("poll-interval") => ("poll-interval", "3m"),
                Some("cost") => ("cost", "42"),
                _ => {
                    return Err(context.mismatch(
                        "unset",
                        "legacy routing CLI did not advertise a modeled optional property",
                    ));
                }
            }
        } else if context.family == MenuFamily::SerialRemoteAccess {
            if context.version.starts_with("6.") {
                let property = context.metadata.serial_remote.property().ok_or_else(|| {
                    context.mismatch("unset", "v6 CLI did not advertise a modeled serial forwarding property")
                })?;
                (property, "192.0.2.200")
            } else if context.legacy_serial_access() {
                ("allowed-addresses", "192.0.2.200")
            } else {
                ("remote-addresses", "192.0.2.200")
            }
        } else if context.family == MenuFamily::Dot1xServer && context.version.starts_with("6.") {
            match context.metadata.serial_dot1x.property() {
                Some("guest-vlan-id") => ("guest-vlan-id", "4000"),
                Some("reject-vlan-id") => ("reject-vlan-id", "4000"),
                Some("reauth-timeout") => ("reauth-timeout", "2m"),
                Some("reauth-period") => ("reauth-period", "2m"),
                _ => {
                    return Err(context.mismatch("unset", "v6 CLI did not advertise a modeled optional dot1x property"));
                }
            }
        } else if context.family == MenuFamily::LegacyTeInterface && context.version.starts_with("6.") {
            match context.metadata.serial_te.property() {
                Some("affinity-exclude") => ("affinity-exclude", "1"),
                Some("comment") => ("comment", "audit-batch-before-unset"),
                Some("from-address") => ("from-address", "192.0.2.220"),
                Some("auto-bandwidth-avg-interval") => ("auto-bandwidth-avg-interval", "10m"),
                Some("primary-retry-interval") => ("primary-retry-interval", "2m"),
                _ => {
                    return Err(
                        context.mismatch("unset", "v6 CLI did not advertise a modeled optional tunnel property")
                    );
                }
            }
        } else if context.family == MenuFamily::LegacyTePath && context.version.starts_with("6.") {
            match context.metadata.serial_path.property() {
                Some("affinity-exclude") => ("affinity-exclude", "1"),
                Some("affinity-include-all") => ("affinity-include-all", "1"),
                Some("affinity-include-any") => ("affinity-include-any", "1"),
                Some("hops") => ("hops", "192.0.2.220:strict"),
                Some("comment") => ("comment", "audit-batch-before-unset"),
                Some("use-cspf") => ("use-cspf", "no"),
                _ => return Err(context.mismatch("unset", "v6 CLI did not advertise a modeled optional path property")),
            }
        } else if context.version.starts_with("6.")
            && matches!(
                context.family,
                MenuFamily::MplsLdpNeighbor | MenuFamily::LegacyMplsLocalBinding | MenuFamily::LegacyMplsRemoteBinding
            )
        {
            match static_mpls_grammar.property() {
                Some("comment") => ("comment", "audit-batch-before-unset"),
                Some("send-targeted") => ("send-targeted", "yes"),
                Some("transport") => ("transport", "192.0.2.220"),
                Some("label") => ("label", "alert"),
                Some("nexthop") => ("nexthop", "192.0.2.220"),
                Some("dst-address") => ("dst-address", "203.0.113.0/24"),
                _ => return Err(context.mismatch("unset", "v6 CLI did not advertise a modeled optional MPLS property")),
            }
        } else if context.family == MenuFamily::OspfInstance && context.version.starts_with("6.") {
            let property = context.metadata.serial_ospf_instance.property().ok_or_else(|| {
                context.mismatch("unset", "v6 OSPF CLI did not advertise a modeled optional property")
            })?;
            (property, "42")
        } else {
            context.family.unset_value()
        },
    )
}

/// The CLI exposes generic unset commands even when their property grammar has no alternatives.
async fn inspect_empty_unset_definition(context: &mut Context<'_>) -> Result<bool, CommandFailure> {
    Ok(empty_unset_definition(&inspect_unset_syntax(context).await?))
}

/// Read the exact property grammar before choosing an owned-row unset contract.
async fn inspect_unset_syntax(context: &mut Context<'_>) -> Result<Vec<ConsoleSyntax>, CommandFailure> {
    let path = format!(
        "{},unset,value-name",
        context.family.menu().trim_start_matches('/').replace('/', ",")
    );
    context.calls += 1;
    let raw = timeout(
        CALL_TIMEOUT,
        context.client.call(
            "/console/inspect",
            &[("request", Some("syntax")), ("path", Some(path.as_str()))],
        ),
    )
    .await
    .map_err(|_| context.mismatch("unset", "unset grammar inspection exceeded its deadline"))?
    .map_err(|error| crate::schema_audit::inventory::failure("/console/inspect", &error))?;
    let syntax = record::<ConsoleSyntax>(&mut context.report, context.version, "/console/inspect", &raw)
        .map_err(|_| context.mismatch("unset", "unset grammar could not be strictly decoded"))?;
    Ok(syntax)
}

/// A negative contract needs an exact advertised grammar, exact trap, and both owned rows unchanged.
async fn checked_rejection(context: &mut Context<'_>, owned: &[String]) -> Result<(), CommandFailure> {
    let before = context.read().await?;
    let attributes = [
        ("numbers", owned[0].clone()),
        ("value-name", "__audit_absent_property__".into()),
    ];
    match context.call("unset", &attributes).await {
        Err(error)
            if error.kind == CommandFailureKind::Trap
                && error.message.ends_with("input does not match any value of value-name") => {}
        Err(error) => return Err(error),
        Ok(_) => return Err(context.mismatch("unset", "empty grammar unexpectedly accepted an unknown property")),
    }
    let after = context.read().await?;
    for (index, id) in owned.iter().enumerate() {
        let fields = context
            .attributes(index)
            .into_iter()
            .map(|(field, _)| field)
            .chain(["comment"]);
        if !unchanged(&before, &after, id, fields) {
            return Err(context.mismatch("unset", "rejected unset changed an owned row or its independent peer"));
        }
    }
    let entry = context.entry("unset");
    entry.assertions += 2 + owned.len();
    entry.exercise = CommandExercise::CheckedRejection {
        assertions: entry.assertions,
    };
    Ok(())
}

/// Compare actual configuration values, not the original add arguments or volatile runtime counters.
fn unchanged<'a>(before: &[Row], after: &[Row], id: &str, fields: impl Iterator<Item = &'a str>) -> bool {
    let Some((before, after)) = find(before, id).zip(find(after, id)) else {
        return false;
    };
    fields.into_iter().all(|field| before.get(field) == after.get(field))
}

#[cfg(test)]
mod tests {
    use core::slice;

    use super::*;

    #[test]
    fn clear_probes_cannot_credit_same_default_or_equivalent_duration_text() {
        let family = MenuFamily::WifiNetworkClearing;
        assert!(!differs_from_default(
            family,
            "beacon-interval",
            Some("120ms"),
            "00:00:00.120"
        ));
        assert!(differs_from_default(family, "beacon-interval", Some("120ms"), "130ms"));
        assert!(!differs_from_default(
            MenuFamily::LegacyPrefixListClearing,
            "prefix-length",
            Some("24-28"),
            "24-28"
        ));
        assert!(!differs_from_default(family, "comment", None, ""));
        assert!(differs_from_default(family, "beacon-interval", None, "120ms"));
    }

    #[test]
    fn empty_definition_requires_the_exact_captured_grammar_shape() {
        let entry = ConsoleSyntax {
            kind: Some("syntax".into()),
            nonorm: Some(false),
            symbol_type: Some("definition".into()),
            nested: Some(0),
            ..ConsoleSyntax::default()
        };
        assert!(empty_unset_definition(slice::from_ref(&entry)));
        let mut explicit = entry.clone();
        explicit.symbol = Some(String::new());
        explicit.text = Some(String::new());
        assert!(empty_unset_definition(slice::from_ref(&explicit)));
        explicit.symbol = Some("ValueName".into());
        assert!(!empty_unset_definition(slice::from_ref(&explicit)));
        assert!(!empty_unset_definition(&[]));
        let mut advertised = entry.clone();
        advertised.text = Some("comment | ...".into());
        assert!(!empty_unset_definition(&[advertised]));
        let mut malformed = entry;
        malformed.kind = None;
        assert!(!empty_unset_definition(&[malformed]));
    }

    #[test]
    fn negative_state_contract_detects_changed_configuration_and_missing_rows() {
        let before = [Row::from([
            (".id".into(), "*1".into()),
            ("name".into(), "owned".into()),
        ])];
        assert!(unchanged(&before, &before, "*1", ["name", "comment"].into_iter()));
        let after = [Row::from([
            (".id".into(), "*1".into()),
            ("name".into(), "changed".into()),
        ])];
        assert!(!unchanged(&before, &after, "*1", ["name"].into_iter()));
        assert!(!unchanged(&before, &[], "*1", ["name"].into_iter()));
    }
}
