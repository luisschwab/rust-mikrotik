// SPDX-License-Identifier: MIT OR Apache-2.0

//! Ordered row transitions and compatible field batches.

use std::collections::BTreeSet;

use mikrotik_types::primitives::BridgePortPriority;
use mikrotik_types::primitives::WirelessMhz;

use super::Context;
use super::family_wire_matches;
use super::find;
use super::matches_fields;
use crate::schema_audit::inventory::ArgumentProbeFailure;
use crate::schema_audit::inventory::CommandExercise;
use crate::schema_audit::inventory::CommandFailure;
use crate::schema_audit::inventory::CommandFailureKind;
use crate::schema_audit::inventory::PropertyProbeFailure;
use crate::schema_audit::menu_batch::MenuFamily;
use crate::schema_audit::menu_batch::family::software::dude;
use crate::schema_audit::scalar_wire::bfd_milliseconds_match;
use crate::schema_audit::scalar_wire::nd_prefix_list_matches;
use crate::schema_audit::scalar_wire::vpls_id_matches;

/// Resetting a moved rule can wedge older v7 routing processes. Verify its reset
/// before changing ordering metadata while retaining the same operation assertions.
pub(super) const fn sequence(family: MenuFamily) -> &'static [&'static str] {
    if matches!(family, MenuFamily::RoutingRule) {
        &[
            "monitor-slaves",
            "get",
            "set",
            "unset",
            "comment",
            "enable",
            "disable",
            "reset",
            "move",
            "reset-mac-address",
            "pause",
            "resume",
        ]
    } else {
        &[
            "monitor-slaves",
            "get",
            "set",
            "unset",
            "comment",
            "enable",
            "disable",
            "move",
            "reset",
            "reset-mac-address",
            "pause",
            "resume",
        ]
    }
}

/// Keep dependent operations within the menu ordered.
pub(super) async fn exercise(
    context: &mut Context<'_>,
    operation: &str,
    owned: &[String],
) -> Result<(), CommandFailure> {
    let id = &owned[0];
    match operation {
        "monitor-slaves" => super::bonding_monitor::exercise(context, owned).await,
        "get" => getters(context, id).await,
        "pause" | "resume" if context.family == MenuFamily::KidControl => {
            super::pause::exercise(context, operation, owned).await
        }
        "comment"
            if matches!(
                context.family,
                MenuFamily::ScriptEnvironment
                    | MenuFamily::Ipv6Nd
                    | MenuFamily::NtpKey
                    | MenuFamily::IpsecPolicyGroup
                    | MenuFamily::GraphingInterface
                    | MenuFamily::GraphingQueue
                    | MenuFamily::GraphingResource
                    | MenuFamily::Socksify
            ) || dude::matches(context.family)
                || (matches!(context.family, MenuFamily::SocksAccess | MenuFamily::NdPrefix)
                    && context.version.starts_with("6.")) =>
        {
            super::ignored_comment::exercise(context, owned).await
        }
        "reset-mac-address" => super::ethernet::reset_mac(context, owned).await,
        "reset" if matches!(context.family, MenuFamily::IpsecRsaKey | MenuFamily::LegacyIpsecRsaKey) => {
            super::ipsec_keys::reset(context, owned).await
        }
        "reset" => super::reset::exercise(context, owned).await,
        "set" => setters(context, owned).await,
        "unset" => super::unset::exercise(context, owned).await,
        "enable" | "disable"
            if matches!(
                context.family,
                MenuFamily::WifiAaa | MenuFamily::WifiSteering | MenuFamily::WifiInterworking
            ) =>
        {
            super::profile_toggle::exercise(context, operation, owned).await
        }
        "enable" | "disable" if context.family == MenuFamily::IpsecModeConfig => {
            super::ignored_disabled::exercise(context, operation, owned).await
        }
        "enable" | "disable" if !context.supports_disabled() => {
            // An explicit absent-command reply can close this version's candidate;
            // a successful no-op cannot prove a state transition without a flag.
            context.call(operation, &[("numbers", owned[0].clone())]).await?;
            Err(context.mismatch(operation, "operation completed without an observable disabled state"))
        }
        "enable" if context.family == MenuFamily::SerialPppServer => unassigned_server_rejection(context, owned).await,
        "comment" | "enable" | "disable" => {
            let (field, expected) = match operation {
                "comment" => ("comment", "audit-batch-comment"),
                "enable" => ("disabled", "no"),
                _ => ("disabled", "yes"),
            };
            if operation != "comment" {
                let opposite = if expected == "yes" { "no" } else { "yes" };
                change(context, id, &[(field, opposite.into())]).await?;
            }
            let mut attributes = vec![("numbers", id.clone())];
            if operation == "comment" {
                attributes.push((field, expected.into()));
            }
            context.call(operation, &attributes).await?;
            let rows = context.read().await?;
            if !matches_fields(context.family, &rows, id, &[(field, expected.into())]) {
                return Err(context.mismatch(operation, "changed field does not match its postcondition"));
            }
            context.mutation(operation, 1, attributes.iter().map(|(key, _)| *key));
            Ok(())
        }
        "move" => super::ordering::exercise(context, owned).await,
        _ => Ok(()),
    }
}

/// Apply the release's real setter dialect and menu-specific independent-row contracts.
async fn setters(context: &mut Context<'_>, owned: &[String]) -> Result<(), CommandFailure> {
    if matches!(context.family, MenuFamily::IpsecRsaKey | MenuFamily::LegacyIpsecRsaKey) {
        return super::ipsec_keys::rename(context, owned).await;
    }
    let id = &owned[0];
    let mut changes = context.family.changes();
    if matches!(context.family, MenuFamily::SocksAccess | MenuFamily::NdPrefix) && context.version.starts_with("6.") {
        // V6 accepts comments but exposes an empty getter and omits them from rows.
        changes.retain(|(field, _)| *field != "comment");
    }
    if context.family == MenuFamily::SerialRemoteAccess && !context.legacy_serial_access() {
        for (field, value) in &mut changes {
            if *field == "protocol" {
                *value = "tcp-server".into();
            }
        }
    }
    if context.family == MenuFamily::MplsTePath {
        for (field, value) in &mut changes {
            if *field == "hops" {
                *value = value.replace(":strict", "/strict");
            }
        }
    }
    if !context.supports_disabled() {
        changes.retain(|(field, _)| *field != "disabled");
    }
    change(context, id, &changes).await?;
    super::nd::exercise(context, owned).await?;
    super::mpls::labels(context, owned).await?;
    super::community_lists::exercise(context, owned).await
}

/// Batch compatible fields; split a rejected batch to retain each argument failure.
pub(super) async fn change(
    context: &mut Context<'_>,
    id: &str,
    changes: &[(&'static str, String)],
) -> Result<(), CommandFailure> {
    let mut attributes = vec![("numbers", id.to_owned())];
    attributes.extend_from_slice(changes);
    match context.call("set", &attributes).await {
        Ok(_) => {
            let rows = context.read().await?;
            if !matches_fields(context.family, &rows, id, changes) {
                let fields = changes
                    .iter()
                    .filter(|(field, expected)| {
                        !matches_fields(context.family, &rows, id, &[(*field, expected.clone())])
                    })
                    .map(|(field, _)| *field)
                    .collect::<Vec<_>>()
                    .join(", ");
                return Err(context.mismatch("set", &format!("fields did not match their postconditions: {fields}")));
            }
            context.mutation("set", changes.len(), attributes.iter().map(|(key, _)| *key));
            Ok(())
        }
        Err(batch_error) if changes.len() > 1 && batch_error.kind == CommandFailureKind::Trap => {
            let mut last_failure = None;
            for (field, value) in changes {
                let fields = [("numbers", id.to_owned()), (*field, value.clone())];
                let result = async {
                    context.call("set", &fields).await?;
                    let rows = context.read().await?;
                    if matches_fields(context.family, &rows, id, &[(*field, value.clone())]) {
                        Ok(())
                    } else {
                        Err(context.mismatch("set", "individual field did not match its postcondition"))
                    }
                }
                .await;
                match result {
                    Ok(()) => context.mutation("set", 1, ["numbers", *field]),
                    Err(error) => {
                        context.entry("set").argument_failures.push(ArgumentProbeFailure {
                            argument: (*field).into(),
                            kind: error.kind,
                        });
                        last_failure = Some(error);
                    }
                }
            }
            last_failure.map_or(Ok(()), Err)
        }
        Err(error) => Err(error),
    }
}

/// Stable fixture properties get individual scalar comparisons, without saving values.
async fn getters(context: &mut Context<'_>, id: &str) -> Result<(), CommandFailure> {
    let rows = context.read().await?;
    let row = find(&rows, id).ok_or_else(|| context.mismatch("get", "owned row is absent"))?;
    let properties: BTreeSet<_> = context
        .attributes(0)
        .into_iter()
        .map(|(key, _)| key)
        .chain(["comment"])
        .chain((context.family == MenuFamily::UserGroup).then_some("policy"))
        .collect();
    let family = context.family;
    for property in properties {
        let Some(printed) = row.get(property) else {
            continue;
        };
        let result = context
            .call("get", &[("number", id.to_owned()), ("value-name", property.into())])
            .await;
        let entry = context.entry("get");
        match result {
            Ok(result) => match result.completion.get("ret") {
                Some(value) => {
                    entry.returned_properties.insert(property.into());
                    if getter_matches(family, property, value, printed) {
                        entry.verified_properties.insert(property.into());
                    } else {
                        entry.property_failures.push(PropertyProbeFailure {
                            property: property.into(),
                            kind: CommandFailureKind::ValueMismatch,
                        });
                    }
                }
                None => entry.property_failures.push(PropertyProbeFailure {
                    property: property.into(),
                    kind: CommandFailureKind::MissingScalar,
                }),
            },
            Err(error) => entry.property_failures.push(PropertyProbeFailure {
                property: property.into(),
                kind: error.kind,
            }),
        }
    }
    let entry = context.entry("get");
    if entry.verified_properties.is_empty() {
        return Err(context.mismatch("get", "no scalar getter matched the owned row"));
    }
    if !entry.property_failures.is_empty() {
        return Err(context.mismatch(
            "get",
            "one or more scalar getters failed their typed readback comparison",
        ));
    }
    entry.assertions = entry.verified_properties.len();
    entry.exercise = CommandExercise::Read {
        rows: entry.returned_properties.len(),
    };
    Ok(())
}

/// A getter's numeric encoding can differ from a setter's unit; compare its domain before textual equality.
fn getter_matches(family: MenuFamily, property: &str, scalar: &str, printed: &str) -> bool {
    if family == MenuFamily::Ipv6Nd && property == "pref64" {
        return nd_prefix_list_matches("/ipv6/nd/get", property, scalar, printed);
    }
    if family == MenuFamily::WirelessChannel && matches!(property, "frequency" | "width") {
        // Legacy channel getters return integer kHz while print and set use MHz.
        return scalar
            .parse::<u64>()
            .ok()
            .zip(printed.parse::<WirelessMhz>().ok())
            .is_some_and(|(actual, expected)| actual == expected.as_kilohertz());
    }
    if family == MenuFamily::Vpls && property == "vpls-id" {
        return vpls_id_matches("/interface/vpls/get", property, scalar, printed);
    }
    if family == MenuFamily::BridgePort && property == "priority" {
        let actual = scalar.parse::<BridgePortPriority>().ok().or_else(|| {
            scalar
                .parse::<u8>()
                .ok()
                .and_then(|value| BridgePortPriority::new(value).ok())
        });
        return actual
            .zip(printed.parse::<BridgePortPriority>().ok())
            .is_some_and(|(actual, expected)| actual == expected);
    }
    if family == MenuFamily::LegacyBfdInterface && matches!(property, "interval" | "min-rx") {
        return bfd_milliseconds_match(scalar, printed);
    }
    family_wire_matches(family, property, scalar, printed)
}

/// An unassigned serial listener must reject activation and preserve both owned rows.
/// This covers the software prerequisite failure, not activation on a physical port.
async fn unassigned_server_rejection(context: &mut Context<'_>, owned: &[String]) -> Result<(), CommandFailure> {
    let before = context.read().await?;
    for id in owned {
        if !matches_fields(
            context.family,
            &before,
            id,
            &[("port", "*FFFFFFFF".into()), ("disabled", "yes".into())],
        ) {
            return Err(context.mismatch("enable", "serial listener is not disabled with an unassigned port"));
        }
    }
    match context.call("enable", &[("numbers", owned[0].clone())]).await {
        Err(error)
            if error.kind == CommandFailureKind::Trap
                && error.message.ends_with("failure: can't enable - port is not specified") => {}
        Err(error) => return Err(error),
        Ok(_) => return Err(context.mismatch("enable", "unassigned serial listener unexpectedly enabled")),
    }
    let after = context.read().await?;
    for id in owned {
        if find(&before, id)
            .zip(find(&after, id))
            .is_none_or(|(before, after)| before != after)
        {
            return Err(context.mismatch("enable", "rejected activation changed an owned serial listener"));
        }
    }
    let entry = context.entry("enable");
    entry.assertions += 1 + owned.len() * 2;
    entry.exercise = CommandExercise::CheckedRejection {
        assertions: entry.assertions,
    };
    entry.verified_arguments.insert("numbers".into());
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn native_wireless_channel_getters_preserve_khz_units_and_fractional_precision() {
        let captures: Vec<serde_json::Value> =
            serde_json::from_str(include_str!("../../../../tests/fixtures/chr-wireless-mhz-getters.json")).unwrap();
        assert_eq!(captures.len(), 6);
        for capture in captures {
            assert_eq!(capture["router_os_version"], "6.49.20");
            assert_eq!(capture["command"], "/interface/wireless/channels/get");
            let property = capture["property"].as_str().unwrap();
            let scalar = capture["scalar"].as_str().unwrap();
            let printed = capture["printed"].as_str().unwrap();
            assert!(getter_matches(MenuFamily::WirelessChannel, property, scalar, printed));
            assert!(!getter_matches(MenuFamily::WirelessChannel, property, printed, printed));
            assert!(!getter_matches(
                MenuFamily::WirelessChannel,
                property,
                "invalid",
                printed
            ));
            assert!(!getter_matches(MenuFamily::WirelessChannel, "name", scalar, printed));
            assert!(!getter_matches(MenuFamily::WifiChannel, property, scalar, printed));
        }
        assert!(super::super::family_wire_matches(
            MenuFamily::WirelessAccessList,
            "forwarding",
            "false",
            "no"
        ));
        assert!(!super::super::family_wire_matches(
            MenuFamily::WirelessAccessList,
            "forwarding",
            "true",
            "no"
        ));
        assert!(!super::super::family_wire_matches(
            MenuFamily::WirelessAccessList,
            "comment",
            "false",
            "no"
        ));
    }
    use super::MenuFamily;
    use super::getter_matches;

    #[test]
    fn vpls_fixture_getters_use_the_existing_endpoint_scoped_clock_decoder() {
        assert!(getter_matches(MenuFamily::Vpls, "vpls-id", "384w00:22:00", "64512:22"));
        assert!(getter_matches(MenuFamily::Vpls, "vpls-id", "64512:22", "64512:22"));
        assert!(!getter_matches(MenuFamily::Vpls, "vpls-id", "384w00:23:00", "64512:22"));
        assert!(!getter_matches(MenuFamily::Vpls, "comment", "384w00:22:00", "64512:22"));
    }

    #[test]
    fn bridge_priority_getters_compare_numeric_domains_without_coercing_other_fields() {
        assert!(getter_matches(MenuFamily::BridgePort, "priority", "128", "0x80"));
        assert!(getter_matches(MenuFamily::BridgePort, "priority", "0x80", "0x80"));
        assert!(!getter_matches(MenuFamily::BridgePort, "priority", "80", "0x80"));
        assert!(!getter_matches(MenuFamily::BridgePort, "priority", "129", "0x80"));
        assert!(!getter_matches(MenuFamily::BridgePort, "comment", "128", "0x80"));
        assert!(!getter_matches(MenuFamily::Bridge, "priority", "128", "0x80"));
    }

    #[test]
    fn bfd_getters_compare_units_before_equal_wire_text() {
        for property in ["interval", "min-rx"] {
            assert!(!getter_matches(MenuFamily::LegacyBfdInterface, property, "1", "1"));
            assert!(getter_matches(MenuFamily::LegacyBfdInterface, property, "1000", "1"));
            assert!(getter_matches(MenuFamily::LegacyBfdInterface, property, "200", "0.2"));
        }
        assert!(getter_matches(MenuFamily::LegacyBfdInterface, "multiplier", "3", "3"));
    }
}
