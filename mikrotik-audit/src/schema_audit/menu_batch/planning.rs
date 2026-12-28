// SPDX-License-Identifier: MIT OR Apache-2.0

//! Validate and prepare menu and resource plans.

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::collections::VecDeque;
use std::io;
use std::path::PathBuf;

use mikrotik_client::Client;
use mikrotik_qemu_runner::ScenarioConfig;

use super::super::inventory::serial_unset_grammars;
use super::FamilyMetadata;
use super::MenuBatchOptions;
use super::MenuFamily;
use super::family;
use super::resource_grammar::SerialUnsetGrammar;
use crate::Error;
use crate::Result;

/// Reject incompatible resource geometry before any guest is started.
pub(super) fn validate(config: &ScenarioConfig, options: &MenuBatchOptions) -> Result<()> {
    if config.devices.len() != 1
        || !config.links.is_empty()
        || options.concurrency.get() > 16
        || options
            .families
            .iter()
            .any(|family| family.settings_values().is_some() || *family == MenuFamily::Ethernet)
            && !config.devices[0].bootstrap.is_empty()
    {
        return Err(Error::Io(io::Error::other(
            "menu batch needs one owned guest, no links, 1..=16 sessions; singleton contracts and built-in resources require no bootstrap",
        )));
    }
    if config.devices[0].version.as_str().starts_with("6.")
        && options
            .families
            .iter()
            .any(|family| family.menu().starts_with("/ipv6/"))
        && !config.devices[0].bootstrap.is_empty()
    {
        return Err(Error::Io(io::Error::other(
            "v6 IPv6 activation requires a fresh owned guest without bootstrap state",
        )));
    }
    if options.families.iter().any(|family| {
        matches!(
            family,
            MenuFamily::Ethernet
                | MenuFamily::DhcpClient
                | MenuFamily::Ipv6DhcpClientClearing
                | MenuFamily::UpnpInterfaceClearing
                | MenuFamily::LegacyRouteVrfClearing
                | MenuFamily::NdPrefix
                | MenuFamily::Dot1xServer
                | MenuFamily::MplsTeInterface
                | MenuFamily::MplsInterface
                | MenuFamily::MplsLdpInterface
                | MenuFamily::RomonPort
                | MenuFamily::OspfInterfaceTemplate
                | MenuFamily::OspfStaticNeighbor
        )
    }) && config.devices[0].isolated_ethernet_ports() == 0
    {
        return Err(Error::Io(io::Error::other(
            "Ethernet and ND prefix contracts require an isolated ether2",
        )));
    }
    if options.families.iter().any(|family| {
        matches!(
            family,
            MenuFamily::LegacyBfdInterface
                | MenuFamily::BfdConfigurationOrdering
                | MenuFamily::DhcpClient
                | MenuFamily::Ipv6DhcpClientClearing
                | MenuFamily::UpnpInterfaceClearing
                | MenuFamily::LegacyRouteVrfClearing
                | MenuFamily::Bonding
                | MenuFamily::BridgePort
                | MenuFamily::Dot1xClient
                | MenuFamily::BridgeMstOverride
                | MenuFamily::Gmp
                | MenuFamily::IsisInterfaceTemplate
                | MenuFamily::Macsec
                | MenuFamily::GraphingInterface
                | MenuFamily::TrafficGeneratorPort
                | MenuFamily::TrafficPacketTemplate
                | MenuFamily::TrafficRawPacketTemplate
                | MenuFamily::TrafficGeneratorStream
        )
    }) && config.devices[0].isolated_ethernet_ports() < 2
    {
        return Err(Error::Io(io::Error::other(
            "interface fixtures and traffic templates require isolated ether2 and ether3",
        )));
    }
    Ok(())
}

/// Inspect only unresolved resource grammars, avoiding unrelated CLI queries on retries.
pub(super) fn serial_menu_plans(version: &str, pending: &VecDeque<(MenuFamily, BTreeSet<String>)>) -> Vec<MenuFamily> {
    if !version.starts_with("6.") {
        return Vec::new();
    }
    pending
        .iter()
        .filter(|(family, _)| {
            matches!(
                family,
                MenuFamily::Ethernet
                    | MenuFamily::DhcpClient
                    | MenuFamily::HotspotUserProfile
                    | MenuFamily::BgpInstanceClearing
                    | MenuFamily::Ipv6RouteControls
                    | MenuFamily::DhcpRelay
                    | MenuFamily::DhcpLease
                    | MenuFamily::Vpls
                    | MenuFamily::Dot1xServer
                    | MenuFamily::SerialRemoteAccess
                    | MenuFamily::LegacyTeInterface
                    | MenuFamily::LegacyTePath
                    | MenuFamily::MplsLdpNeighbor
                    | MenuFamily::LegacyMplsLocalBinding
                    | MenuFamily::LegacyMplsRemoteBinding
                    | MenuFamily::OspfInstance
            ) || family::software::ospf::serial_index(*family).is_some()
                || family::legacy_clearing::serial_choice(*family).is_some()
        })
        .filter(|(_, operations)| operations.contains("unset"))
        .map(|(family, _)| *family)
        .collect()
}

/// Use a temporary local-console account, then remove it before menu workers run.
pub(super) async fn inspect_resource_grammar(
    client: &Client,
    socket: PathBuf,
    menus: &[MenuFamily],
) -> Result<FamilyMetadata> {
    const USER: &str = "audit-batch-serial-help";
    const PASSWORD: &str = "temporary-owned-help";
    let added = client
        .call_with_completion(
            "/user/add",
            &[
                ("name", Some(USER)),
                ("group", Some("full")),
                ("password", Some(PASSWORD)),
            ],
        )
        .await?;
    let id = added
        .completion
        .get("ret")
        .ok_or_else(|| Error::Io(io::Error::other("temporary console user ID missing")))?;
    let grammar = serial_unset_grammars(
        socket,
        USER.into(),
        PASSWORD.into(),
        menus.iter().map(|menu| menu.menu().into()).collect(),
    )
    .await;
    client.call("/user/remove", &[("numbers", Some(id))]).await?;
    let grammar = grammar
        .map_err(|message| Error::Io(io::Error::other(format!("local resource unset CLI grammar: {message}"))))?;
    resource_metadata(menus, grammar)
}

/// Map only exact observed console properties into the fixture grammar.
pub(super) fn resource_metadata(
    menus: &[MenuFamily],
    mut grammar: BTreeMap<String, BTreeSet<String>>,
) -> Result<FamilyMetadata> {
    let mut metadata = FamilyMetadata::default();
    for menu in menus {
        let properties = grammar
            .remove(menu.menu())
            .ok_or_else(|| Error::Io(io::Error::other(format!("{} unset grammar missing", menu.menu()))))?;
        tracing::info!(menu = menu.menu(), unset_properties = ?properties, "inspected local CLI property grammar");
        if let Some((index, candidates)) = family::legacy_clearing::serial_choice(*menu) {
            metadata.serial_legacy_clearing[index] = SerialUnsetGrammar::observed(&properties, candidates);
            continue;
        }
        if let Some(index) = family::software::ospf::serial_index(*menu) {
            metadata.serial_routing_children[index] =
                SerialUnsetGrammar::observed(&properties, &["comment", "poll-interval", "cost"]);
            continue;
        }
        match menu {
            MenuFamily::DhcpClient => {
                metadata.serial_dhcp_client = SerialUnsetGrammar::observed(&properties, &["dhcp-options"]);
            }
            MenuFamily::Ipv6RouteControls => {
                metadata.serial_ipv6_route = SerialUnsetGrammar::observed(&properties, &["distance"]);
            }
            MenuFamily::BgpInstanceClearing => {
                metadata.serial_bgp_instance =
                    SerialUnsetGrammar::observed(&properties, &["cluster-id", "confederation"]);
            }
            MenuFamily::HotspotUserProfile => {
                metadata.serial_hotspot_profile = SerialUnsetGrammar::observed(&properties, &["idle-timeout"]);
            }
            MenuFamily::DhcpRelay => {
                metadata.serial_dhcp_relay = SerialUnsetGrammar::observed(&properties, &["relay-info-remote-id"]);
            }
            MenuFamily::DhcpLease => {
                metadata.serial_dhcp_lease = SerialUnsetGrammar::observed(&properties, &["insert-queue-before"]);
            }
            MenuFamily::Vpls => {
                metadata.serial_vpls = if properties == BTreeSet::from(["vpls-id".into()]) {
                    SerialUnsetGrammar::Property("vpls-id")
                } else {
                    SerialUnsetGrammar::Unmodeled
                };
            }
            MenuFamily::OspfInstance => {
                metadata.serial_ospf_instance = SerialUnsetGrammar::observed(&properties, &["domain-tag"]);
            }
            MenuFamily::Ethernet => metadata.serial_empty_unset = properties.is_empty(),
            MenuFamily::Dot1xServer => {
                metadata.serial_dot1x = SerialUnsetGrammar::observed(
                    &properties,
                    &["guest-vlan-id", "reject-vlan-id", "reauth-timeout", "reauth-period"],
                );
            }
            MenuFamily::SerialRemoteAccess => {
                metadata.serial_remote =
                    SerialUnsetGrammar::observed(&properties, &["local-address", "allowed-addresses"]);
            }
            MenuFamily::LegacyTeInterface => {
                metadata.serial_te = SerialUnsetGrammar::observed(
                    &properties,
                    &[
                        "affinity-exclude",
                        "comment",
                        "from-address",
                        "auto-bandwidth-avg-interval",
                        "primary-retry-interval",
                    ],
                );
            }
            MenuFamily::LegacyTePath => {
                metadata.serial_path = SerialUnsetGrammar::observed(
                    &properties,
                    &[
                        "affinity-exclude",
                        "affinity-include-all",
                        "affinity-include-any",
                        "hops",
                        "comment",
                        "use-cspf",
                    ],
                );
            }
            MenuFamily::MplsLdpNeighbor => {
                metadata.serial_neighbor =
                    SerialUnsetGrammar::observed(&properties, &["comment", "send-targeted", "transport"]);
            }
            MenuFamily::LegacyMplsLocalBinding => {
                metadata.serial_local_binding =
                    SerialUnsetGrammar::observed(&properties, &["comment", "label", "dst-address"]);
            }
            MenuFamily::LegacyMplsRemoteBinding => {
                metadata.serial_remote_binding =
                    SerialUnsetGrammar::observed(&properties, &["comment", "label", "nexthop", "dst-address"]);
            }
            _ => unreachable!("serial_menu_plans selects only resource unset grammars"),
        }
    }
    Ok(metadata)
}
