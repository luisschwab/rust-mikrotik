// SPDX-License-Identifier: MIT OR Apache-2.0

//! Traverse console menus and arguments without executing discovered mutations.

use std::collections::BTreeMap;
use std::collections::BTreeSet;

use mikrotik_common::serde::deserialize;
use mikrotik_qemu_runner::MikrotikDConfig;
use mikrotik_types::api::console::ConsoleNode;
use mikrotik_types::api::console::ConsoleNodeKind;
use mikrotik_types::api::console::ConsoleNodeRelation;
use mikrotik_types::api::console::ConsoleSyntax;
use serde::de::DeserializeOwned;

use super::CommandFailure;
use super::CommandFailureKind;
use super::CommandInventory;
use super::CommandOrigin;
use super::DiscoveryStatus;
use super::Probe;
use super::empty_coverage;

/// Guard against unexpected cycles or an unbounded metadata tree.
const MAX_MENUS: usize = 10_000;
/// Guard against recursively generated menu paths.
const MAX_DEPTH: usize = 32;

/// Enumerate every exposed menu and its commands, recording incomplete discovery.
pub(super) async fn discover(probe: &mut Probe<'_>, config: &MikrotikDConfig) -> CommandInventory {
    let mut inventory = CommandInventory {
        router: config.name.clone(),
        router_os_version: config.version.as_str().to_owned(),
        discovery: DiscoveryStatus::Complete,
        discovery_failures: Vec::new(),
        commands: Vec::new(),
    };
    let mut pending = vec![Vec::<String>::new()];
    let mut visited = BTreeSet::new();
    while let Some(path) = pending.pop() {
        if !visited.insert(path.clone()) {
            continue;
        }
        if visited.len() > MAX_MENUS || path.len() > MAX_DEPTH {
            inventory.discovery_failures.push(CommandFailure {
                command: inspect_label("child", &path),
                kind: CommandFailureKind::TraversalLimit,
                message: format!("discovery exceeds {MAX_MENUS} menus or {MAX_DEPTH} levels"),
            });
            break;
        }
        let children = match inspect::<ConsoleNode>(probe, "child", &path).await {
            Ok(children) => children,
            Err(error) => {
                if path.is_empty() && error.kind == CommandFailureKind::Unsupported {
                    inventory.discovery = DiscoveryStatus::Unsupported;
                    inventory.discovery_failures.push(error);
                    return inventory;
                }
                inventory.discovery_failures.push(error);
                continue;
            }
        };
        let mut commands = Vec::new();
        let mut properties = BTreeSet::new();
        for child in children
            .into_iter()
            .filter(|node| node.relation == ConsoleNodeRelation::Child)
        {
            if child.name.is_empty() || child.name == ".." || child.name == "/" {
                continue;
            }
            let mut child_path = path.clone();
            child_path.push(child.name.clone());
            match child.node_type {
                ConsoleNodeKind::Dir | ConsoleNodeKind::Path => pending.push(child_path),
                ConsoleNodeKind::Cmd => {
                    let mut coverage = empty_coverage(format!("/{}", child_path.join("/")), CommandOrigin::Discovered);
                    match inspect::<ConsoleNode>(probe, "child", &child_path).await {
                        Ok(arguments) => coverage.arguments = argument_names(arguments),
                        Err(error) => inventory.discovery_failures.push(error),
                    }
                    if child.name == "get" && coverage.arguments.contains("value-name") {
                        child_path.push("value-name".to_owned());
                        match inspect::<ConsoleSyntax>(probe, "syntax", &child_path).await {
                            Ok(syntax) => properties = property_names(syntax),
                            Err(error) => inventory.discovery_failures.push(error),
                        }
                    }
                    commands.push(coverage);
                }
                ConsoleNodeKind::Arg => {}
            }
        }
        for command in &mut commands {
            if command.command.ends_with("/print") || command.command.ends_with("/get") {
                command.readable_properties.clone_from(&properties);
            }
        }
        inventory.commands.extend(commands);
    }
    if !inventory.discovery_failures.is_empty() {
        inventory.discovery = DiscoveryStatus::Incomplete;
    }
    // A command may be reachable through multiple console menu aliases.
    inventory.commands = inventory
        .commands
        .into_iter()
        .map(|entry| (entry.command.clone(), entry))
        .collect::<BTreeMap<_, _>>()
        .into_values()
        .collect();
    inventory
}

/// Extract only arguments of the requested command, excluding its self row.
fn argument_names(nodes: Vec<ConsoleNode>) -> BTreeSet<String> {
    nodes
        .into_iter()
        .filter(|node| node.relation == ConsoleNodeRelation::Child && node.node_type == ConsoleNodeKind::Arg)
        .map(|node| node.name)
        .collect()
}

/// Extract named property alternatives, excluding grammar definitions and prose.
fn property_names(syntax: Vec<ConsoleSyntax>) -> BTreeSet<String> {
    syntax
        .into_iter()
        .filter(|entry| entry.symbol_type.as_deref() == Some("explanation"))
        .filter_map(|entry| entry.symbol)
        .filter(|symbol| !symbol.starts_with('<') && symbol != "about")
        .collect()
}

/// Inspect one exact metadata path and decode its typed rows.
async fn inspect<T: DeserializeOwned>(
    probe: &mut Probe<'_>,
    request: &str,
    path: &[String],
) -> Result<Vec<T>, CommandFailure> {
    let joined = path.join(",");
    let label = inspect_label(request, path);
    let rows = probe
        .call(
            "/console/inspect",
            &[("request", Some(request)), ("path", Some(&joined))],
        )
        .await
        .map_err(|mut failure| {
            failure.command.clone_from(&label);
            failure
        })?;
    rows.iter()
        .map(|row| {
            deserialize(row).map_err(|error| CommandFailure {
                command: label.clone(),
                kind: CommandFailureKind::Decoding,
                message: error.to_string(),
            })
        })
        .collect()
}

/// Include the exact inspection request in failures rather than only its API path.
fn inspect_label(request: &str, path: &[String]) -> String {
    format!("/console/inspect request={request} path={}", path.join(","))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn metadata_distinguishes_arguments_and_readable_property_candidates() {
        let nodes = serde_json::from_value(json!([
            {"type":"self","name":"set","node-type":"cmd"},
            {"type":"child","name":"address","node-type":"arg"},
            {"type":"child","name":"disabled","node-type":"arg"}
        ]))
        .unwrap();
        assert_eq!(
            argument_names(nodes),
            BTreeSet::from(["address".to_owned(), "disabled".to_owned()])
        );
        let syntax = serde_json::from_value(json!([
            {"type":"syntax","symbol":"ValueName","symbol-type":"definition","nested":"0"},
            {"type":"syntax","symbol":"actual-interface","symbol-type":"explanation","nested":"2"},
            {"type":"syntax","symbol":"about","symbol-type":"explanation","nested":"2"},
            {"type":"syntax","symbol":"<number>","symbol-type":"explanation","nested":"1"}
        ]))
        .unwrap();
        assert_eq!(property_names(syntax), BTreeSet::from(["actual-interface".to_owned()]));
        assert_eq!(
            inspect_label("child", &["ip".to_owned(), "address".to_owned()]),
            "/console/inspect request=child path=ip,address"
        );
    }
}
