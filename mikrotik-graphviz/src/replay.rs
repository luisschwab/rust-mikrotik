// SPDX-License-Identifier: MIT OR Apache-2.0

//! Database-independent frozen topology inputs for offline rendering.

use core::net::IpAddr;
use core::net::SocketAddr;

use mikrotik_types::device::DeviceRole;
use mikrotik_types::device::RouterOsSnapshot;
use mikrotik_types::topology::InferredDevice;
use mikrotik_types::topology::InferredDeviceFailure;
use mikrotik_types::topology::NetworkNode;
use mikrotik_types::topology::NetworkNodeStatus;
use serde::Deserialize;
use serde::Serialize;

use crate::graph::build_graph;
use crate::graph::model::NetworkGraph;
use crate::snapshot::GraphSnapshot;

/// Latest inventory snapshot with its durable identity.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplayDevice {
    /// Durable inventory serial, which takes precedence over snapshot metadata.
    pub serial: String,
    /// Collection address.
    pub target_address: SocketAddr,
    /// Additional management identities.
    pub management_addresses: Vec<IpAddr>,
    /// Stored device kind.
    pub device_kind: Option<String>,
    /// Typed snapshot; secret fields remain omitted during serialization.
    pub snapshot: RouterOsSnapshot,
}

/// Recorded collection failure, retained in offline and live graphs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplayFailure {
    /// Collection target.
    pub target_address: String,
    /// Normalized collection diagnostic.
    pub message: String,
    /// Inventory name when available.
    pub name: Option<String>,
}

/// Portable topology-only export; no database or crawler dependency.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopologyReplay {
    /// Latest inventory snapshots.
    pub devices: Vec<ReplayDevice>,
    /// Current recorded failures.
    pub failures: Vec<ReplayFailure>,
    /// Crawler seeds, used only for existing styling.
    pub seeds: Vec<String>,
}

impl TopologyReplay {
    /// Build the same graph identities and failure overlays used by fleet.
    #[must_use]
    pub fn into_graph(self) -> NetworkGraph {
        let snapshots = self.devices.into_iter().map(|device| {
            let mut snapshot = device.snapshot;
            snapshot.system.routerboard.serial_number = Some(device.serial);
            GraphSnapshot {
                target_address: device.target_address,
                management_addresses: device.management_addresses,
                role: match device.device_kind.as_deref() {
                    Some("switch") => DeviceRole::Switch,
                    Some("radio") => DeviceRole::Radio,
                    _ => DeviceRole::Unknown,
                },
                snapshot,
            }
        });
        let mut graph = build_graph(snapshots, []);
        add_collection_failures_to_graph(
            &mut graph,
            self.failures
                .into_iter()
                .map(|f| (f.target_address, f.message, f.name))
                .collect(),
        );
        graph
    }
}

/// Overlay failures without removing successfully collected topology data.
pub fn add_collection_failures_to_graph(graph: &mut NetworkGraph, failures: Vec<(String, String, Option<String>)>) {
    for (address, message, stored_name) in failures {
        let management_address = address.parse::<SocketAddr>().ok().map(|value| value.ip());
        let matching_key = graph.node_key_for_target_address(&address).cloned().or_else(|| {
            management_address.and_then(|management_address| {
                graph.nodes.iter().find_map(|node| {
                    (node.inferred.as_ref().and_then(|inferred| inferred.management_address)
                        == Some(management_address))
                    .then(|| node.key.clone())
                })
            })
        });
        let failure = failure_kind_from_message(&message);
        if let Some(node) = matching_key.and_then(|key| graph.nodes.iter_mut().find(|node| node.key == key)) {
            let identity = stored_name.or_else(|| Some(node.label()));
            if let Some(inferred) = &mut node.inferred {
                inferred.failure = Some(failure);
                if inferred.identity.is_none() {
                    inferred.identity = identity;
                }
            } else {
                node.inferred = Some(failed_inferred_device(management_address, identity, failure));
            }
            continue;
        }
        let identity = stored_name.or_else(|| {
            management_address
                .map(|value| value.to_string())
                .or_else(|| Some(address.clone()))
        });
        graph.nodes.push(NetworkNode {
            key: address.into(),
            status: NetworkNodeStatus::Inferred,
            role: None,
            target_address: None,
            management_addresses: Vec::new(),
            snapshot: None,
            inferred: Some(failed_inferred_device(management_address, identity, failure)),
        });
    }
}

/// Build the inferred metadata used to render one failed graph node.
fn failed_inferred_device(
    management_address: Option<IpAddr>,
    identity: Option<String>,
    failure: InferredDeviceFailure,
) -> InferredDevice {
    InferredDevice {
        management_address,
        identity,
        board: None,
        platform: None,
        version: None,
        mac_address: None,
        failure: Some(failure),
    }
}

/// Normalize one safe crawler diagnostic into a topology failure category.
fn failure_kind_from_message(message: &str) -> InferredDeviceFailure {
    let lower = message.to_ascii_lowercase();
    if lower.contains("authentication failed")
        || lower.contains("invalid user name or password")
        || lower == "invalid credentials"
    {
        InferredDeviceFailure::WrongCredentials
    } else if lower.contains("connection refused") || lower == "api refused connection" {
        InferredDeviceFailure::ApiRefused
    } else {
        InferredDeviceFailure::Unreachable
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failure_overlay_preserves_the_collected_snapshot_and_inventory_identity() {
        let mut snapshot = RouterOsSnapshot::default();
        snapshot.system.routerboard.serial_number = Some("stale".into());
        let graph = TopologyReplay {
            devices: vec![ReplayDevice {
                serial: "inventory".into(),
                target_address: "192.0.2.1:8728".parse().unwrap(),
                management_addresses: vec![],
                device_kind: Some("switch".into()),
                snapshot,
            }],
            failures: vec![ReplayFailure {
                target_address: "192.0.2.1:8728".into(),
                message: "Authentication failed".into(),
                name: Some("edge".into()),
            }],
            seeds: vec![],
        }
        .into_graph();
        assert_eq!(graph.nodes.len(), 1);
        let node = &graph.nodes[0];
        assert_eq!(node.role, Some(DeviceRole::Switch));
        let snapshot = node.snapshot.as_ref().unwrap();
        assert_eq!(snapshot.system.routerboard.serial_number.as_deref(), Some("inventory"));
        let inferred = node.inferred.as_ref().unwrap();
        assert_eq!(inferred.identity.as_deref(), Some("edge"));
        assert_eq!(inferred.failure, Some(InferredDeviceFailure::WrongCredentials));
    }

    #[test]
    fn failures_merge_by_ip_across_ports_and_keep_unparsed_targets_distinct() {
        let mut graph = build_graph::<GraphSnapshot, _>([], []);
        add_collection_failures_to_graph(
            &mut graph,
            vec![
                ("[2001:db8::1]:8728".into(), "timeout".into(), Some("tower".into())),
                ("[2001:db8::1]:8729".into(), "Connection refused".into(), None),
                ("relay.invalid".into(), "timeout".into(), None),
            ],
        );
        assert_eq!(graph.nodes.len(), 2);
        let tower = graph.nodes[0].inferred.as_ref().unwrap();
        assert_eq!(tower.identity.as_deref(), Some("tower"));
        assert_eq!(tower.failure, Some(InferredDeviceFailure::ApiRefused));
        let relay = graph.nodes[1].inferred.as_ref().unwrap();
        assert_eq!(relay.identity.as_deref(), Some("relay.invalid"));
        assert_eq!(relay.management_address, None);
        assert_eq!(relay.failure, Some(InferredDeviceFailure::Unreachable));
    }
}
