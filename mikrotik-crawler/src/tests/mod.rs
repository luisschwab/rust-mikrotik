// SPDX-License-Identifier: MIT OR Apache-2.0

mod discovery;
mod graph;
mod retries;
mod targets;
use core::net::SocketAddr;
use core::time::Duration;
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::Mutex;
use std::time::Instant;

use mikrotik_client::Error as ClientError;
use mikrotik_client::Protocol;
use mikrotik_graphviz::Layout;
use mikrotik_graphviz::graph::build_graph;
use mikrotik_graphviz::graph::build_graph_with_neighbor_evidence;
use mikrotik_graphviz::graph::model::NetworkGraph;
use mikrotik_graphviz::options::DotExportOptions;
use mikrotik_graphviz::options::LinkFilter;
use mikrotik_graphviz::snapshot::GraphSnapshot;
use mikrotik_types::api::interface::Interface;
use mikrotik_types::api::ip::Address;
use mikrotik_types::api::ip::Neighbor;
use mikrotik_types::api::ip::Route;
use mikrotik_types::api::routing::BgpConnection;
use mikrotik_types::api::routing::BgpPeer;
use mikrotik_types::api::routing::BgpSession;
use mikrotik_types::api::system::Identity;
use mikrotik_types::api::system::Resource;
use mikrotik_types::api::system::Routerboard;
use mikrotik_types::device::DeviceRole;
use mikrotik_types::device::IpSnapshot;
use mikrotik_types::device::RouterOsSnapshot;
use mikrotik_types::device::SystemSnapshot;
use mikrotik_types::primitives::interface::InterfaceType;
use mikrotik_types::primitives::ip::IpPrefix;
use mikrotik_types::target::Credentials;
use mikrotik_types::target::DeviceTarget;
use mikrotik_types::topology::FailedNeighborCrawl;
use mikrotik_types::topology::InferredDeviceFailure;
use mikrotik_types::topology::InferredNeighborEvidence;
use mikrotik_types::topology::NetworkNodeStatus;

use super::*;
use crate::connector::builder_from_target;
use crate::error::Error;
use crate::error::Result;
use crate::resolver::StaticTargetResolver;
use crate::state::snapshot_targets_by_retry_priority;

#[derive(Debug)]
struct FakeFactory {
    snapshots: BTreeMap<SocketAddr, CollectedSnapshot>,
    connects: Mutex<Vec<String>>,
}

impl FakeFactory {
    fn new(snapshots: impl IntoIterator<Item = CollectedSnapshot>) -> Self {
        Self {
            snapshots: snapshots
                .into_iter()
                .map(|snapshot| (snapshot.target_address, snapshot))
                .collect(),
            connects: Mutex::new(Vec::new()),
        }
    }

    fn connects(&self) -> Vec<String> {
        self.connects.lock().unwrap().clone()
    }
}

impl SnapshotClientConnector for FakeFactory {
    fn connect<'a>(&'a self, target: &'a DeviceTarget) -> BoxFuture<'a, Result<Arc<dyn DiscoveryClient>>> {
        Box::pin(async move {
            self.connects.lock().unwrap().push(target.address.to_string());
            let snapshot = self
                .snapshots
                .get(&target.address)
                .cloned()
                .ok_or_else(|| Error::InvalidTarget {
                    address: target.address.to_string(),
                    message: "missing fake snapshot".to_owned(),
                })?;

            Ok(Arc::new(FakeClient { snapshot }) as Arc<dyn DiscoveryClient>)
        })
    }
}

#[derive(Debug)]
struct FakeClient {
    snapshot: CollectedSnapshot,
}

impl DiscoveryClient for FakeClient {
    fn snapshot<'a>(&'a self, _target_address: &'a str) -> BoxFuture<'a, Result<CollectedSnapshot>> {
        Box::pin(async move { Ok(self.snapshot.clone()) })
    }
}

#[derive(Debug)]
struct TimeoutOnceFactory {
    snapshots: BTreeMap<SocketAddr, CollectedSnapshot>,
    connects: Mutex<Vec<String>>,
    timed_out: Mutex<BTreeSet<SocketAddr>>,
}

impl TimeoutOnceFactory {
    fn new<const N: usize>(snapshots: [CollectedSnapshot; N]) -> Self {
        Self {
            snapshots: snapshots
                .into_iter()
                .map(|snapshot| (snapshot.target_address, snapshot))
                .collect(),
            connects: Mutex::new(Vec::new()),
            timed_out: Mutex::new(BTreeSet::new()),
        }
    }

    fn connects(&self) -> Vec<String> {
        self.connects.lock().unwrap().clone()
    }
}

impl SnapshotClientConnector for TimeoutOnceFactory {
    fn connect<'a>(&'a self, target: &'a DeviceTarget) -> BoxFuture<'a, Result<Arc<dyn DiscoveryClient>>> {
        Box::pin(async move {
            self.connects.lock().unwrap().push(target.address.to_string());
            if target.address != socket("10.0.0.1") && self.timed_out.lock().unwrap().insert(target.address) {
                return Err(Error::Client(ClientError::Timeout {
                    operation: "test connection",
                    duration: Duration::from_secs(1),
                }));
            }

            let snapshot = self
                .snapshots
                .get(&target.address)
                .cloned()
                .ok_or_else(|| Error::InvalidTarget {
                    address: target.address.to_string(),
                    message: "missing fake snapshot".to_owned(),
                })?;

            Ok(Arc::new(FakeClient { snapshot }) as Arc<dyn DiscoveryClient>)
        })
    }
}

fn target(address: &str) -> DeviceTarget {
    DeviceTarget {
        address: socket(address),
        credentials: Credentials {
            username: "admin".to_owned(),
            password: Some("password".to_owned()),
        },
    }
}

fn snapshot<const N: usize>(
    target_address: &str,
    identity: &str,
    serial: &str,
    neighbors: [Neighbor; N],
) -> CollectedSnapshot {
    let host = socket(target_address).ip();
    CollectedSnapshot {
        target_address: socket(target_address),
        collected_at: time::OffsetDateTime::UNIX_EPOCH,
        snapshot_duration: Duration::ZERO,
        snapshot: RouterOsSnapshot {
            system: SystemSnapshot {
                identity: Identity {
                    name: Some(identity.to_owned()),
                }
                .into(),
                routerboard: Routerboard {
                    serial_number: Some(serial.to_owned()),
                    ..Routerboard::default()
                }
                .into(),
                resource: Resource::default().into(),
                ..SystemSnapshot::default()
            },
            ip: IpSnapshot {
                addresses: vec![Address {
                    address: Some(format!("{host}/32").parse::<IpPrefix>().unwrap()),
                    interface: Some("ether1".parse().unwrap()),
                    ..Address::default()
                }]
                .into(),
                neighbors: Vec::from(neighbors).into(),
                ..IpSnapshot::default()
            },
            ..RouterOsSnapshot::default()
        },
    }
}

fn socket(address: &str) -> SocketAddr {
    if let Ok(address) = address.parse() {
        return address;
    }
    format!("{address}:8728").parse().unwrap()
}

fn neighbor(interface: &str, address: &str, identity: &str) -> Neighbor {
    neighbor_with_remote_interface(interface, address, identity, "ether2")
}

fn neighbor_with_remote_interface(interface: &str, address: &str, identity: &str, remote_interface: &str) -> Neighbor {
    Neighbor {
        interface: Some(interface.parse().unwrap()),
        interface_name: Some(remote_interface.parse().unwrap()),
        address: Some(address.parse().unwrap()),
        identity: Some(identity.to_owned()),
        board: Some("CHR".to_owned()),
        ..Neighbor::default()
    }
}

fn address(prefix: &str, interface: &str) -> Address {
    Address {
        address: Some(prefix.parse().unwrap()),
        interface: Some(interface.parse().unwrap()),
        ..Address::default()
    }
}

fn interface(name: &str, interface_type: InterfaceType) -> Interface {
    Interface {
        name: Some(name.parse().unwrap()),
        interface_type: Some(interface_type),
        ..Interface::default()
    }
}

fn non_mikrotik_neighbor(address: &str) -> Neighbor {
    Neighbor {
        address: Some(address.parse().unwrap()),
        identity: Some("printer".to_owned()),
        ..Neighbor::default()
    }
}

fn collected_count(graph: &NetworkGraph) -> usize {
    graph
        .nodes
        .iter()
        .filter(|node| node.status == NetworkNodeStatus::Collected)
        .count()
}

fn inferred_count(graph: &NetworkGraph) -> usize {
    graph
        .nodes
        .iter()
        .filter(|node| node.status == NetworkNodeStatus::Inferred)
        .count()
}
