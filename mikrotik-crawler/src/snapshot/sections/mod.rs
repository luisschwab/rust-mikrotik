// SPDX-License-Identifier: MIT OR Apache-2.0

//! Snapshot collectors grouped by `RouterOS` command section.

mod auxiliary;
mod interface;
mod ip;
mod platform;
mod routing;
mod system;

use std::boxed::Box;

use mikrotik_types::device::RouterOsSnapshot;

use super::collector::EndpointCollector;
use crate::SnapshotSource;
use crate::error::Result;

/// Collect every supported section into one typed `RouterOS` snapshot.
pub(crate) async fn collect_router_os_snapshot(
    collector: &EndpointCollector<'_, impl SnapshotSource>,
) -> Result<RouterOsSnapshot> {
    // Accumulate sections in one heap allocation instead of retaining all section
    // values and then assembling a second large snapshot on the worker stack.
    // The expanding API catalog otherwise exhausts the MSRV debug test stack.
    let mut snapshot = Box::new(RouterOsSnapshot::default());
    snapshot.system = Box::pin(system::collect(collector)).await?;
    snapshot.interface = Box::pin(interface::collect(collector)).await?;
    snapshot.ip = Box::pin(ip::collect_ip(collector)).await?;
    snapshot.ipv6 = Box::pin(ip::collect_ipv6(collector)).await;
    Box::pin(platform::collect(collector, &mut snapshot)).await;
    snapshot.queue = Box::pin(auxiliary::collect_queue(collector)).await;
    snapshot.snmp = Box::pin(auxiliary::collect_snmp(collector)).await;
    snapshot.tool = Box::pin(auxiliary::collect_tool(collector)).await;
    snapshot.routing = Box::pin(routing::collect(collector)).await;
    snapshot.user = Box::pin(auxiliary::collect_user(collector)).await;
    Ok(*snapshot)
}
