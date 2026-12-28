// SPDX-License-Identifier: MIT OR Apache-2.0

//! `/routing` snapshot collection.

use mikrotik_client::commands::PrintCommand;
use mikrotik_client::commands::routing::Routing;
use mikrotik_types::device::RoutingSnapshot;

use super::EndpointCollector;
use crate::SnapshotSource;

/// Collect optional routing protocol and routing diagnostics endpoints.
pub(super) async fn collect(collector: &EndpointCollector<'_, impl SnapshotSource>) -> RoutingSnapshot {
    // Box bounded groups so extending the endpoint catalog cannot grow one
    // poll frame beyond the stack used by ordinary callers and debug tests.
    let mut snapshot = RoutingSnapshot::default();
    Box::pin(collect_part_1(&mut snapshot, collector)).await;
    Box::pin(collect_part_2(&mut snapshot, collector)).await;
    Box::pin(collect_part_3(&mut snapshot, collector)).await;
    Box::pin(collect_part_4(&mut snapshot, collector)).await;
    snapshot
}

/// Collect bounded routing endpoint group 1.
async fn collect_part_1(snapshot: &mut RoutingSnapshot, collector: &EndpointCollector<'_, impl SnapshotSource>) {
    snapshot.bfd_interfaces = collector.optional_many(command(Routing::RoutingBfdInterface)).await;
    snapshot.bfd_configurations = collector.optional_many(command(Routing::RoutingBfdConfiguration)).await;
    snapshot.mme = collector.optional_many(command(Routing::RoutingMme)).await;
    snapshot.rip = collector.optional_many(command(Routing::RoutingRip)).await;
    snapshot.routing_rule_rows = collector.optional_many(command(Routing::RoutingRule)).await;
    snapshot.routing_route_rule_rows = collector.optional_many(command(Routing::RoutingRouteRule)).await;
    snapshot.routing_ospf_instance_rows = collector.optional_many(command(Routing::RoutingOspfInstance)).await;
    snapshot.routing_ospf_area_rows = collector.optional_many(command(Routing::RoutingOspfArea)).await;
    snapshot.routing_ospf_area_range_rows = collector.optional_many(command(Routing::RoutingOspfAreaRange)).await;
    snapshot.routing_ospf_static_neighbors = collector
        .optional_many(command(Routing::RoutingOspfStaticNeighbor))
        .await;
    snapshot.routing_ospf_interface_templates = collector
        .optional_many(command(Routing::RoutingOspfInterfaceTemplate))
        .await;
    snapshot.routing_ospf_lsas = collector.optional_many(command(Routing::RoutingOspfLsa)).await;
    snapshot.routing_isis_instances = collector.optional_many(command(Routing::RoutingIsisInstance)).await;
    snapshot.routing_isis_interface_templates = collector
        .optional_many(command(Routing::RoutingIsisInterfaceTemplate))
        .await;
    snapshot.routing_isis_interfaces = collector.optional_many(command(Routing::RoutingIsisInterface)).await;
    snapshot.routing_isis_lsps = collector.optional_many(command(Routing::RoutingIsisLsp)).await;
    snapshot.routing_pimsm_instances = collector.optional_many(command(Routing::RoutingPimsmInstance)).await;
    snapshot.routing_pimsm_interface_templates = collector
        .optional_many(command(Routing::RoutingPimsmInterfaceTemplate))
        .await;
    snapshot.routing_pimsm_static_rps = collector.optional_many(command(Routing::RoutingPimsmStaticRp)).await;
    snapshot.routing_pimsm_bsr_candidates = collector
        .optional_many(command(Routing::RoutingPimsmBsrCandidate))
        .await;
}

/// Collect bounded routing endpoint group 2.
async fn collect_part_2(snapshot: &mut RoutingSnapshot, collector: &EndpointCollector<'_, impl SnapshotSource>) {
    snapshot.routing_pimsm_bsr_rp_candidates = collector
        .optional_many(command(Routing::RoutingPimsmBsrRpCandidate))
        .await;
    snapshot.routing_filter_rule_rows = collector.optional_many(command(Routing::RoutingFilterRule)).await;
    snapshot.routing_filter_select_rules = collector.optional_many(command(Routing::RoutingFilterSelectRule)).await;
    snapshot.routing_community_lists = collector.optional_many(command(Routing::RoutingCommunityList)).await;
    snapshot.routing_extended_community_lists = collector
        .optional_many(command(Routing::RoutingExtendedCommunityList))
        .await;
    snapshot.routing_large_community_lists = collector
        .optional_many(command(Routing::RoutingLargeCommunityList))
        .await;
    snapshot.routing_rip_instances = collector.optional_many(command(Routing::RoutingRipInstance)).await;
    snapshot.routing_igmp_proxy_interfaces = collector
        .optional_many(command(Routing::RoutingIgmpProxyInterface))
        .await;
    snapshot.routing_fantasy_rows = collector.optional_many(command(Routing::RoutingFantasy)).await;
    snapshot.routing_gmp_rows = collector.optional_many(command(Routing::RoutingGmp)).await;
    snapshot.routing_rip_interface_templates = collector
        .optional_many(command(Routing::RoutingRipInterfaceTemplate))
        .await;
    snapshot.routing_rip_static_neighbors = collector
        .optional_many(command(Routing::RoutingRipStaticNeighbor))
        .await;
    snapshot.routing_rip_keys = collector.optional_many(command(Routing::RoutingRipKey)).await;
    snapshot.routing_rpki_rows = collector.optional_many(command(Routing::RoutingRpki)).await;
    snapshot.routing_filter_num_list_rows = collector.optional_many(command(Routing::RoutingFilterNumList)).await;
    snapshot.routing_filter_rows_v6 = collector.optional_many(command(Routing::RoutingFilterV6)).await;
    snapshot.routing_prefix_lists_v6 = collector.optional_many(command(Routing::RoutingPrefixListV6)).await;
    snapshot.routing_ospf_networks_v6 = collector.optional_many(command(Routing::RoutingOspfNetworkV6)).await;
    snapshot.routing_ospf_interfaces_v6 = collector.optional_many(command(Routing::RoutingOspfInterfaceV6)).await;
    snapshot.routing_ospf_nbma_neighbors_v6 = collector
        .optional_many(command(Routing::RoutingOspfNbmaNeighborV6))
        .await;
}

/// Collect bounded routing endpoint group 3.
async fn collect_part_3(snapshot: &mut RoutingSnapshot, collector: &EndpointCollector<'_, impl SnapshotSource>) {
    snapshot.routing_ospf_sham_links_v6 = collector.optional_many(command(Routing::RoutingOspfShamLinkV6)).await;
    snapshot.routing_ospf_virtual_links_v6 = collector
        .optional_many(command(Routing::RoutingOspfVirtualLinkV6))
        .await;
    snapshot.routing_rip_neighbors_v6 = collector.optional_many(command(Routing::RoutingRipNeighborV6)).await;
    snapshot.routing_mme_interfaces_v6 = collector.optional_many(command(Routing::RoutingMmeInterfaceV6)).await;
    snapshot.routing_mme_networks_v6 = collector.optional_many(command(Routing::RoutingMmeNetworkV6)).await;
    snapshot.routing_rip_networks_v6 = collector.optional_many(command(Routing::RoutingRipNetworkV6)).await;
    snapshot.routing_bgp_networks_v6 = collector.optional_many(command(Routing::RoutingBgpNetworkV6)).await;
    snapshot.routing_bgp_aggregates_v6 = collector.optional_many(command(Routing::RoutingBgpAggregateV6)).await;
    snapshot.routing_bgp_instance_vrfs_v6 = collector.optional_many(command(Routing::RoutingBgpInstanceVrfV6)).await;
    snapshot.routing_rip_interfaces_v6 = collector.optional_many(command(Routing::RoutingRipInterfaceV6)).await;
    snapshot.bgp_instances = collector.optional_many(command(Routing::BgpInstance)).await;
    snapshot.bgp_vpls = collector.optional_many(command(Routing::BgpVpls)).await;
    snapshot.bgp_evpn = collector.optional_many(command(Routing::BgpEvpn)).await;
    snapshot.bgp_vpns = collector.optional_many(command(Routing::BgpVpn)).await;
    snapshot.bgp_sessions = collector.optional_many(command(Routing::BgpSession)).await;
    snapshot.bgp_advertisements = collector.optional_many(command(Routing::BgpAdvertisement)).await;
    snapshot.bgp_connections = collector.optional_many(command(Routing::BgpConnection)).await;
    snapshot.bgp_peers = collector.optional_many(command(Routing::BgpPeer)).await;
    snapshot.bgp_templates = collector.optional_many(command(Routing::BgpTemplate)).await;
    snapshot.igmp_proxy = collector.optional_many(command(Routing::IgmpProxy)).await;
}

/// Collect bounded routing endpoint group 4.
async fn collect_part_4(snapshot: &mut RoutingSnapshot, collector: &EndpointCollector<'_, impl SnapshotSource>) {
    snapshot.routing_ids = collector.optional_many(command(Routing::RoutingId)).await;
    snapshot.routing_nexthops = collector.optional_many(command(Routing::RoutingNexthop)).await;
    snapshot.routing_routes = collector.optional_many(command(Routing::RoutingRoute)).await;
    snapshot.routing_settings = collector.optional_many(command(Routing::RoutingSettings)).await;
    snapshot.routing_stats_memory = collector.optional_many(command(Routing::RoutingStatsMemory)).await;
    snapshot.routing_stats_origin = collector.optional_many(command(Routing::RoutingStatsOrigin)).await;
    snapshot.routing_stats_processes = collector.optional_many(command(Routing::RoutingStatsProcess)).await;
    snapshot.routing_stats_steps = collector.optional_many(command(Routing::RoutingStatsStep)).await;
    snapshot.routing_tables = collector.optional_many(command(Routing::RoutingTable)).await;
}

/// Wrap a `/routing` command in the top-level print command.
const fn command(command: Routing) -> PrintCommand {
    PrintCommand::Routing(command)
}
