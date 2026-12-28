// SPDX-License-Identifier: MIT OR Apache-2.0

//! Routing protocols, active routes, filters and routing process statistics.

use alloc::vec::Vec;

use serde::Deserialize;
use serde::Serialize;

use super::EndpointSnapshot;
use crate::api::routing::BgpAdvertisement;
use crate::api::routing::BgpConnection;
use crate::api::routing::BgpEvpn;
use crate::api::routing::BgpInstance;
use crate::api::routing::BgpPeer;
use crate::api::routing::BgpSession;
use crate::api::routing::BgpTemplate;
use crate::api::routing::BgpVpls;
use crate::api::routing::BgpVpn;
use crate::api::routing::IgmpProxy;
use crate::api::routing::PimsmBsrCandidate;
use crate::api::routing::PimsmBsrRpCandidate;
use crate::api::routing::PimsmInstance;
use crate::api::routing::PimsmInterfaceTemplate;
use crate::api::routing::RoutingBfdConfiguration;
use crate::api::routing::RoutingBfdInterface;
use crate::api::routing::RoutingBgpAggregateV6;
use crate::api::routing::RoutingBgpInstanceVrfV6;
use crate::api::routing::RoutingBgpNetworkV6;
use crate::api::routing::RoutingCommunityList;
use crate::api::routing::RoutingExtendedCommunityList;
use crate::api::routing::RoutingFantasy;
use crate::api::routing::RoutingFilterNumList;
use crate::api::routing::RoutingFilterRule;
use crate::api::routing::RoutingFilterSelectRule;
use crate::api::routing::RoutingFilterV6;
use crate::api::routing::RoutingGmp;
use crate::api::routing::RoutingId;
use crate::api::routing::RoutingIgmpProxyInterface;
use crate::api::routing::RoutingIsisInstance;
use crate::api::routing::RoutingIsisInterface;
use crate::api::routing::RoutingIsisInterfaceTemplate;
use crate::api::routing::RoutingIsisLsp;
use crate::api::routing::RoutingLargeCommunityList;
use crate::api::routing::RoutingMme;
use crate::api::routing::RoutingMmeInterfaceV6;
use crate::api::routing::RoutingMmeNetworkV6;
use crate::api::routing::RoutingNexthop;
use crate::api::routing::RoutingOspfArea;
use crate::api::routing::RoutingOspfAreaRange;
use crate::api::routing::RoutingOspfInstance;
use crate::api::routing::RoutingOspfInterfaceTemplate;
use crate::api::routing::RoutingOspfInterfaceV6;
use crate::api::routing::RoutingOspfLsa;
use crate::api::routing::RoutingOspfNbmaNeighborV6;
use crate::api::routing::RoutingOspfNetworkV6;
use crate::api::routing::RoutingOspfShamLinkV6;
use crate::api::routing::RoutingOspfStaticNeighbor;
use crate::api::routing::RoutingOspfVirtualLinkV6;
use crate::api::routing::RoutingPimsmStaticRp;
use crate::api::routing::RoutingPrefixListV6;
use crate::api::routing::RoutingRip;
use crate::api::routing::RoutingRipInstance;
use crate::api::routing::RoutingRipInterfaceTemplate;
use crate::api::routing::RoutingRipInterfaceV6;
use crate::api::routing::RoutingRipKey;
use crate::api::routing::RoutingRipNeighborV6;
use crate::api::routing::RoutingRipNetworkV6;
use crate::api::routing::RoutingRipStaticNeighbor;
use crate::api::routing::RoutingRoute;
use crate::api::routing::RoutingRpki;
use crate::api::routing::RoutingRule;
use crate::api::routing::RoutingSettings;
use crate::api::routing::RoutingStatsMemory;
use crate::api::routing::RoutingStatsOrigin;
use crate::api::routing::RoutingStatsProcess;
use crate::api::routing::RoutingStatsStep;
use crate::api::routing::RoutingTable;

/// Endpoint snapshots collected from the `/routing` section.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RoutingSnapshot {
    /// `/routing/bfd/interface/print` rows.
    #[serde(default)]
    pub bfd_interfaces: EndpointSnapshot<Vec<RoutingBfdInterface>>,
    /// `/routing/bfd/configuration/print` rows.
    #[serde(default)]
    pub bfd_configurations: EndpointSnapshot<Vec<RoutingBfdConfiguration>>,
    /// `/routing/mme/print` rows.
    #[serde(default)]
    pub mme: EndpointSnapshot<Vec<RoutingMme>>,
    /// `/routing/rip/print` rows.
    #[serde(default)]
    pub rip: EndpointSnapshot<Vec<RoutingRip>>,
    /// `/routing/rule/print` rows.
    #[serde(default)]
    pub routing_rule_rows: EndpointSnapshot<Vec<RoutingRule>>,
    /// `/routing/route/rule/print` rows.
    #[serde(default)]
    pub routing_route_rule_rows: EndpointSnapshot<Vec<RoutingRule>>,
    /// `/routing/ospf/instance/print` rows.
    #[serde(default)]
    pub routing_ospf_instance_rows: EndpointSnapshot<Vec<RoutingOspfInstance>>,
    /// `/routing/ospf/area/print` rows.
    #[serde(default)]
    pub routing_ospf_area_rows: EndpointSnapshot<Vec<RoutingOspfArea>>,
    /// `/routing/ospf/area/range/print` rows.
    #[serde(default)]
    pub routing_ospf_area_range_rows: EndpointSnapshot<Vec<RoutingOspfAreaRange>>,
    /// `/routing/ospf/static-neighbor/print` rows.
    #[serde(default)]
    pub routing_ospf_static_neighbors: EndpointSnapshot<Vec<RoutingOspfStaticNeighbor>>,
    /// `/routing/ospf/interface-template/print` rows.
    #[serde(default)]
    pub routing_ospf_interface_templates: EndpointSnapshot<Vec<RoutingOspfInterfaceTemplate>>,
    /// `/routing/ospf/lsa/print` rows.
    #[serde(default)]
    pub routing_ospf_lsas: EndpointSnapshot<Vec<RoutingOspfLsa>>,
    /// `/routing/isis/instance/print` rows.
    #[serde(default)]
    pub routing_isis_instances: EndpointSnapshot<Vec<RoutingIsisInstance>>,
    /// `/routing/isis/interface-template/print` rows.
    #[serde(default)]
    pub routing_isis_interface_templates: EndpointSnapshot<Vec<RoutingIsisInterfaceTemplate>>,
    /// `/routing/isis/interface/print` rows.
    #[serde(default)]
    pub routing_isis_interfaces: EndpointSnapshot<Vec<RoutingIsisInterface>>,
    /// `/routing/isis/lsp/print` rows.
    #[serde(default)]
    pub routing_isis_lsps: EndpointSnapshot<Vec<RoutingIsisLsp>>,
    /// `/routing/pimsm/instance/print` rows.
    #[serde(default)]
    pub routing_pimsm_instances: EndpointSnapshot<Vec<PimsmInstance>>,
    /// `/routing/pimsm/interface-template/print` rows.
    #[serde(default)]
    pub routing_pimsm_interface_templates: EndpointSnapshot<Vec<PimsmInterfaceTemplate>>,
    /// `/routing/pimsm/static-rp/print` rows.
    #[serde(default)]
    pub routing_pimsm_static_rps: EndpointSnapshot<Vec<RoutingPimsmStaticRp>>,
    /// `/routing/pimsm/bsr/candidate/print` rows.
    #[serde(default)]
    pub routing_pimsm_bsr_candidates: EndpointSnapshot<Vec<PimsmBsrCandidate>>,
    /// `/routing/pimsm/bsr/rp-candidate/print` rows.
    #[serde(default)]
    pub routing_pimsm_bsr_rp_candidates: EndpointSnapshot<Vec<PimsmBsrRpCandidate>>,
    /// `/routing/filter/rule/print` rows.
    #[serde(default)]
    pub routing_filter_rule_rows: EndpointSnapshot<Vec<RoutingFilterRule>>,
    /// `/routing/filter/select-rule/print` rows.
    #[serde(default)]
    pub routing_filter_select_rules: EndpointSnapshot<Vec<RoutingFilterSelectRule>>,
    /// `/routing/filter/community-list/print` rows.
    #[serde(default)]
    pub routing_community_lists: EndpointSnapshot<Vec<RoutingCommunityList>>,
    /// `/routing/filter/community-ext-list/print` rows.
    #[serde(default)]
    pub routing_extended_community_lists: EndpointSnapshot<Vec<RoutingExtendedCommunityList>>,
    /// `/routing/filter/community-large-list/print` rows.
    #[serde(default)]
    pub routing_large_community_lists: EndpointSnapshot<Vec<RoutingLargeCommunityList>>,
    /// `/routing/rip/instance/print` rows.
    #[serde(default)]
    pub routing_rip_instances: EndpointSnapshot<Vec<RoutingRipInstance>>,
    /// `/routing/rip/interface-template/print` rows.
    #[serde(default)]
    pub routing_rip_interface_templates: EndpointSnapshot<Vec<RoutingRipInterfaceTemplate>>,
    /// `/routing/rip/static-neighbor/print` rows.
    #[serde(default)]
    pub routing_rip_static_neighbors: EndpointSnapshot<Vec<RoutingRipStaticNeighbor>>,
    /// `/routing/rip/keys/print` rows.
    #[serde(default)]
    pub routing_rip_keys: EndpointSnapshot<Vec<RoutingRipKey>>,
    /// `/routing/rpki/print` rows.
    #[serde(default)]
    pub routing_rpki_rows: EndpointSnapshot<Vec<RoutingRpki>>,
    /// `/routing/igmp-proxy/interface/print` rows.
    #[serde(default)]
    pub routing_igmp_proxy_interfaces: EndpointSnapshot<Vec<RoutingIgmpProxyInterface>>,
    /// `/routing/gmp/print` rows.
    #[serde(default)]
    pub routing_gmp_rows: EndpointSnapshot<Vec<RoutingGmp>>,
    /// `/routing/fantasy/print` synthetic route configurations.
    #[serde(default)]
    pub routing_fantasy_rows: EndpointSnapshot<Vec<RoutingFantasy>>,
    /// `/routing/filter/num-list/print` rows.
    #[serde(default)]
    pub routing_filter_num_list_rows: EndpointSnapshot<Vec<RoutingFilterNumList>>,
    /// `RouterOS` 6 `/routing/filter/print` rows.
    #[serde(default)]
    pub routing_filter_rows_v6: EndpointSnapshot<Vec<RoutingFilterV6>>,
    /// `RouterOS` 6 `/routing/prefix-lists/print` rows.
    #[serde(default)]
    pub routing_prefix_lists_v6: EndpointSnapshot<Vec<RoutingPrefixListV6>>,
    /// `RouterOS` 6 `/routing/ospf/network/print` rows.
    #[serde(default)]
    pub routing_ospf_networks_v6: EndpointSnapshot<Vec<RoutingOspfNetworkV6>>,
    /// `RouterOS` 6 `/routing/ospf/interface/print` rows.
    #[serde(default)]
    pub routing_ospf_interfaces_v6: EndpointSnapshot<Vec<RoutingOspfInterfaceV6>>,
    /// `RouterOS` 6 `/routing/ospf/nbma-neighbor/print` rows.
    #[serde(default)]
    pub routing_ospf_nbma_neighbors_v6: EndpointSnapshot<Vec<RoutingOspfNbmaNeighborV6>>,
    /// `RouterOS` 6 `/routing/ospf/sham-link/print` rows.
    #[serde(default)]
    pub routing_ospf_sham_links_v6: EndpointSnapshot<Vec<RoutingOspfShamLinkV6>>,
    /// `RouterOS` 6 `/routing/ospf/virtual-link/print` rows.
    #[serde(default)]
    pub routing_ospf_virtual_links_v6: EndpointSnapshot<Vec<RoutingOspfVirtualLinkV6>>,
    /// `RouterOS` 6 `/routing/rip/neighbor/print` rows.
    #[serde(default)]
    pub routing_rip_neighbors_v6: EndpointSnapshot<Vec<RoutingRipNeighborV6>>,
    /// `RouterOS` 6 `/routing/mme/interface/print` rows.
    #[serde(default)]
    pub routing_mme_interfaces_v6: EndpointSnapshot<Vec<RoutingMmeInterfaceV6>>,
    /// `RouterOS` 6 `/routing/mme/network/print` rows.
    #[serde(default)]
    pub routing_mme_networks_v6: EndpointSnapshot<Vec<RoutingMmeNetworkV6>>,
    /// `RouterOS` 6 `/routing/rip/network/print` rows.
    #[serde(default)]
    pub routing_rip_networks_v6: EndpointSnapshot<Vec<RoutingRipNetworkV6>>,
    /// `RouterOS` 6 `/routing/bgp/network/print` rows.
    #[serde(default)]
    pub routing_bgp_networks_v6: EndpointSnapshot<Vec<RoutingBgpNetworkV6>>,
    /// `RouterOS` 6 `/routing/bgp/aggregate/print` rows.
    #[serde(default)]
    pub routing_bgp_aggregates_v6: EndpointSnapshot<Vec<RoutingBgpAggregateV6>>,
    /// `RouterOS` 6 `/routing/bgp/instance/vrf/print` rows.
    #[serde(default)]
    pub routing_bgp_instance_vrfs_v6: EndpointSnapshot<Vec<RoutingBgpInstanceVrfV6>>,
    /// `RouterOS` 6 `/routing/rip/interface/print` rows.
    #[serde(default)]
    pub routing_rip_interfaces_v6: EndpointSnapshot<Vec<RoutingRipInterfaceV6>>,
    /// `/routing/bgp/instance/print` rows.
    #[serde(default)]
    pub bgp_instances: EndpointSnapshot<Vec<BgpInstance>>,
    /// Rows from `/routing/bgp/vpls/print`, preserving endpoint-local failures.
    #[serde(default)]
    pub bgp_vpls: EndpointSnapshot<Vec<BgpVpls>>,
    /// Rows from `/routing/bgp/evpn/print`, preserving endpoint-local failures.
    #[serde(default)]
    pub bgp_evpn: EndpointSnapshot<Vec<BgpEvpn>>,
    /// Rows from `/routing/bgp/vpn/print`, preserving endpoint-local failures.
    #[serde(default)]
    pub bgp_vpns: EndpointSnapshot<Vec<BgpVpn>>,

    /// `/routing/bgp/session/print` rows.
    pub bgp_sessions: EndpointSnapshot<Vec<BgpSession>>,
    /// `/routing/bgp/advertisements/print` rows.
    #[serde(default)]
    pub bgp_advertisements: EndpointSnapshot<Vec<BgpAdvertisement>>,
    /// `/routing/bgp/connection/print` rows.
    pub bgp_connections: EndpointSnapshot<Vec<BgpConnection>>,
    /// `RouterOS` v6 `/routing/bgp/peer/print` rows.
    pub bgp_peers: EndpointSnapshot<Vec<BgpPeer>>,
    /// `/routing/bgp/template/print` rows.
    pub bgp_templates: EndpointSnapshot<Vec<BgpTemplate>>,
    /// `/routing/igmp-proxy/print` rows.
    pub igmp_proxy: EndpointSnapshot<Vec<IgmpProxy>>,
    /// `/routing/id/print` rows.
    pub routing_ids: EndpointSnapshot<Vec<RoutingId>>,
    /// `/routing/nexthop/print` rows.
    pub routing_nexthops: EndpointSnapshot<Vec<RoutingNexthop>>,
    /// `/routing/route/print` rows.
    pub routing_routes: EndpointSnapshot<Vec<RoutingRoute>>,
    /// `/routing/settings/print` rows.
    pub routing_settings: EndpointSnapshot<Vec<RoutingSettings>>,
    /// `/routing/stats/memory/print` rows.
    pub routing_stats_memory: EndpointSnapshot<Vec<RoutingStatsMemory>>,
    /// `/routing/stats/origin/print` rows.
    pub routing_stats_origin: EndpointSnapshot<Vec<RoutingStatsOrigin>>,
    /// `/routing/stats/process/print` rows.
    pub routing_stats_processes: EndpointSnapshot<Vec<RoutingStatsProcess>>,
    /// `/routing/stats/step/print` rows.
    pub routing_stats_steps: EndpointSnapshot<Vec<RoutingStatsStep>>,
    /// `/routing/table/print` rows.
    pub routing_tables: EndpointSnapshot<Vec<RoutingTable>>,
}
