// SPDX-License-Identifier: MIT OR Apache-2.0

//! Concrete routing response models for offline native replay.

use mikrotik_types::api::routing::BgpAdvertisement;
use mikrotik_types::api::routing::BgpConnection;
use mikrotik_types::api::routing::BgpEvpn;
use mikrotik_types::api::routing::BgpInstance;
use mikrotik_types::api::routing::BgpPeer;
use mikrotik_types::api::routing::BgpSession;
use mikrotik_types::api::routing::BgpTemplate;
use mikrotik_types::api::routing::BgpVpls;
use mikrotik_types::api::routing::BgpVpn;
use mikrotik_types::api::routing::IgmpProxy;
use mikrotik_types::api::routing::PimsmBsrCandidate;
use mikrotik_types::api::routing::PimsmBsrRpCandidate;
use mikrotik_types::api::routing::PimsmInstance;
use mikrotik_types::api::routing::PimsmInterfaceTemplate;
use mikrotik_types::api::routing::RoutingBfdConfiguration;
use mikrotik_types::api::routing::RoutingBfdInterface;
use mikrotik_types::api::routing::RoutingBgpAggregateV6;
use mikrotik_types::api::routing::RoutingBgpInstanceVrfV6;
use mikrotik_types::api::routing::RoutingBgpNetworkV6;
use mikrotik_types::api::routing::RoutingCommunityList;
use mikrotik_types::api::routing::RoutingExtendedCommunityList;
use mikrotik_types::api::routing::RoutingFantasy;
use mikrotik_types::api::routing::RoutingFilterNumList;
use mikrotik_types::api::routing::RoutingFilterRule;
use mikrotik_types::api::routing::RoutingFilterSelectRule;
use mikrotik_types::api::routing::RoutingFilterV6;
use mikrotik_types::api::routing::RoutingGmp;
use mikrotik_types::api::routing::RoutingId;
use mikrotik_types::api::routing::RoutingIgmpProxyInterface;
use mikrotik_types::api::routing::RoutingIsisInstance;
use mikrotik_types::api::routing::RoutingIsisInterface;
use mikrotik_types::api::routing::RoutingIsisInterfaceTemplate;
use mikrotik_types::api::routing::RoutingIsisLsp;
use mikrotik_types::api::routing::RoutingLargeCommunityList;
use mikrotik_types::api::routing::RoutingMme;
use mikrotik_types::api::routing::RoutingMmeInterfaceV6;
use mikrotik_types::api::routing::RoutingMmeNetworkV6;
use mikrotik_types::api::routing::RoutingNexthop;
use mikrotik_types::api::routing::RoutingOspfArea;
use mikrotik_types::api::routing::RoutingOspfAreaRange;
use mikrotik_types::api::routing::RoutingOspfInstance;
use mikrotik_types::api::routing::RoutingOspfInterfaceTemplate;
use mikrotik_types::api::routing::RoutingOspfInterfaceV6;
use mikrotik_types::api::routing::RoutingOspfLsa;
use mikrotik_types::api::routing::RoutingOspfNbmaNeighborV6;
use mikrotik_types::api::routing::RoutingOspfNetworkV6;
use mikrotik_types::api::routing::RoutingOspfShamLinkV6;
use mikrotik_types::api::routing::RoutingOspfStaticNeighbor;
use mikrotik_types::api::routing::RoutingOspfVirtualLinkV6;
use mikrotik_types::api::routing::RoutingPimsmStaticRp;
use mikrotik_types::api::routing::RoutingPrefixListV6;
use mikrotik_types::api::routing::RoutingRip;
use mikrotik_types::api::routing::RoutingRipInstance;
use mikrotik_types::api::routing::RoutingRipInterfaceTemplate;
use mikrotik_types::api::routing::RoutingRipInterfaceV6;
use mikrotik_types::api::routing::RoutingRipKey;
use mikrotik_types::api::routing::RoutingRipNeighborV6;
use mikrotik_types::api::routing::RoutingRipNetworkV6;
use mikrotik_types::api::routing::RoutingRipStaticNeighbor;
use mikrotik_types::api::routing::RoutingRoute;
use mikrotik_types::api::routing::RoutingRpki;
use mikrotik_types::api::routing::RoutingRule;
use mikrotik_types::api::routing::RoutingSettings;
use mikrotik_types::api::routing::RoutingStatsMemory;
use mikrotik_types::api::routing::RoutingStatsOrigin;
use mikrotik_types::api::routing::RoutingStatsProcess;
use mikrotik_types::api::routing::RoutingStatsStep;
use mikrotik_types::api::routing::RoutingTable;

use super::Entry;
use super::entry;

/// Return the concrete endpoint/model decoder registrations for this section.
pub(super) fn entries() -> Vec<Entry> {
    vec![
        entry::<RoutingFilterRule>("/routing/filter/rule/print", "routing.routing-filter-rule"),
        entry::<RoutingOspfAreaRange>("/routing/ospf/area/range/print", "routing.routing-ospf-area-range"),
        entry::<RoutingOspfArea>("/routing/ospf/area/print", "routing.routing-ospf-area"),
        entry::<RoutingOspfInstance>("/routing/ospf/instance/print", "routing.routing-ospf-instance"),
        entry::<RoutingRule>("/routing/rule/print", "routing.routing-rule"),
        entry::<RoutingRule>("/routing/route/rule/print", "routing.routing-rule"),
        entry::<BgpAdvertisement>("/routing/bgp/advertisements/print", "routing.bgp-advertisement"),
        entry::<BgpVpls>("/routing/bgp/vpls/print", "routing.bgp-vpls"),
        entry::<BgpEvpn>("/routing/bgp/evpn/print", "routing.bgp-evpn"),
        entry::<BgpVpn>("/routing/bgp/vpn/print", "routing.bgp-vpn"),
        entry::<RoutingFilterNumList>("/routing/filter/num-list/print", "routing.routing-filter-num-list"),
        entry::<RoutingFantasy>("/routing/fantasy/print", "routing.routing-fantasy"),
        entry::<RoutingGmp>("/routing/gmp/print", "routing.routing-gmp"),
        entry::<RoutingIsisInstance>("/routing/isis/instance/print", "routing.routing-isis-instance"),
        entry::<RoutingIsisInterfaceTemplate>(
            "/routing/isis/interface-template/print",
            "routing.routing-isis-interface-template",
        ),
        entry::<RoutingIsisInterface>("/routing/isis/interface/print", "routing.routing-isis-interface"),
        entry::<RoutingIsisLsp>("/routing/isis/lsp/print", "routing.routing-isis-lsp"),
        entry::<RoutingRipKey>("/routing/rip/keys/print", "routing.routing-rip-key"),
        entry::<RoutingBfdInterface>("/routing/bfd/interface/print", "routing.routing-bfd-interface"),
        entry::<RoutingMme>("/routing/mme/print", "routing.routing-mme"),
        entry::<RoutingRip>("/routing/rip/print", "routing.routing-rip"),
        entry::<RoutingOspfInterfaceV6>("/routing/ospf/interface/print", "routing.routing-ospf-interface-v6"),
        entry::<RoutingOspfNbmaNeighborV6>(
            "/routing/ospf/nbma-neighbor/print",
            "routing.routing-ospf-nbma-neighbor-v6",
        ),
        entry::<RoutingRipNeighborV6>("/routing/rip/neighbor/print", "routing.routing-rip-neighbor-v6"),
        entry::<RoutingMmeInterfaceV6>("/routing/mme/interface/print", "routing.routing-mme-interface-v6"),
        entry::<RoutingMmeNetworkV6>("/routing/mme/network/print", "routing.routing-mme-network-v6"),
        entry::<RoutingOspfShamLinkV6>("/routing/ospf/sham-link/print", "routing.routing-ospf-sham-link-v6"),
        entry::<RoutingOspfNetworkV6>("/routing/ospf/network/print", "routing.routing-ospf-network-v6"),
        entry::<RoutingRipNetworkV6>("/routing/rip/network/print", "routing.routing-rip-network-v6"),
        entry::<RoutingBgpNetworkV6>("/routing/bgp/network/print", "routing.routing-bgp-network-v6"),
        entry::<RoutingBgpAggregateV6>("/routing/bgp/aggregate/print", "routing.routing-bgp-aggregate-v6"),
        entry::<RoutingRipInterfaceV6>("/routing/rip/interface/print", "routing.routing-rip-interface-v6"),
        entry::<RoutingBgpInstanceVrfV6>("/routing/bgp/instance/vrf/print", "routing.routing-bgp-instance-vrf-v6"),
        entry::<RoutingFilterV6>("/routing/filter/print", "routing.routing-filter-v6"),
        entry::<RoutingPrefixListV6>("/routing/prefix-lists/print", "routing.routing-prefix-list-v6"),
        entry::<RoutingOspfVirtualLinkV6>(
            "/routing/ospf/virtual-link/print",
            "routing.routing-ospf-virtual-link-v6",
        ),
        entry::<RoutingOspfLsa>("/routing/ospf/lsa/print", "routing.routing-ospf-lsa"),
        entry::<RoutingOspfInterfaceTemplate>(
            "/routing/ospf/interface-template/print",
            "routing.routing-ospf-interface-template",
        ),
        entry::<PimsmInstance>("/routing/pimsm/instance/print", "routing.pimsm-instance"),
        entry::<PimsmInterfaceTemplate>(
            "/routing/pimsm/interface-template/print",
            "routing.pimsm-interface-template",
        ),
        entry::<PimsmBsrCandidate>("/routing/pimsm/bsr/candidate/print", "routing.pimsm-bsr-candidate"),
        entry::<PimsmBsrRpCandidate>(
            "/routing/pimsm/bsr/rp-candidate/print",
            "routing.pimsm-bsr-rp-candidate",
        ),
        entry::<RoutingCommunityList>("/routing/filter/community-list/print", "routing.routing-community-list"),
        entry::<RoutingLargeCommunityList>(
            "/routing/filter/community-large-list/print",
            "routing.routing-large-community-list",
        ),
        entry::<RoutingExtendedCommunityList>(
            "/routing/filter/community-ext-list/print",
            "routing.routing-extended-community-list",
        ),
        entry::<RoutingBfdConfiguration>("/routing/bfd/configuration/print", "routing.routing-bfd-configuration"),
        entry::<RoutingRipInstance>("/routing/rip/instance/print", "routing.routing-rip-instance"),
        entry::<RoutingRipInterfaceTemplate>(
            "/routing/rip/interface-template/print",
            "routing.routing-rip-interface-template",
        ),
        entry::<RoutingIgmpProxyInterface>(
            "/routing/igmp-proxy/interface/print",
            "routing.routing-igmp-proxy-interface",
        ),
        entry::<RoutingRipStaticNeighbor>(
            "/routing/rip/static-neighbor/print",
            "routing.routing-rip-static-neighbor",
        ),
        entry::<RoutingPimsmStaticRp>("/routing/pimsm/static-rp/print", "routing.routing-pimsm-static-rp"),
        entry::<RoutingRpki>("/routing/rpki/print", "routing.routing-rpki"),
        entry::<RoutingFilterSelectRule>(
            "/routing/filter/select-rule/print",
            "routing.routing-filter-select-rule",
        ),
        entry::<RoutingOspfStaticNeighbor>(
            "/routing/ospf/static-neighbor/print",
            "routing.routing-ospf-static-neighbor",
        ),
        entry::<BgpConnection>("/routing/bgp/connection/print", "routing.bgp-connection"),
        entry::<BgpPeer>("/routing/bgp/peer/print", "routing.bgp-peer"),
        entry::<BgpSession>("/routing/bgp/session/print", "routing.bgp-session"),
        entry::<BgpTemplate>("/routing/bgp/template/print", "routing.bgp-template"),
        entry::<RoutingId>("/routing/id/print", "routing.routing-id"),
        entry::<RoutingNexthop>("/routing/nexthop/print", "routing.routing-nexthop"),
        entry::<RoutingRoute>("/routing/route/print", "routing.routing-route"),
        entry::<IgmpProxy>("/routing/igmp-proxy/print", "routing.igmp-proxy"),
        entry::<RoutingTable>("/routing/table/print", "routing.routing-table"),
        entry::<RoutingStatsProcess>("/routing/stats/process/print", "routing.routing-stats-process"),
        entry::<RoutingSettings>("/routing/settings/print", "routing.routing-settings"),
        entry::<RoutingStatsMemory>("/routing/stats/memory/print", "routing.routing-stats-memory"),
        entry::<RoutingStatsOrigin>("/routing/stats/origin/print", "routing.routing-stats-origin"),
        entry::<RoutingStatsStep>("/routing/stats/step/print", "routing.routing-stats-step"),
        entry::<BgpInstance>("/routing/bgp/instance/print", "routing.bgp-instance"),
    ]
}
