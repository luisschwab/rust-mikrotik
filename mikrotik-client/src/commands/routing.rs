// SPDX-License-Identifier: MIT OR Apache-2.0

//! `RouterOS` routing print command paths.

/// `RouterOS` print command `/routing/bgp/session/print`.
const ROUTING_BGP_SESSION_PRINT: &str = "/routing/bgp/session/print";

/// `RouterOS` print command `/routing/bgp/connection/print`.
const ROUTING_BGP_CONNECTION_PRINT: &str = "/routing/bgp/connection/print";

/// `RouterOS` v6 print command `/routing/bgp/peer/print`.
const ROUTING_BGP_PEER_PRINT: &str = "/routing/bgp/peer/print";

/// `RouterOS` print command `/routing/bgp/template/print`.
const ROUTING_BGP_TEMPLATE_PRINT: &str = "/routing/bgp/template/print";

/// `RouterOS` print command `/routing/igmp-proxy/print`.
const ROUTING_IGMP_PROXY_PRINT: &str = "/routing/igmp-proxy/print";

/// `RouterOS` print command `/routing/id/print`.
const ROUTING_ROUTING_ID_PRINT: &str = "/routing/id/print";

/// `RouterOS` print command `/routing/nexthop/print`.
const ROUTING_ROUTING_NEXTHOP_PRINT: &str = "/routing/nexthop/print";

/// `RouterOS` print command `/routing/route/print`.
const ROUTING_ROUTING_ROUTE_PRINT: &str = "/routing/route/print";

/// `RouterOS` print command `/routing/settings/print`.
const ROUTING_ROUTING_SETTINGS_PRINT: &str = "/routing/settings/print";

/// `RouterOS` print command `/routing/stats/memory/print`.
const ROUTING_ROUTING_STATS_MEMORY_PRINT: &str = "/routing/stats/memory/print";

/// `RouterOS` print command `/routing/stats/origin/print`.
const ROUTING_ROUTING_STATS_ORIGIN_PRINT: &str = "/routing/stats/origin/print";

/// `RouterOS` print command `/routing/stats/process/print`.
const ROUTING_ROUTING_STATS_PROCESS_PRINT: &str = "/routing/stats/process/print";

/// `RouterOS` print command `/routing/stats/step/print`.
const ROUTING_ROUTING_STATS_STEP_PRINT: &str = "/routing/stats/step/print";

/// `RouterOS` print command `/routing/table/print`.
const ROUTING_ROUTING_TABLE_PRINT: &str = "/routing/table/print";

/// `RouterOS` print commands in this command family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Routing {
    /// `/routing/bfd/interface/print`.
    RoutingBfdInterface,
    /// `/routing/bfd/configuration/print`.
    RoutingBfdConfiguration,
    /// `/routing/mme/print`.
    RoutingMme,
    /// `/routing/rip/print`.
    RoutingRip,
    /// `/routing/rule/print`.
    RoutingRule,
    /// `/routing/route/rule/print`.
    RoutingRouteRule,
    /// `/routing/ospf/area/print`.
    RoutingOspfArea,
    /// `/routing/ospf/instance/print`.
    RoutingOspfInstance,
    /// `/routing/ospf/area/range/print`.
    RoutingOspfAreaRange,
    /// `/routing/ospf/static-neighbor/print`.
    RoutingOspfStaticNeighbor,
    /// `/routing/ospf/interface-template/print`.
    RoutingOspfInterfaceTemplate,
    /// `/routing/ospf/lsa/print`.
    RoutingOspfLsa,
    /// `/routing/isis/instance/print`.
    RoutingIsisInstance,
    /// `/routing/isis/interface-template/print`.
    RoutingIsisInterfaceTemplate,
    /// `/routing/isis/interface/print`.
    RoutingIsisInterface,
    /// `/routing/isis/lsp/print`.
    RoutingIsisLsp,
    /// `/routing/pimsm/instance/print`.
    RoutingPimsmInstance,
    /// `/routing/pimsm/interface-template/print`.
    RoutingPimsmInterfaceTemplate,
    /// `/routing/pimsm/static-rp/print`.
    RoutingPimsmStaticRp,
    /// `/routing/pimsm/bsr/candidate/print`.
    RoutingPimsmBsrCandidate,
    /// `/routing/pimsm/bsr/rp-candidate/print`.
    RoutingPimsmBsrRpCandidate,
    /// `/routing/filter/rule/print`.
    RoutingFilterRule,
    /// `/routing/filter/select-rule/print`.
    RoutingFilterSelectRule,
    /// `/routing/filter/community-list/print`.
    RoutingCommunityList,
    /// `/routing/filter/community-ext-list/print`.
    RoutingExtendedCommunityList,
    /// `/routing/filter/community-large-list/print`.
    RoutingLargeCommunityList,
    /// `/routing/rip/instance/print`.
    RoutingRipInstance,
    /// `/routing/rip/interface-template/print`.
    RoutingRipInterfaceTemplate,
    /// `/routing/rip/static-neighbor/print`.
    RoutingRipStaticNeighbor,
    /// `/routing/rip/keys/print`.
    RoutingRipKey,
    /// `/routing/rpki/print`.
    RoutingRpki,
    /// `/routing/igmp-proxy/interface/print`.
    RoutingIgmpProxyInterface,
    /// `/routing/gmp/print`.
    RoutingGmp,
    /// `/routing/fantasy/print`.
    RoutingFantasy,
    /// `/routing/filter/num-list/print`.
    RoutingFilterNumList,
    /// `RouterOS` 6 `/routing/filter/print`.
    RoutingFilterV6,
    /// `RouterOS` 6 `/routing/prefix-lists/print`.
    RoutingPrefixListV6,
    /// `RouterOS` 6 `/routing/ospf/network/print`.
    RoutingOspfNetworkV6,
    /// `RouterOS` 6 `/routing/rip/network/print`.
    RoutingRipNetworkV6,
    /// `RouterOS` 6 `/routing/bgp/network/print`.
    RoutingBgpNetworkV6,
    /// `RouterOS` 6 `/routing/bgp/aggregate/print`.
    RoutingBgpAggregateV6,
    /// `RouterOS` 6 `/routing/bgp/instance/vrf/print`.
    RoutingBgpInstanceVrfV6,
    /// `RouterOS` 6 `/routing/rip/interface/print`.
    RoutingRipInterfaceV6,
    /// `RouterOS` 6 `/routing/ospf/interface/print`.
    RoutingOspfInterfaceV6,
    /// `RouterOS` 6 `/routing/ospf/nbma-neighbor/print`.
    RoutingOspfNbmaNeighborV6,
    /// `RouterOS` 6 `/routing/ospf/sham-link/print`.
    RoutingOspfShamLinkV6,
    /// `/routing/ospf/virtual-link/print` on legacy releases.
    RoutingOspfVirtualLinkV6,
    /// `RouterOS` 6 `/routing/rip/neighbor/print`.
    RoutingRipNeighborV6,
    /// `RouterOS` 6 `/routing/mme/interface/print`.
    RoutingMmeInterfaceV6,
    /// `RouterOS` 6 `/routing/mme/network/print`.
    RoutingMmeNetworkV6,
    /// `RouterOS` print command `/routing/bgp/instance/print`.
    BgpInstance,
    /// `/routing/bgp/vpls/print`.
    BgpVpls,
    /// `/routing/bgp/evpn/print`.
    BgpEvpn,
    /// `/routing/bgp/vpn/print`.
    BgpVpn,

    /// `/routing/bgp/advertisements/print`.
    BgpAdvertisement,
    /// `RouterOS` print command.
    BgpConnection,
    /// `RouterOS` print command.
    BgpPeer,
    /// `RouterOS` print command.
    BgpSession,
    /// `RouterOS` print command.
    BgpTemplate,
    /// `RouterOS` print command.
    IgmpProxy,
    /// `RouterOS` print command.
    RoutingId,
    /// `RouterOS` print command.
    RoutingNexthop,
    /// `RouterOS` print command.
    RoutingRoute,
    /// `RouterOS` print command.
    RoutingSettings,
    /// `RouterOS` print command.
    RoutingStatsMemory,
    /// `RouterOS` print command.
    RoutingStatsOrigin,
    /// `RouterOS` print command.
    RoutingStatsProcess,
    /// `RouterOS` print command.
    RoutingStatsStep,
    /// `RouterOS` print command.
    RoutingTable,
}

impl Routing {
    /// All command variants in generated order.
    pub const ALL: &[Self] = &[
        Self::RoutingBfdInterface,
        Self::RoutingBfdConfiguration,
        Self::RoutingMme,
        Self::RoutingRip,
        Self::RoutingRule,
        Self::RoutingRouteRule,
        Self::RoutingOspfArea,
        Self::RoutingOspfInstance,
        Self::RoutingOspfAreaRange,
        Self::RoutingOspfStaticNeighbor,
        Self::RoutingOspfInterfaceTemplate,
        Self::RoutingOspfLsa,
        Self::RoutingIsisInstance,
        Self::RoutingIsisInterfaceTemplate,
        Self::RoutingIsisInterface,
        Self::RoutingIsisLsp,
        Self::RoutingPimsmInstance,
        Self::RoutingPimsmInterfaceTemplate,
        Self::RoutingPimsmStaticRp,
        Self::RoutingPimsmBsrCandidate,
        Self::RoutingPimsmBsrRpCandidate,
        Self::RoutingFilterRule,
        Self::RoutingFilterSelectRule,
        Self::RoutingCommunityList,
        Self::RoutingExtendedCommunityList,
        Self::RoutingLargeCommunityList,
        Self::RoutingRipInstance,
        Self::RoutingRipInterfaceTemplate,
        Self::RoutingRipStaticNeighbor,
        Self::RoutingRipKey,
        Self::RoutingRpki,
        Self::RoutingIgmpProxyInterface,
        Self::RoutingGmp,
        Self::RoutingFantasy,
        Self::RoutingFilterNumList,
        Self::RoutingFilterV6,
        Self::RoutingPrefixListV6,
        Self::RoutingOspfNetworkV6,
        Self::RoutingRipNetworkV6,
        Self::RoutingBgpNetworkV6,
        Self::RoutingBgpAggregateV6,
        Self::RoutingBgpInstanceVrfV6,
        Self::RoutingRipInterfaceV6,
        Self::RoutingOspfInterfaceV6,
        Self::RoutingOspfNbmaNeighborV6,
        Self::RoutingOspfShamLinkV6,
        Self::RoutingOspfVirtualLinkV6,
        Self::RoutingRipNeighborV6,
        Self::RoutingMmeInterfaceV6,
        Self::RoutingMmeNetworkV6,
        Self::BgpInstance,
        Self::BgpVpls,
        Self::BgpEvpn,
        Self::BgpVpn,
        Self::BgpAdvertisement,
        Self::BgpConnection,
        Self::BgpPeer,
        Self::BgpSession,
        Self::BgpTemplate,
        Self::IgmpProxy,
        Self::RoutingId,
        Self::RoutingNexthop,
        Self::RoutingRoute,
        Self::RoutingSettings,
        Self::RoutingStatsMemory,
        Self::RoutingStatsOrigin,
        Self::RoutingStatsProcess,
        Self::RoutingStatsStep,
        Self::RoutingTable,
    ];

    /// Return the `RouterOS` API command path.
    pub const fn as_path(self) -> &'static str {
        match self {
            Self::BgpAdvertisement => "/routing/bgp/advertisements/print",
            Self::RoutingBfdInterface => "/routing/bfd/interface/print",
            Self::RoutingBfdConfiguration => "/routing/bfd/configuration/print",
            Self::RoutingMme => "/routing/mme/print",
            Self::RoutingRip => "/routing/rip/print",
            Self::RoutingRule => "/routing/rule/print",
            Self::RoutingRouteRule => "/routing/route/rule/print",
            Self::RoutingOspfArea => "/routing/ospf/area/print",
            Self::RoutingOspfInstance => "/routing/ospf/instance/print",
            Self::RoutingOspfAreaRange => "/routing/ospf/area/range/print",
            Self::RoutingOspfStaticNeighbor => "/routing/ospf/static-neighbor/print",
            Self::RoutingOspfInterfaceTemplate => "/routing/ospf/interface-template/print",
            Self::RoutingOspfLsa => "/routing/ospf/lsa/print",
            Self::RoutingIsisInstance => "/routing/isis/instance/print",
            Self::RoutingIsisInterfaceTemplate => "/routing/isis/interface-template/print",
            Self::RoutingIsisInterface => "/routing/isis/interface/print",
            Self::RoutingIsisLsp => "/routing/isis/lsp/print",
            Self::RoutingPimsmInstance => "/routing/pimsm/instance/print",
            Self::RoutingPimsmInterfaceTemplate => "/routing/pimsm/interface-template/print",
            Self::RoutingPimsmStaticRp => "/routing/pimsm/static-rp/print",
            Self::RoutingPimsmBsrCandidate => "/routing/pimsm/bsr/candidate/print",
            Self::RoutingPimsmBsrRpCandidate => "/routing/pimsm/bsr/rp-candidate/print",
            Self::RoutingFilterRule => "/routing/filter/rule/print",
            Self::RoutingFilterSelectRule => "/routing/filter/select-rule/print",
            Self::RoutingCommunityList => "/routing/filter/community-list/print",
            Self::RoutingExtendedCommunityList => "/routing/filter/community-ext-list/print",
            Self::RoutingLargeCommunityList => "/routing/filter/community-large-list/print",
            Self::RoutingRipInstance => "/routing/rip/instance/print",
            Self::RoutingRipInterfaceTemplate => "/routing/rip/interface-template/print",
            Self::RoutingRipStaticNeighbor => "/routing/rip/static-neighbor/print",
            Self::RoutingRipKey => "/routing/rip/keys/print",
            Self::RoutingRpki => "/routing/rpki/print",
            Self::RoutingIgmpProxyInterface => "/routing/igmp-proxy/interface/print",
            Self::RoutingFantasy => "/routing/fantasy/print",
            Self::RoutingGmp => "/routing/gmp/print",
            Self::RoutingFilterNumList => "/routing/filter/num-list/print",
            Self::RoutingFilterV6 => "/routing/filter/print",
            Self::RoutingPrefixListV6 => "/routing/prefix-lists/print",
            Self::RoutingOspfNetworkV6 => "/routing/ospf/network/print",
            Self::RoutingRipNetworkV6 => "/routing/rip/network/print",
            Self::RoutingBgpNetworkV6 => "/routing/bgp/network/print",
            Self::RoutingBgpAggregateV6 => "/routing/bgp/aggregate/print",
            Self::RoutingBgpInstanceVrfV6 => "/routing/bgp/instance/vrf/print",
            Self::RoutingRipInterfaceV6 => "/routing/rip/interface/print",
            Self::RoutingOspfInterfaceV6 => "/routing/ospf/interface/print",
            Self::RoutingOspfNbmaNeighborV6 => "/routing/ospf/nbma-neighbor/print",
            Self::RoutingOspfShamLinkV6 => "/routing/ospf/sham-link/print",
            Self::RoutingOspfVirtualLinkV6 => "/routing/ospf/virtual-link/print",
            Self::RoutingRipNeighborV6 => "/routing/rip/neighbor/print",
            Self::RoutingMmeInterfaceV6 => "/routing/mme/interface/print",
            Self::RoutingMmeNetworkV6 => "/routing/mme/network/print",
            Self::BgpVpls => "/routing/bgp/vpls/print",
            Self::BgpEvpn => "/routing/bgp/evpn/print",
            Self::BgpVpn => "/routing/bgp/vpn/print",
            Self::BgpInstance => "/routing/bgp/instance/print",
            Self::BgpConnection => ROUTING_BGP_CONNECTION_PRINT,
            Self::BgpPeer => ROUTING_BGP_PEER_PRINT,
            Self::BgpSession => ROUTING_BGP_SESSION_PRINT,
            Self::BgpTemplate => ROUTING_BGP_TEMPLATE_PRINT,
            Self::IgmpProxy => ROUTING_IGMP_PROXY_PRINT,
            Self::RoutingId => ROUTING_ROUTING_ID_PRINT,
            Self::RoutingNexthop => ROUTING_ROUTING_NEXTHOP_PRINT,
            Self::RoutingRoute => ROUTING_ROUTING_ROUTE_PRINT,
            Self::RoutingSettings => ROUTING_ROUTING_SETTINGS_PRINT,
            Self::RoutingStatsMemory => ROUTING_ROUTING_STATS_MEMORY_PRINT,
            Self::RoutingStatsOrigin => ROUTING_ROUTING_STATS_ORIGIN_PRINT,
            Self::RoutingStatsProcess => ROUTING_ROUTING_STATS_PROCESS_PRINT,
            Self::RoutingStatsStep => ROUTING_ROUTING_STATS_STEP_PRINT,
            Self::RoutingTable => ROUTING_ROUTING_TABLE_PRINT,
        }
    }
}

mikrotik_common::impl_command_display!(Routing);
