// SPDX-License-Identifier: MIT OR Apache-2.0

//! `RouterOS` IP and IPv6 print command paths.

/// `RouterOS` print command `/ip/address/print`.
const IP_ADDRESS_PRINT: &str = "/ip/address/print";

/// `RouterOS` print command `/ip/arp/print`.
const IP_ARP_ENTRY_PRINT: &str = "/ip/arp/print";

/// `RouterOS` print command `/ip/dhcp-client/print`.
const IP_DHCP_CLIENT_PRINT: &str = "/ip/dhcp-client/print";

/// `RouterOS` print command `/ip/dhcp-server/lease/print`.
const IP_DHCP_LEASE_PRINT: &str = "/ip/dhcp-server/lease/print";

/// `RouterOS` print command `/ip/dhcp-server/print`.
const IP_DHCP_SERVER_PRINT: &str = "/ip/dhcp-server/print";

/// `RouterOS` print command `/ip/dhcp-server/network/print`.
const IP_DHCP_SERVER_NETWORK_PRINT: &str = "/ip/dhcp-server/network/print";

/// `RouterOS` print command `/ip/dns/print`.
const IP_DNS_PRINT: &str = "/ip/dns/print";

/// `RouterOS` print command `/ip/dns/cache/print`.
const IP_DNS_CACHE_ENTRY_PRINT: &str = "/ip/dns/cache/print";

/// `RouterOS` print command `/ip/firewall/address-list/print`.
const IP_FIREWALL_ADDRESS_LIST_ENTRY_PRINT: &str = "/ip/firewall/address-list/print";

/// `RouterOS` print command `/ip/firewall/connection/print`.
const IP_FIREWALL_CONNECTION_PRINT: &str = "/ip/firewall/connection/print";

/// `RouterOS` print command `/ip/firewall/connection/tracking/print`.
const IP_FIREWALL_CONNECTION_TRACKING_PRINT: &str = "/ip/firewall/connection/tracking/print";

/// `RouterOS` print command `/ip/firewall/filter/print`.
const IP_FIREWALL_RULE_FILTER_PRINT: &str = "/ip/firewall/filter/print";

/// `RouterOS` print command `/ip/firewall/mangle/print`.
const IP_FIREWALL_RULE_MANGLE_PRINT: &str = "/ip/firewall/mangle/print";

/// `RouterOS` print command `/ip/firewall/nat/print`.
const IP_FIREWALL_RULE_NAT_PRINT: &str = "/ip/firewall/nat/print";

/// `RouterOS` print command `/ip/firewall/raw/print`.
const IP_FIREWALL_RULE_RAW_PRINT: &str = "/ip/firewall/raw/print";

/// `RouterOS` print command `/ip/firewall/service-port/print`.
const IP_FIREWALL_SERVICE_PORT_PRINT: &str = "/ip/firewall/service-port/print";

/// `RouterOS` print command `/ip/hotspot/profile/print`.
const IP_HOTSPOT_PROFILE_PRINT: &str = "/ip/hotspot/profile/print";

/// `RouterOS` print command `/ip/hotspot/user/print`.
const IP_HOTSPOT_USER_PRINT: &str = "/ip/hotspot/user/print";

/// `RouterOS` print command `/ip/cloud/print`.
const IP_IP_CLOUD_PRINT: &str = "/ip/cloud/print";

/// `RouterOS` print command `/ip/pool/print`.
const IP_IP_POOL_PRINT: &str = "/ip/pool/print";

/// `RouterOS` print command `/ip/pool/used/print`.
const IP_IP_POOL_USED_PRINT: &str = "/ip/pool/used/print";

/// `RouterOS` print command `/ip/proxy/print`.
const IP_IP_PROXY_PRINT: &str = "/ip/proxy/print";

/// `RouterOS` print command `/ip/service/print`.
const IP_IP_SERVICE_PRINT: &str = "/ip/service/print";

/// `RouterOS` print command `/ip/settings/print`.
const IP_IP_SETTINGS_PRINT: &str = "/ip/settings/print";

/// `RouterOS` print command `/ip/ipsec/policy/print`.
const IP_IPSEC_POLICY_PRINT: &str = "/ip/ipsec/policy/print";

/// `RouterOS` print command `/ip/ipsec/profile/print`.
const IP_IPSEC_PROFILE_PRINT: &str = "/ip/ipsec/profile/print";

/// `RouterOS` print command `/ip/ipsec/proposal/print`.
const IP_IPSEC_PROPOSAL_PRINT: &str = "/ip/ipsec/proposal/print";

/// `RouterOS` print command `/ip/ipsec/statistics/print`.
const IP_IPSEC_STATISTICS_PRINT: &str = "/ip/ipsec/statistics/print";

/// `RouterOS` print command `/ipv6/address/print`.
const IP_IPV6_ADDRESS_PRINT: &str = "/ipv6/address/print";

/// `RouterOS` print command `/ipv6/neighbor/print`.
const IP_IPV6_NEIGHBOR_PRINT: &str = "/ipv6/neighbor/print";

/// `RouterOS` print command `/ipv6/nd/print`.
const IP_IPV6_NEIGHBOR_DISCOVERY_PRINT: &str = "/ipv6/nd/print";

/// `RouterOS` print command `/ipv6/route/print`.
const IP_IPV6_ROUTE_PRINT: &str = "/ipv6/route/print";

/// `RouterOS` print command `/ipv6/settings/print`.
const IP_IPV6_SETTINGS_PRINT: &str = "/ipv6/settings/print";

/// `RouterOS` print command `/ip/nat-pmp/print`.
const IP_NAT_PMP_PRINT: &str = "/ip/nat-pmp/print";

/// `RouterOS` print command `/ip/neighbor/print`.
const IP_NEIGHBOR_PRINT: &str = "/ip/neighbor/print";

/// `RouterOS` print command `/ip/neighbor/discovery-settings/print`.
const IP_NEIGHBOR_DISCOVERY_SETTINGS_PRINT: &str = "/ip/neighbor/discovery-settings/print";

/// `RouterOS` print command `/ip/route/print`.
const IP_ROUTE_PRINT: &str = "/ip/route/print";

/// `RouterOS` print command `/ip/smb/print`.
const IP_SMB_PRINT: &str = "/ip/smb/print";

/// `RouterOS` print command `/ip/smb/shares/print`.
const IP_SMB_SHARE_PRINT: &str = "/ip/smb/shares/print";

/// `RouterOS` print command `/ip/socks/print`.
const IP_SOCKS_PRINT: &str = "/ip/socks/print";

/// `RouterOS` print command `/ip/ssh/print`.
const IP_SSH_PRINT: &str = "/ip/ssh/print";

/// `RouterOS` print command `/ip/traffic-flow/print`.
const IP_TRAFFIC_FLOW_PRINT: &str = "/ip/traffic-flow/print";

/// `RouterOS` print command `/ip/upnp/print`.
const IP_UPNP_PRINT: &str = "/ip/upnp/print";

/// `RouterOS` print command `/ip/vrf/print`.
const IP_VRF_PRINT: &str = "/ip/vrf/print";

/// `RouterOS` print commands in this command family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Ip {
    /// `/ip/accounting/print`.
    IpAccounting,
    /// `/ip/accounting/uncounted/print`.
    IpAccountingUncounted,
    /// `/ip/accounting/web-access/print`.
    IpAccountingWebAccess,
    /// `/ip/packing/print`.
    IpPacking,
    /// `/ip/socksify/print`.
    Socksify,
    /// `/ip/reverse-proxy/print`.
    ReverseProxy,
    /// `/ip/route/cache/print`.
    IpRouteCache,
    /// `/ip/route/nexthop/print`.
    IpRouteNexthop,
    /// `RouterOS` 6 `/ip/route/rule/print`.
    IpRouteRuleV6,
    /// `RouterOS` 6 `/ip/route/vrf/print`.
    IpRouteVrfV6,
    /// `/ip/hotspot/walled-garden/ip/print`.
    HotspotWalledGardenIpRule,
    /// `/ip/dhcp-server/matcher/print`.
    DhcpServerMatcher,
    /// `/ip/dhcp-server/vendor-class-id/print`.
    DhcpServerVendorClassId,
    /// `/ip/nat-pmp/interfaces/print`.
    NatPmpInterface,
    /// `/ip/proxy/direct/print`.
    ProxyDirectRule,
    /// `/ip/proxy/connections/print` runtime connections.
    ProxyConnection,
    /// `/ip/socks/connections/print` runtime connections.
    SocksConnection,
    /// `/ip/proxy/cache/print` cache policy rules.
    ProxyCacheRule,
    /// `/ip/socks/users/print`.
    SocksUser,
    /// `/ip/hotspot/print`.
    HotspotServer,
    /// `/ip/ipsec/identity/print`.
    IpsecIdentity,
    /// `/ip/tftp/print`.
    TftpRule,
    /// `/ipv6/firewall/address-list/print`.
    Ipv6FirewallAddressList,
    /// `/ipv6/dhcp-client/print`.
    Ipv6DhcpClient,
    /// `/ipv6/dhcp-client/option/print`.
    Ipv6DhcpClientOption,
    /// `/ipv6/dhcp-server/print`.
    Ipv6DhcpServer,
    /// `/ipv6/dhcp-server/binding/print`.
    Ipv6DhcpServerBinding,
    /// `/ipv6/dhcp-server/option/print`.
    Ipv6DhcpServerOption,
    /// `/ipv6/dhcp-server/option/sets/print`.
    Ipv6DhcpServerOptionSet,
    /// `/ipv6/dhcp-relay/print`.
    Ipv6DhcpRelay,
    /// `/ipv6/firewall/filter/print`.
    Ipv6FirewallFilter,
    /// `/ipv6/firewall/connection/print`.
    Ipv6FirewallConnection,
    /// `/ipv6/firewall/mangle/print`.
    Ipv6FirewallMangle,
    /// `/ipv6/firewall/nat/print`.
    Ipv6FirewallNat,
    /// `/ipv6/firewall/raw/print`.
    Ipv6FirewallRaw,
    /// `/ipv6/pool/print`.
    Ipv6Pool,
    /// `/ip/dhcp-server/alert/print`.
    DhcpServerAlert,
    /// `/ip/dhcp-server/option/sets/print`.
    DhcpServerOptionSet,
    /// `/ip/hotspot/walled-garden/print`.
    HotspotWalledGarden,
    /// `/ip/proxy/access/print`.
    ProxyAccess,
    /// `/ip/socks/access/print`.
    SocksAccess,
    /// `/ip/upnp/interfaces/print`.
    UpnpInterface,
    /// `/ip/dhcp-server/option/print`.
    DhcpServerOption,
    /// `/ip/hotspot/ip-binding/print`.
    HotspotIpBinding,
    /// `/ip/traffic-flow/target/print`.
    TrafficFlowTarget,
    /// `/ip/dhcp-relay/print`.
    DhcpRelay,
    /// `/ip/firewall/layer7-protocol/print`.
    FirewallLayer7Protocol,
    /// `/ip/cloud/advanced/print`.
    IpCloudAdvanced,
    /// `/ip/cloud/back-to-home-file/settings/print`.
    IpCloudBackToHomeFileSettings,
    /// `/ip/dhcp-server/config/print`.
    IpDhcpServerConfig,
    /// `/ip/hotspot/service-port/print`.
    IpHotspotServicePort,
    /// `/ip/ipsec/key/qkd/print`.
    IpIpsecKeyQkd,
    /// Stored RSA key metadata.
    IpsecRsaKey,
    /// Legacy stored RSA key metadata.
    LegacyIpsecRsaKey,
    /// Stored preshared keys.
    IpsecPskKey,
    /// `/ip/ipsec/policy/group/print`.
    IpIpsecPolicyGroup,
    /// `/ip/media/settings/print`.
    IpMediaSettings,
    /// `/ip/proxy/inserts/print`.
    IpProxyInserts,
    /// `/ip/proxy/lookups/print`.
    IpProxyLookups,
    /// `/ip/proxy/refreshes/print`.
    IpProxyRefreshes,
    /// `/ip/service/webserver/print`.
    IpServiceWebserver,
    /// `/ip/smb/users/print`.
    IpSmbUsers,
    /// `/ip/tftp/settings/print`.
    IpTftpSettings,
    /// `/ip/traffic-flow/ipfix/print`.
    IpTrafficFlowIpfix,
    /// `/ipv6/dhcp-relay/option/print`.
    Ipv6DhcpRelayOption,
    /// `/ipv6/nd/prefix/default/print`.
    Ipv6NdPrefixDefault,
    /// `/ipv6/nd/prefix/print`.
    Ipv6NdPrefix,
    /// `/ipv6/nd/proxy/print`.
    Ipv6NdProxy,
    /// `/ipv6/nd/settings/print`.
    Ipv6NdSettings,
    /// `/ip/dns/cache/all/print`.
    DnsCacheAllEntry,
    /// `/ip/dhcp-client/option/print`.
    DhcpClientOption,
    /// `/ip/ipsec/mode-config/print`.
    IpsecModeConfig,
    /// `/ip/ipsec/settings/print`.
    IpsecSettings,
    /// `/ip/hotspot/user/profile/print`.
    HotspotUserProfile,
    /// `RouterOS` print command `/ip/ipsec/peer/print`.
    IpsecPeer,
    /// `RouterOS` print command `/ip/dns/static/print`.
    DnsStaticEntry,
    /// `RouterOS` print command `/ip/dns/adlist/print`.
    DnsAdlist,
    /// `/ip/dns/forwarders/print`.
    DnsForwarder,
    /// `/ip/kid-control/print`.
    KidControl,
    /// `/ip/kid-control/device/print`.
    KidControlDevice,
    /// `RouterOS` print command.
    Address,
    /// `RouterOS` print command.
    ArpEntry,
    /// `RouterOS` print command.
    DhcpClient,
    /// `RouterOS` print command.
    DhcpLease,
    /// `RouterOS` print command.
    DhcpServer,
    /// `RouterOS` print command.
    DhcpServerNetwork,
    /// `RouterOS` print command.
    Dns,
    /// `RouterOS` print command.
    DnsCacheEntry,
    /// `RouterOS` print command.
    FirewallAddressListEntry,
    /// `RouterOS` print command.
    FirewallConnection,
    /// `RouterOS` print command.
    FirewallConnectionTracking,
    /// `RouterOS` print command.
    FirewallRuleFilter,
    /// `RouterOS` print command.
    FirewallRuleMangle,
    /// `RouterOS` print command.
    FirewallRuleNat,
    /// `RouterOS` print command.
    FirewallRuleRaw,
    /// `/ip/firewall/calea/print`.
    FirewallCaleaRule,
    /// `RouterOS` print command.
    FirewallServicePort,
    /// `RouterOS` print command.
    HotspotProfile,
    /// `RouterOS` print command.
    HotspotUser,
    /// `RouterOS` print command.
    IpCloud,
    /// `RouterOS` print command.
    IpPool,
    /// `RouterOS` print command.
    IpPoolUsed,
    /// `RouterOS` print command.
    IpProxy,
    /// `RouterOS` print command.
    IpService,
    /// `RouterOS` print command.
    IpSettings,
    /// `RouterOS` print command.
    IpsecPolicy,
    /// Live phase-one peers.
    IpsecActivePeer,
    /// Installed phase-two security associations.
    IpsecInstalledSa,
    /// `RouterOS` print command.
    IpsecProfile,
    /// `RouterOS` print command.
    IpsecProposal,
    /// `RouterOS` print command.
    IpsecStatistics,
    /// `RouterOS` print command.
    Ipv6Address,
    /// `RouterOS` print command.
    Ipv6Neighbor,
    /// `RouterOS` print command.
    Ipv6NeighborDiscovery,
    /// `RouterOS` print command.
    Ipv6Route,
    /// `RouterOS` print command.
    Ipv6Settings,
    /// `RouterOS` print command.
    NatPmp,
    /// `RouterOS` print command.
    Neighbor,
    /// `RouterOS` print command.
    NeighborDiscoverySettings,
    /// `RouterOS` print command.
    Route,
    /// `RouterOS` print command.
    Smb,
    /// `RouterOS` print command.
    SmbShare,
    /// `RouterOS` print command.
    Socks,
    /// `RouterOS` print command.
    Ssh,
    /// `RouterOS` print command.
    TrafficFlow,
    /// `RouterOS` print command.
    Upnp,
    /// `RouterOS` print command.
    Vrf,
}

impl Ip {
    /// All command variants in generated order.
    pub const ALL: &[Self] = &[
        Self::IpAccounting,
        Self::IpAccountingUncounted,
        Self::IpAccountingWebAccess,
        Self::IpPacking,
        Self::Socksify,
        Self::ReverseProxy,
        Self::IpRouteCache,
        Self::IpRouteNexthop,
        Self::IpRouteRuleV6,
        Self::IpRouteVrfV6,
        Self::HotspotWalledGardenIpRule,
        Self::DhcpServerMatcher,
        Self::DhcpServerVendorClassId,
        Self::NatPmpInterface,
        Self::ProxyDirectRule,
        Self::ProxyConnection,
        Self::SocksConnection,
        Self::ProxyCacheRule,
        Self::SocksUser,
        Self::HotspotServer,
        Self::IpsecIdentity,
        Self::TftpRule,
        Self::Ipv6FirewallAddressList,
        Self::Ipv6DhcpClient,
        Self::Ipv6DhcpClientOption,
        Self::Ipv6DhcpServer,
        Self::Ipv6DhcpServerBinding,
        Self::Ipv6DhcpServerOption,
        Self::Ipv6DhcpServerOptionSet,
        Self::Ipv6DhcpRelay,
        Self::Ipv6FirewallFilter,
        Self::Ipv6FirewallConnection,
        Self::Ipv6FirewallMangle,
        Self::Ipv6FirewallNat,
        Self::Ipv6FirewallRaw,
        Self::Ipv6Pool,
        Self::DhcpServerAlert,
        Self::DhcpServerOptionSet,
        Self::HotspotWalledGarden,
        Self::ProxyAccess,
        Self::SocksAccess,
        Self::UpnpInterface,
        Self::DhcpServerOption,
        Self::HotspotIpBinding,
        Self::TrafficFlowTarget,
        Self::DhcpRelay,
        Self::FirewallLayer7Protocol,
        Self::IpCloudAdvanced,
        Self::IpCloudBackToHomeFileSettings,
        Self::IpDhcpServerConfig,
        Self::IpHotspotServicePort,
        Self::IpIpsecKeyQkd,
        Self::IpsecRsaKey,
        Self::LegacyIpsecRsaKey,
        Self::IpsecPskKey,
        Self::IpIpsecPolicyGroup,
        Self::IpMediaSettings,
        Self::IpProxyInserts,
        Self::IpProxyLookups,
        Self::IpProxyRefreshes,
        Self::IpServiceWebserver,
        Self::IpSmbUsers,
        Self::IpTftpSettings,
        Self::IpTrafficFlowIpfix,
        Self::Ipv6DhcpRelayOption,
        Self::Ipv6NdPrefixDefault,
        Self::Ipv6NdPrefix,
        Self::Ipv6NdProxy,
        Self::Ipv6NdSettings,
        Self::DnsCacheAllEntry,
        Self::DhcpClientOption,
        Self::IpsecModeConfig,
        Self::IpsecSettings,
        Self::HotspotUserProfile,
        Self::IpsecPeer,
        Self::DnsStaticEntry,
        Self::DnsAdlist,
        Self::DnsForwarder,
        Self::KidControl,
        Self::KidControlDevice,
        Self::Address,
        Self::ArpEntry,
        Self::DhcpClient,
        Self::DhcpLease,
        Self::DhcpServer,
        Self::DhcpServerNetwork,
        Self::Dns,
        Self::DnsCacheEntry,
        Self::FirewallAddressListEntry,
        Self::FirewallConnection,
        Self::FirewallConnectionTracking,
        Self::FirewallRuleFilter,
        Self::FirewallRuleMangle,
        Self::FirewallRuleNat,
        Self::FirewallRuleRaw,
        Self::FirewallCaleaRule,
        Self::FirewallServicePort,
        Self::HotspotProfile,
        Self::HotspotUser,
        Self::IpCloud,
        Self::IpPool,
        Self::IpPoolUsed,
        Self::IpProxy,
        Self::IpService,
        Self::IpSettings,
        Self::IpsecPolicy,
        Self::IpsecActivePeer,
        Self::IpsecInstalledSa,
        Self::IpsecProfile,
        Self::IpsecProposal,
        Self::IpsecStatistics,
        Self::Ipv6Address,
        Self::Ipv6Neighbor,
        Self::Ipv6NeighborDiscovery,
        Self::Ipv6Route,
        Self::Ipv6Settings,
        Self::NatPmp,
        Self::Neighbor,
        Self::NeighborDiscoverySettings,
        Self::Route,
        Self::Smb,
        Self::SmbShare,
        Self::Socks,
        Self::Ssh,
        Self::TrafficFlow,
        Self::Upnp,
        Self::Vrf,
    ];

    /// Return the `RouterOS` API command path.
    #[allow(
        clippy::too_many_lines,
        reason = "the exhaustive command-to-path mapping is clearest as one match"
    )]
    pub const fn as_path(self) -> &'static str {
        match self {
            Self::IpAccounting => "/ip/accounting/print",
            Self::IpAccountingUncounted => "/ip/accounting/uncounted/print",
            Self::IpAccountingWebAccess => "/ip/accounting/web-access/print",
            Self::IpPacking => "/ip/packing/print",
            Self::Socksify => "/ip/socksify/print",
            Self::ReverseProxy => "/ip/reverse-proxy/print",
            Self::IpRouteCache => "/ip/route/cache/print",
            Self::IpRouteNexthop => "/ip/route/nexthop/print",
            Self::IpRouteRuleV6 => "/ip/route/rule/print",
            Self::IpRouteVrfV6 => "/ip/route/vrf/print",
            Self::HotspotWalledGardenIpRule => "/ip/hotspot/walled-garden/ip/print",
            Self::DhcpServerMatcher => "/ip/dhcp-server/matcher/print",
            Self::DhcpServerVendorClassId => "/ip/dhcp-server/vendor-class-id/print",
            Self::NatPmpInterface => "/ip/nat-pmp/interfaces/print",
            Self::ProxyDirectRule => "/ip/proxy/direct/print",
            Self::ProxyConnection => "/ip/proxy/connections/print",
            Self::SocksConnection => "/ip/socks/connections/print",
            Self::ProxyCacheRule => "/ip/proxy/cache/print",
            Self::SocksUser => "/ip/socks/users/print",
            Self::HotspotServer => "/ip/hotspot/print",
            Self::IpsecIdentity => "/ip/ipsec/identity/print",
            Self::TftpRule => "/ip/tftp/print",
            Self::Ipv6FirewallAddressList => "/ipv6/firewall/address-list/print",
            Self::Ipv6DhcpClient => "/ipv6/dhcp-client/print",
            Self::Ipv6DhcpClientOption => "/ipv6/dhcp-client/option/print",
            Self::Ipv6DhcpServer => "/ipv6/dhcp-server/print",
            Self::Ipv6DhcpServerBinding => "/ipv6/dhcp-server/binding/print",
            Self::Ipv6DhcpServerOption => "/ipv6/dhcp-server/option/print",
            Self::Ipv6DhcpServerOptionSet => "/ipv6/dhcp-server/option/sets/print",
            Self::Ipv6DhcpRelay => "/ipv6/dhcp-relay/print",
            Self::Ipv6FirewallFilter => "/ipv6/firewall/filter/print",
            Self::Ipv6FirewallConnection => "/ipv6/firewall/connection/print",
            Self::Ipv6FirewallMangle => "/ipv6/firewall/mangle/print",
            Self::Ipv6FirewallNat => "/ipv6/firewall/nat/print",
            Self::Ipv6FirewallRaw => "/ipv6/firewall/raw/print",
            Self::Ipv6Pool => "/ipv6/pool/print",
            Self::DhcpServerAlert => "/ip/dhcp-server/alert/print",
            Self::DhcpServerOptionSet => "/ip/dhcp-server/option/sets/print",
            Self::HotspotWalledGarden => "/ip/hotspot/walled-garden/print",
            Self::ProxyAccess => "/ip/proxy/access/print",
            Self::SocksAccess => "/ip/socks/access/print",
            Self::UpnpInterface => "/ip/upnp/interfaces/print",
            Self::DhcpServerOption => "/ip/dhcp-server/option/print",
            Self::HotspotIpBinding => "/ip/hotspot/ip-binding/print",
            Self::TrafficFlowTarget => "/ip/traffic-flow/target/print",
            Self::DhcpRelay => "/ip/dhcp-relay/print",
            Self::FirewallLayer7Protocol => "/ip/firewall/layer7-protocol/print",
            Self::IpCloudAdvanced => "/ip/cloud/advanced/print",
            Self::IpCloudBackToHomeFileSettings => "/ip/cloud/back-to-home-file/settings/print",
            Self::IpDhcpServerConfig => "/ip/dhcp-server/config/print",
            Self::IpHotspotServicePort => "/ip/hotspot/service-port/print",
            Self::LegacyIpsecRsaKey => "/ip/ipsec/key/print",
            Self::IpsecRsaKey => "/ip/ipsec/key/rsa/print",
            Self::IpsecPskKey => "/ip/ipsec/key/psk/print",
            Self::IpIpsecKeyQkd => "/ip/ipsec/key/qkd/print",
            Self::IpIpsecPolicyGroup => "/ip/ipsec/policy/group/print",
            Self::IpMediaSettings => "/ip/media/settings/print",
            Self::IpProxyInserts => "/ip/proxy/inserts/print",
            Self::IpProxyLookups => "/ip/proxy/lookups/print",
            Self::IpProxyRefreshes => "/ip/proxy/refreshes/print",
            Self::IpServiceWebserver => "/ip/service/webserver/print",
            Self::IpSmbUsers => "/ip/smb/users/print",
            Self::IpTftpSettings => "/ip/tftp/settings/print",
            Self::IpTrafficFlowIpfix => "/ip/traffic-flow/ipfix/print",
            Self::Ipv6DhcpRelayOption => "/ipv6/dhcp-relay/option/print",
            Self::Ipv6NdPrefixDefault => "/ipv6/nd/prefix/default/print",
            Self::Ipv6NdPrefix => "/ipv6/nd/prefix/print",
            Self::Ipv6NdProxy => "/ipv6/nd/proxy/print",
            Self::Ipv6NdSettings => "/ipv6/nd/settings/print",
            Self::DnsCacheAllEntry => "/ip/dns/cache/all/print",
            Self::DhcpClientOption => "/ip/dhcp-client/option/print",
            Self::IpsecModeConfig => "/ip/ipsec/mode-config/print",
            Self::IpsecSettings => "/ip/ipsec/settings/print",
            Self::HotspotUserProfile => "/ip/hotspot/user/profile/print",
            Self::IpsecPeer => "/ip/ipsec/peer/print",
            Self::DnsStaticEntry => "/ip/dns/static/print",
            Self::DnsAdlist => "/ip/dns/adlist/print",
            Self::DnsForwarder => "/ip/dns/forwarders/print",
            Self::KidControlDevice => "/ip/kid-control/device/print",
            Self::KidControl => "/ip/kid-control/print",
            Self::Address => IP_ADDRESS_PRINT,
            Self::ArpEntry => IP_ARP_ENTRY_PRINT,
            Self::DhcpClient => IP_DHCP_CLIENT_PRINT,
            Self::DhcpLease => IP_DHCP_LEASE_PRINT,
            Self::DhcpServer => IP_DHCP_SERVER_PRINT,
            Self::DhcpServerNetwork => IP_DHCP_SERVER_NETWORK_PRINT,
            Self::Dns => IP_DNS_PRINT,
            Self::DnsCacheEntry => IP_DNS_CACHE_ENTRY_PRINT,
            Self::FirewallAddressListEntry => IP_FIREWALL_ADDRESS_LIST_ENTRY_PRINT,
            Self::FirewallConnection => IP_FIREWALL_CONNECTION_PRINT,
            Self::FirewallConnectionTracking => IP_FIREWALL_CONNECTION_TRACKING_PRINT,
            Self::FirewallRuleFilter => IP_FIREWALL_RULE_FILTER_PRINT,
            Self::FirewallRuleMangle => IP_FIREWALL_RULE_MANGLE_PRINT,
            Self::FirewallRuleNat => IP_FIREWALL_RULE_NAT_PRINT,
            Self::FirewallRuleRaw => IP_FIREWALL_RULE_RAW_PRINT,
            Self::FirewallCaleaRule => "/ip/firewall/calea/print",
            Self::FirewallServicePort => IP_FIREWALL_SERVICE_PORT_PRINT,
            Self::HotspotProfile => IP_HOTSPOT_PROFILE_PRINT,
            Self::HotspotUser => IP_HOTSPOT_USER_PRINT,
            Self::IpCloud => IP_IP_CLOUD_PRINT,
            Self::IpPool => IP_IP_POOL_PRINT,
            Self::IpPoolUsed => IP_IP_POOL_USED_PRINT,
            Self::IpProxy => IP_IP_PROXY_PRINT,
            Self::IpService => IP_IP_SERVICE_PRINT,
            Self::IpSettings => IP_IP_SETTINGS_PRINT,
            Self::IpsecActivePeer => "/ip/ipsec/active-peers/print",
            Self::IpsecInstalledSa => "/ip/ipsec/installed-sa/print",
            Self::IpsecPolicy => IP_IPSEC_POLICY_PRINT,
            Self::IpsecProfile => IP_IPSEC_PROFILE_PRINT,
            Self::IpsecProposal => IP_IPSEC_PROPOSAL_PRINT,
            Self::IpsecStatistics => IP_IPSEC_STATISTICS_PRINT,
            Self::Ipv6Address => IP_IPV6_ADDRESS_PRINT,
            Self::Ipv6Neighbor => IP_IPV6_NEIGHBOR_PRINT,
            Self::Ipv6NeighborDiscovery => IP_IPV6_NEIGHBOR_DISCOVERY_PRINT,
            Self::Ipv6Route => IP_IPV6_ROUTE_PRINT,
            Self::Ipv6Settings => IP_IPV6_SETTINGS_PRINT,
            Self::NatPmp => IP_NAT_PMP_PRINT,
            Self::Neighbor => IP_NEIGHBOR_PRINT,
            Self::NeighborDiscoverySettings => IP_NEIGHBOR_DISCOVERY_SETTINGS_PRINT,
            Self::Route => IP_ROUTE_PRINT,
            Self::Smb => IP_SMB_PRINT,
            Self::SmbShare => IP_SMB_SHARE_PRINT,
            Self::Socks => IP_SOCKS_PRINT,
            Self::Ssh => IP_SSH_PRINT,
            Self::TrafficFlow => IP_TRAFFIC_FLOW_PRINT,
            Self::Upnp => IP_UPNP_PRINT,
            Self::Vrf => IP_VRF_PRINT,
        }
    }
}

mikrotik_common::impl_command_display!(Ip);
