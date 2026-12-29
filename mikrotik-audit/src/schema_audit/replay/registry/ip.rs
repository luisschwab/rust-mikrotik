// SPDX-License-Identifier: MIT OR Apache-2.0

//! Concrete ip response models for offline native replay.

use mikrotik_types::api::ip::Address;
use mikrotik_types::api::ip::ArpEntry;
use mikrotik_types::api::ip::DhcpClient;
use mikrotik_types::api::ip::DhcpClientOption;
use mikrotik_types::api::ip::DhcpLease;
use mikrotik_types::api::ip::DhcpRelay;
use mikrotik_types::api::ip::DhcpServer;
use mikrotik_types::api::ip::DhcpServerAlert;
use mikrotik_types::api::ip::DhcpServerMatcher;
use mikrotik_types::api::ip::DhcpServerNetwork;
use mikrotik_types::api::ip::DhcpServerOption;
use mikrotik_types::api::ip::DhcpServerOptionSet;
use mikrotik_types::api::ip::DhcpServerVendorClassId;
use mikrotik_types::api::ip::Dns;
use mikrotik_types::api::ip::DnsAdlist;
use mikrotik_types::api::ip::DnsCacheEntry;
use mikrotik_types::api::ip::DnsForwarder;
use mikrotik_types::api::ip::DnsStaticEntry;
use mikrotik_types::api::ip::FirewallAddressListEntry;
use mikrotik_types::api::ip::FirewallCaleaRule;
use mikrotik_types::api::ip::FirewallConnection;
use mikrotik_types::api::ip::FirewallConnectionTracking;
use mikrotik_types::api::ip::FirewallLayer7Protocol;
use mikrotik_types::api::ip::FirewallRule;
use mikrotik_types::api::ip::FirewallServicePort;
use mikrotik_types::api::ip::HotspotIpBinding;
use mikrotik_types::api::ip::HotspotProfile;
use mikrotik_types::api::ip::HotspotServer;
use mikrotik_types::api::ip::HotspotUser;
use mikrotik_types::api::ip::HotspotUserProfile;
use mikrotik_types::api::ip::HotspotWalledGarden;
use mikrotik_types::api::ip::HotspotWalledGardenIpRule;
use mikrotik_types::api::ip::IpAccounting;
use mikrotik_types::api::ip::IpAccountingUncounted;
use mikrotik_types::api::ip::IpAccountingWebAccess;
use mikrotik_types::api::ip::IpCloud;
use mikrotik_types::api::ip::IpCloudAdvanced;
use mikrotik_types::api::ip::IpCloudBackToHomeFileSettings;
use mikrotik_types::api::ip::IpDhcpServerConfig;
use mikrotik_types::api::ip::IpHotspotServicePort;
use mikrotik_types::api::ip::IpIpsecKeyQkd;
use mikrotik_types::api::ip::IpIpsecPolicyGroup;
use mikrotik_types::api::ip::IpMediaSettings;
use mikrotik_types::api::ip::IpPacking;
use mikrotik_types::api::ip::IpPool;
use mikrotik_types::api::ip::IpPoolUsed;
use mikrotik_types::api::ip::IpProxy;
use mikrotik_types::api::ip::IpProxyInserts;
use mikrotik_types::api::ip::IpProxyLookups;
use mikrotik_types::api::ip::IpProxyRefreshes;
use mikrotik_types::api::ip::IpRouteCache;
use mikrotik_types::api::ip::IpRouteNexthop;
use mikrotik_types::api::ip::IpRouteRuleV6;
use mikrotik_types::api::ip::IpRouteVrfV6;
use mikrotik_types::api::ip::IpService;
use mikrotik_types::api::ip::IpServiceWebserver;
use mikrotik_types::api::ip::IpSettings;
use mikrotik_types::api::ip::IpSmbUsers;
use mikrotik_types::api::ip::IpTftpSettings;
use mikrotik_types::api::ip::IpTrafficFlowIpfix;
use mikrotik_types::api::ip::IpsecActivePeer;
use mikrotik_types::api::ip::IpsecIdentity;
use mikrotik_types::api::ip::IpsecInstalledSa;
use mikrotik_types::api::ip::IpsecModeConfig;
use mikrotik_types::api::ip::IpsecPeer;
use mikrotik_types::api::ip::IpsecPolicy;
use mikrotik_types::api::ip::IpsecProfile;
use mikrotik_types::api::ip::IpsecProposal;
use mikrotik_types::api::ip::IpsecPskKey;
use mikrotik_types::api::ip::IpsecRsaKey;
use mikrotik_types::api::ip::IpsecSettings;
use mikrotik_types::api::ip::IpsecStatistics;
use mikrotik_types::api::ip::Ipv6Address;
use mikrotik_types::api::ip::Ipv6DhcpClient;
use mikrotik_types::api::ip::Ipv6DhcpClientOption;
use mikrotik_types::api::ip::Ipv6DhcpRelay;
use mikrotik_types::api::ip::Ipv6DhcpRelayOption;
use mikrotik_types::api::ip::Ipv6DhcpServer;
use mikrotik_types::api::ip::Ipv6DhcpServerBinding;
use mikrotik_types::api::ip::Ipv6DhcpServerOption;
use mikrotik_types::api::ip::Ipv6DhcpServerOptionSet;
use mikrotik_types::api::ip::Ipv6FirewallAddressListEntry;
use mikrotik_types::api::ip::Ipv6FirewallFilterRule;
use mikrotik_types::api::ip::Ipv6FirewallMangleRule;
use mikrotik_types::api::ip::Ipv6FirewallNatRule;
use mikrotik_types::api::ip::Ipv6FirewallRawRule;
use mikrotik_types::api::ip::Ipv6NdPrefix;
use mikrotik_types::api::ip::Ipv6NdPrefixDefault;
use mikrotik_types::api::ip::Ipv6NdProxy;
use mikrotik_types::api::ip::Ipv6NdSettings;
use mikrotik_types::api::ip::Ipv6Neighbor;
use mikrotik_types::api::ip::Ipv6NeighborDiscovery;
use mikrotik_types::api::ip::Ipv6Pool;
use mikrotik_types::api::ip::Ipv6Route;
use mikrotik_types::api::ip::Ipv6Settings;
use mikrotik_types::api::ip::KidControl;
use mikrotik_types::api::ip::KidControlDevice;
use mikrotik_types::api::ip::NatPmp;
use mikrotik_types::api::ip::NatPmpInterface;
use mikrotik_types::api::ip::Neighbor;
use mikrotik_types::api::ip::NeighborDiscoverySettings;
use mikrotik_types::api::ip::ProxyAccess;
use mikrotik_types::api::ip::ProxyCacheRule;
use mikrotik_types::api::ip::ProxyConnection;
use mikrotik_types::api::ip::ProxyDirectRule;
use mikrotik_types::api::ip::QkdCachedKey;
use mikrotik_types::api::ip::QkdKeysReply;
use mikrotik_types::api::ip::QkdStatus;
use mikrotik_types::api::ip::ReverseProxy;
use mikrotik_types::api::ip::Route;
use mikrotik_types::api::ip::Smb;
use mikrotik_types::api::ip::SmbShare;
use mikrotik_types::api::ip::Socks;
use mikrotik_types::api::ip::SocksAccess;
use mikrotik_types::api::ip::SocksConnection;
use mikrotik_types::api::ip::SocksUser;
use mikrotik_types::api::ip::Socksify;
use mikrotik_types::api::ip::Ssh;
use mikrotik_types::api::ip::TftpRule;
use mikrotik_types::api::ip::TrafficFlow;
use mikrotik_types::api::ip::TrafficFlowTarget;
use mikrotik_types::api::ip::Upnp;
use mikrotik_types::api::ip::UpnpInterface;
use mikrotik_types::api::ip::Vrf;

use super::Entry;
use super::entry;

/// Return the concrete endpoint/model decoder registrations for this section.
pub(super) fn entries() -> Vec<Entry> {
    vec![
        entry::<FirewallRule>("/ipv6/firewall/raw/print", "ip.firewall-rule"),
        entry::<FirewallRule>("/ipv6/firewall/mangle/print", "ip.firewall-rule"),
        entry::<FirewallRule>("/ipv6/firewall/filter/print", "ip.firewall-rule"),
        entry::<FirewallRule>("/ip/firewall/raw/print", "ip.firewall-rule"),
        entry::<FirewallRule>("/ip/firewall/nat/print", "ip.firewall-rule"),
        entry::<FirewallRule>("/ip/firewall/mangle/print", "ip.firewall-rule"),
        entry::<FirewallRule>("/ip/firewall/filter/print", "ip.firewall-rule"),
        entry::<DnsCacheEntry>("/ip/dns/cache/all/print", "ip.dns-cache-entry"),
        entry::<HotspotWalledGarden>("/ip/hotspot/walled-garden/print", "ip.hotspot-walled-garden"),
        entry::<HotspotWalledGardenIpRule>("/ip/hotspot/walled-garden/ip/print", "ip.hotspot-walled-garden-ip-rule"),
        entry::<NatPmpInterface>("/ip/nat-pmp/interfaces/print", "ip.nat-pmp-interface"),
        entry::<ProxyAccess>("/ip/proxy/access/print", "ip.proxy-access"),
        entry::<SocksAccess>("/ip/socks/access/print", "ip.socks-access"),
        entry::<UpnpInterface>("/ip/upnp/interfaces/print", "ip.upnp-interface"),
        entry::<IpCloudAdvanced>("/ip/cloud/advanced/print", "ip.ip-cloud-advanced"),
        entry::<IpCloudBackToHomeFileSettings>(
            "/ip/cloud/back-to-home-file/settings/print",
            "ip.ip-cloud-back-to-home-file-settings",
        ),
        entry::<IpDhcpServerConfig>("/ip/dhcp-server/config/print", "ip.ip-dhcp-server-config"),
        entry::<IpHotspotServicePort>("/ip/hotspot/service-port/print", "ip.ip-hotspot-service-port"),
        entry::<IpsecRsaKey>("/ip/ipsec/key/print", "ip.ipsec-rsa-key"),
        entry::<IpsecRsaKey>("/ip/ipsec/key/rsa/print", "ip.ipsec-rsa-key"),
        entry::<IpsecPskKey>("/ip/ipsec/key/psk/print", "ip.ipsec-psk-key"),
        entry::<QkdKeysReply>("/system/keymat-provider/qkd-get-key", "ip.qkd-keys-reply"),
        entry::<QkdKeysReply>("/system/keymat-provider/qkd-get-key-with-ids", "ip.qkd-keys-reply"),
        entry::<QkdStatus>("/system/keymat-provider/qkd-get-status", "ip.qkd-status"),
        entry::<QkdKeysReply>("/ip/ipsec/key/qkd/get-key", "ip.qkd-keys-reply"),
        entry::<QkdKeysReply>("/ip/ipsec/key/qkd/get-key-with-ids", "ip.qkd-keys-reply"),
        entry::<QkdStatus>("/ip/ipsec/key/qkd/get-status", "ip.qkd-status"),
        entry::<QkdCachedKey>("/ip/ipsec/key/qkd/get-key-cached", "ip.qkd-cached-key"),
        entry::<IpIpsecKeyQkd>("/ip/ipsec/key/qkd/print", "ip.ip-ipsec-key-qkd"),
        entry::<IpIpsecPolicyGroup>("/ip/ipsec/policy/group/print", "ip.ip-ipsec-policy-group"),
        entry::<IpMediaSettings>("/ip/media/settings/print", "ip.ip-media-settings"),
        entry::<IpProxyInserts>("/ip/proxy/inserts/print", "ip.ip-proxy-inserts"),
        entry::<IpProxyLookups>("/ip/proxy/lookups/print", "ip.ip-proxy-lookups"),
        entry::<IpProxyRefreshes>("/ip/proxy/refreshes/print", "ip.ip-proxy-refreshes"),
        entry::<IpServiceWebserver>("/ip/service/webserver/print", "ip.ip-service-webserver"),
        entry::<IpSmbUsers>("/ip/smb/users/print", "ip.ip-smb-users"),
        entry::<IpTftpSettings>("/ip/tftp/settings/print", "ip.ip-tftp-settings"),
        entry::<IpTrafficFlowIpfix>("/ip/traffic-flow/ipfix/print", "ip.ip-traffic-flow-ipfix"),
        entry::<Ipv6DhcpRelayOption>("/ipv6/dhcp-relay/option/print", "ip.ipv6-dhcp-relay-option"),
        entry::<Ipv6NdPrefixDefault>("/ipv6/nd/prefix/default/print", "ip.ipv6-nd-prefix-default"),
        entry::<Ipv6NdPrefix>("/ipv6/nd/prefix/print", "ip.ipv6-nd-prefix"),
        entry::<Ipv6NdSettings>("/ipv6/nd/settings/print", "ip.ipv6-nd-settings"),
        entry::<FirewallCaleaRule>("/ip/firewall/calea/print", "ip.firewall-calea-rule"),
        entry::<DhcpServerOption>("/ip/dhcp-server/option/print", "ip.dhcp-server-option"),
        entry::<DhcpServerOptionSet>("/ip/dhcp-server/option/sets/print", "ip.dhcp-server-option-set"),
        entry::<DhcpServerAlert>("/ip/dhcp-server/alert/print", "ip.dhcp-server-alert"),
        entry::<HotspotIpBinding>("/ip/hotspot/ip-binding/print", "ip.hotspot-ip-binding"),
        entry::<TrafficFlowTarget>("/ip/traffic-flow/target/print", "ip.traffic-flow-target"),
        entry::<DhcpRelay>("/ip/dhcp-relay/print", "ip.dhcp-relay"),
        entry::<FirewallLayer7Protocol>("/ip/firewall/layer7-protocol/print", "ip.firewall-layer7-protocol"),
        entry::<DnsForwarder>("/ip/dns/forwarders/print", "ip.dns-forwarder"),
        entry::<KidControl>("/ip/kid-control/print", "ip.kid-control"),
        entry::<Ipv6FirewallAddressListEntry>(
            "/ipv6/firewall/address-list/print",
            "ip.ipv6-firewall-address-list-entry",
        ),
        entry::<Ipv6FirewallFilterRule>("/ipv6/firewall/filter/print", "ip.ipv6-firewall-filter-rule"),
        entry::<Ipv6FirewallMangleRule>("/ipv6/firewall/mangle/print", "ip.ipv6-firewall-mangle-rule"),
        entry::<Ipv6FirewallNatRule>("/ipv6/firewall/nat/print", "ip.ipv6-firewall-nat-rule"),
        entry::<Ipv6FirewallRawRule>("/ipv6/firewall/raw/print", "ip.ipv6-firewall-raw-rule"),
        entry::<Ipv6DhcpClient>("/ipv6/dhcp-client/print", "ip.ipv6-dhcp-client"),
        entry::<Ipv6DhcpServer>("/ipv6/dhcp-server/print", "ip.ipv6-dhcp-server"),
        entry::<Ipv6DhcpRelay>("/ipv6/dhcp-relay/print", "ip.ipv6-dhcp-relay"),
        entry::<Ipv6DhcpServerBinding>("/ipv6/dhcp-server/binding/print", "ip.ipv6-dhcp-server-binding"),
        entry::<Ipv6Pool>("/ipv6/pool/print", "ip.ipv6-pool"),
        entry::<Ipv6DhcpClientOption>("/ipv6/dhcp-client/option/print", "ip.ipv6-dhcp-client-option"),
        entry::<Ipv6DhcpServerOption>("/ipv6/dhcp-server/option/print", "ip.ipv6-dhcp-server-option"),
        entry::<Ipv6DhcpServerOptionSet>("/ipv6/dhcp-server/option/sets/print", "ip.ipv6-dhcp-server-option-set"),
        entry::<KidControlDevice>("/ip/kid-control/device/print", "ip.kid-control-device"),
        entry::<IpAccounting>("/ip/accounting/print", "ip.ip-accounting"),
        entry::<IpAccountingUncounted>("/ip/accounting/uncounted/print", "ip.ip-accounting-uncounted"),
        entry::<IpAccountingWebAccess>("/ip/accounting/web-access/print", "ip.ip-accounting-web-access"),
        entry::<IpRouteCache>("/ip/route/cache/print", "ip.ip-route-cache"),
        entry::<IpRouteNexthop>("/ip/route/nexthop/print", "ip.ip-route-nexthop"),
        entry::<IpPacking>("/ip/packing/print", "ip.ip-packing"),
        entry::<IpRouteRuleV6>("/ip/route/rule/print", "ip.ip-route-rule-v6"),
        entry::<IpRouteVrfV6>("/ip/route/vrf/print", "ip.ip-route-vrf-v6"),
        entry::<Ipv6NdProxy>("/ipv6/nd/proxy/print", "ip.ipv6-nd-proxy"),
        entry::<ProxyCacheRule>("/ip/proxy/cache/print", "ip.proxy-cache-rule"),
        entry::<ProxyConnection>("/ip/proxy/connections/print", "ip.proxy-connection"),
        entry::<SocksConnection>("/ip/socks/connections/print", "ip.socks-connection"),
        entry::<ReverseProxy>("/ip/reverse-proxy/print", "ip.reverse-proxy"),
        entry::<Socksify>("/ip/socksify/print", "ip.socksify"),
        entry::<DnsAdlist>("/ip/dns/adlist/print", "ip.dns-adlist"),
        entry::<HotspotServer>("/ip/hotspot/print", "ip.hotspot-server"),
        entry::<IpsecIdentity>("/ip/ipsec/identity/print", "ip.ipsec-identity"),
        entry::<TftpRule>("/ip/tftp/print", "ip.tftp-rule"),
        entry::<DhcpServerMatcher>("/ip/dhcp-server/matcher/print", "ip.dhcp-server-matcher"),
        entry::<ProxyDirectRule>("/ip/proxy/direct/print", "ip.proxy-direct-rule"),
        entry::<SocksUser>("/ip/socks/users/print", "ip.socks-user"),
        entry::<DhcpServerVendorClassId>(
            "/ip/dhcp-server/vendor-class-id/print",
            "ip.dhcp-server-vendor-class-id",
        ),
        entry::<Neighbor>("/ip/neighbor/print", "ip.neighbor"),
        entry::<Address>("/ip/address/print", "ip.address"),
        entry::<Route>("/ip/route/print", "ip.route"),
        entry::<ArpEntry>("/ip/arp/print", "ip.arp-entry"),
        entry::<DhcpLease>("/ip/dhcp-server/lease/print", "ip.dhcp-lease"),
        entry::<DhcpClient>("/ip/dhcp-client/print", "ip.dhcp-client"),
        entry::<DhcpServer>("/ip/dhcp-server/print", "ip.dhcp-server"),
        entry::<DhcpServerNetwork>("/ip/dhcp-server/network/print", "ip.dhcp-server-network"),
        entry::<Dns>("/ip/dns/print", "ip.dns"),
        entry::<DnsCacheEntry>("/ip/dns/cache/print", "ip.dns-cache-entry"),
        entry::<DhcpClientOption>("/ip/dhcp-client/option/print", "ip.dhcp-client-option"),
        entry::<IpsecModeConfig>("/ip/ipsec/mode-config/print", "ip.ipsec-mode-config"),
        entry::<IpsecSettings>("/ip/ipsec/settings/print", "ip.ipsec-settings"),
        entry::<FirewallAddressListEntry>("/ip/firewall/address-list/print", "ip.firewall-address-list-entry"),
        entry::<FirewallConnection>("/ip/firewall/connection/print", "ip.firewall-connection"),
        entry::<IpService>("/ip/service/print", "ip.ip-service"),
        entry::<IpPool>("/ip/pool/print", "ip.ip-pool"),
        entry::<Vrf>("/ip/vrf/print", "ip.vrf"),
        entry::<Ipv6Address>("/ipv6/address/print", "ip.ipv6-address"),
        entry::<Ipv6Neighbor>("/ipv6/neighbor/print", "ip.ipv6-neighbor"),
        entry::<Ipv6Route>("/ipv6/route/print", "ip.ipv6-route"),
        entry::<IpCloud>("/ip/cloud/print", "ip.ip-cloud"),
        entry::<FirewallConnectionTracking>(
            "/ip/firewall/connection/tracking/print",
            "ip.firewall-connection-tracking",
        ),
        entry::<IpSettings>("/ip/settings/print", "ip.ip-settings"),
        entry::<Ipv6Settings>("/ipv6/settings/print", "ip.ipv6-settings"),
        entry::<NeighborDiscoverySettings>(
            "/ip/neighbor/discovery-settings/print",
            "ip.neighbor-discovery-settings",
        ),
        entry::<IpProxy>("/ip/proxy/print", "ip.ip-proxy"),
        entry::<Socks>("/ip/socks/print", "ip.socks"),
        entry::<Ssh>("/ip/ssh/print", "ip.ssh"),
        entry::<TrafficFlow>("/ip/traffic-flow/print", "ip.traffic-flow"),
        entry::<Ipv6NeighborDiscovery>("/ipv6/nd/print", "ip.ipv6-neighbor-discovery"),
        entry::<IpPoolUsed>("/ip/pool/used/print", "ip.ip-pool-used"),
        entry::<FirewallServicePort>("/ip/firewall/service-port/print", "ip.firewall-service-port"),
        entry::<HotspotProfile>("/ip/hotspot/profile/print", "ip.hotspot-profile"),
        entry::<HotspotUserProfile>("/ip/hotspot/user/profile/print", "ip.hotspot-user-profile"),
        entry::<HotspotUser>("/ip/hotspot/user/print", "ip.hotspot-user"),
        entry::<IpsecProfile>("/ip/ipsec/profile/print", "ip.ipsec-profile"),
        entry::<IpsecProposal>("/ip/ipsec/proposal/print", "ip.ipsec-proposal"),
        entry::<IpsecPolicy>("/ip/ipsec/policy/print", "ip.ipsec-policy"),
        entry::<IpsecStatistics>("/ip/ipsec/statistics/print", "ip.ipsec-statistics"),
        entry::<Smb>("/ip/smb/print", "ip.smb"),
        entry::<SmbShare>("/ip/smb/shares/print", "ip.smb-share"),
        entry::<Upnp>("/ip/upnp/print", "ip.upnp"),
        entry::<NatPmp>("/ip/nat-pmp/print", "ip.nat-pmp"),
        entry::<DnsStaticEntry>("/ip/dns/static/print", "ip.dns-static-entry"),
        entry::<IpsecPeer>("/ip/ipsec/peer/print", "ip.ipsec-peer"),
        entry::<IpsecActivePeer>("/ip/ipsec/active-peers/print", "ip.ipsec-active-peer"),
        entry::<IpsecInstalledSa>("/ip/ipsec/installed-sa/print", "ip.ipsec-installed-sa"),
    ]
}
