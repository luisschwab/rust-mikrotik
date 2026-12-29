// SPDX-License-Identifier: MIT OR Apache-2.0

//! IPv4 addressing, services, firewall and `IPsec` state.

use alloc::vec::Vec;

use serde::Deserialize;
use serde::Serialize;

use super::EndpointSnapshot;
use crate::api::ip::Address;
use crate::api::ip::ArpEntry;
use crate::api::ip::DhcpClient;
use crate::api::ip::DhcpClientOption;
use crate::api::ip::DhcpLease;
use crate::api::ip::DhcpRelay;
use crate::api::ip::DhcpServer;
use crate::api::ip::DhcpServerAlert;
use crate::api::ip::DhcpServerMatcher;
use crate::api::ip::DhcpServerNetwork;
use crate::api::ip::DhcpServerOption;
use crate::api::ip::DhcpServerOptionSet;
use crate::api::ip::DhcpServerVendorClassId;
use crate::api::ip::Dns;
use crate::api::ip::DnsAdlist;
use crate::api::ip::DnsCacheEntry;
use crate::api::ip::DnsForwarder;
use crate::api::ip::DnsStaticEntry;
use crate::api::ip::FirewallAddressListEntry;
use crate::api::ip::FirewallCaleaRule;
use crate::api::ip::FirewallConnection;
use crate::api::ip::FirewallConnectionTracking;
use crate::api::ip::FirewallLayer7Protocol;
use crate::api::ip::FirewallRule;
use crate::api::ip::FirewallServicePort;
use crate::api::ip::HotspotIpBinding;
use crate::api::ip::HotspotProfile;
use crate::api::ip::HotspotServer;
use crate::api::ip::HotspotUser;
use crate::api::ip::HotspotUserProfile;
use crate::api::ip::HotspotWalledGarden;
use crate::api::ip::HotspotWalledGardenIpRule;
use crate::api::ip::IpAccounting;
use crate::api::ip::IpAccountingUncounted;
use crate::api::ip::IpAccountingWebAccess;
use crate::api::ip::IpCloud;
use crate::api::ip::IpCloudAdvanced;
use crate::api::ip::IpCloudBackToHomeFileSettings;
use crate::api::ip::IpDhcpServerConfig;
use crate::api::ip::IpHotspotServicePort;
use crate::api::ip::IpIpsecKeyQkd;
use crate::api::ip::IpIpsecPolicyGroup;
use crate::api::ip::IpMediaSettings;
use crate::api::ip::IpPacking;
use crate::api::ip::IpPool;
use crate::api::ip::IpPoolUsed;
use crate::api::ip::IpProxy;
use crate::api::ip::IpProxyInserts;
use crate::api::ip::IpProxyLookups;
use crate::api::ip::IpProxyRefreshes;
use crate::api::ip::IpRouteCache;
use crate::api::ip::IpRouteNexthop;
use crate::api::ip::IpRouteRuleV6;
use crate::api::ip::IpRouteVrfV6;
use crate::api::ip::IpService;
use crate::api::ip::IpServiceWebserver;
use crate::api::ip::IpSettings;
use crate::api::ip::IpSmbUsers;
use crate::api::ip::IpTftpSettings;
use crate::api::ip::IpTrafficFlowIpfix;
use crate::api::ip::IpsecActivePeer;
use crate::api::ip::IpsecIdentity;
use crate::api::ip::IpsecInstalledSa;
use crate::api::ip::IpsecModeConfig;
use crate::api::ip::IpsecPeer;
use crate::api::ip::IpsecPolicy;
use crate::api::ip::IpsecProfile;
use crate::api::ip::IpsecProposal;
use crate::api::ip::IpsecPskKey;
use crate::api::ip::IpsecRsaKey;
use crate::api::ip::IpsecSettings;
use crate::api::ip::IpsecStatistics;
use crate::api::ip::KidControl;
use crate::api::ip::KidControlDevice;
use crate::api::ip::NatPmp;
use crate::api::ip::NatPmpInterface;
use crate::api::ip::Neighbor;
use crate::api::ip::NeighborDiscoverySettings;
use crate::api::ip::ProxyAccess;
use crate::api::ip::ProxyCacheRule;
use crate::api::ip::ProxyConnection;
use crate::api::ip::ProxyDirectRule;
use crate::api::ip::ReverseProxy;
use crate::api::ip::Route;
use crate::api::ip::Smb;
use crate::api::ip::SmbShare;
use crate::api::ip::Socks;
use crate::api::ip::SocksAccess;
use crate::api::ip::SocksConnection;
use crate::api::ip::SocksUser;
use crate::api::ip::Socksify;
use crate::api::ip::Ssh;
use crate::api::ip::TftpRule;
use crate::api::ip::TrafficFlow;
use crate::api::ip::TrafficFlowTarget;
use crate::api::ip::Upnp;
use crate::api::ip::UpnpInterface;
use crate::api::ip::Vrf;

/// Endpoint snapshots collected from the `/ip` section.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct IpSnapshot {
    /// `/ip/accounting/print` rows.
    #[serde(default)]
    pub accounting: EndpointSnapshot<Vec<IpAccounting>>,
    /// `/ip/accounting/uncounted/print` rows.
    #[serde(default)]
    pub accounting_uncounted: EndpointSnapshot<Vec<IpAccountingUncounted>>,
    /// `/ip/accounting/web-access/print` rows.
    #[serde(default)]
    pub accounting_web_access: EndpointSnapshot<Vec<IpAccountingWebAccess>>,
    /// `/ip/packing/print` rows.
    #[serde(default)]
    pub ip_packing_rows: EndpointSnapshot<Vec<IpPacking>>,
    /// `/ip/socksify/print` rows.
    #[serde(default)]
    pub socksify_rows: EndpointSnapshot<Vec<Socksify>>,
    /// `/ip/reverse-proxy/print` rows.
    #[serde(default)]
    pub reverse_proxy_rows: EndpointSnapshot<Vec<ReverseProxy>>,
    /// `/ip/route/cache/print` rows.
    #[serde(default)]
    pub route_cache: EndpointSnapshot<Vec<IpRouteCache>>,
    /// `/ip/route/nexthop/print` rows.
    #[serde(default)]
    pub route_nexthops: EndpointSnapshot<Vec<IpRouteNexthop>>,
    /// `RouterOS` 6 `/ip/route/rule/print` rows.
    #[serde(default)]
    pub route_rules_v6: EndpointSnapshot<Vec<IpRouteRuleV6>>,
    /// `RouterOS` 6 `/ip/route/vrf/print` rows.
    #[serde(default)]
    pub route_vrfs_v6: EndpointSnapshot<Vec<IpRouteVrfV6>>,
    /// `/ip/hotspot/walled-garden/ip/print` rows.
    #[serde(default)]
    pub hotspot_walled_garden_ip_rules: EndpointSnapshot<Vec<HotspotWalledGardenIpRule>>,
    /// `/ip/dhcp-server/matcher/print` rows.
    #[serde(default)]
    pub dhcp_server_matchers: EndpointSnapshot<Vec<DhcpServerMatcher>>,
    /// `/ip/dhcp-server/vendor-class-id/print` rows.
    #[serde(default)]
    pub dhcp_server_vendor_class_ids: EndpointSnapshot<Vec<DhcpServerVendorClassId>>,
    /// `/ip/nat-pmp/interfaces/print` rows.
    #[serde(default)]
    pub nat_pmp_interfaces: EndpointSnapshot<Vec<NatPmpInterface>>,
    /// `/ip/proxy/direct/print` rows.
    #[serde(default)]
    pub proxy_direct_rules: EndpointSnapshot<Vec<ProxyDirectRule>>,
    /// Cache policy rules and any endpoint-local collection failure.
    #[serde(default)]
    pub proxy_cache_rules: EndpointSnapshot<Vec<ProxyCacheRule>>,
    /// Live HTTP proxy connection rows with endpoint-local collection failures.
    pub proxy_connections: EndpointSnapshot<Vec<ProxyConnection>>,
    /// Live SOCKS connection rows with endpoint-local collection failures.
    pub socks_connections: EndpointSnapshot<Vec<SocksConnection>>,
    /// `/ip/socks/users/print` rows.
    #[serde(default)]
    pub socks_users: EndpointSnapshot<Vec<SocksUser>>,
    /// `/ip/dhcp-server/alert/print` rows.
    #[serde(default)]
    pub dhcp_server_alerts: EndpointSnapshot<Vec<DhcpServerAlert>>,
    /// `/ip/dhcp-server/option/sets/print` rows.
    #[serde(default)]
    pub dhcp_server_option_sets: EndpointSnapshot<Vec<DhcpServerOptionSet>>,
    /// `/ip/hotspot/walled-garden/print` rows.
    #[serde(default)]
    pub hotspot_walled_garden: EndpointSnapshot<Vec<HotspotWalledGarden>>,
    /// `/ip/proxy/access/print` rows.
    #[serde(default)]
    pub proxy_access: EndpointSnapshot<Vec<ProxyAccess>>,
    /// `/ip/socks/access/print` rows.
    #[serde(default)]
    pub socks_access: EndpointSnapshot<Vec<SocksAccess>>,
    /// `/ip/upnp/interfaces/print` rows.
    #[serde(default)]
    pub upnp_interfaces: EndpointSnapshot<Vec<UpnpInterface>>,
    /// `/ip/dhcp-server/option/print` rows.
    #[serde(default)]
    pub dhcp_server_options: EndpointSnapshot<Vec<DhcpServerOption>>,
    /// `/ip/hotspot/ip-binding/print` rows.
    #[serde(default)]
    pub hotspot_ip_bindings: EndpointSnapshot<Vec<HotspotIpBinding>>,
    /// `/ip/hotspot/print` rows.
    #[serde(default)]
    pub hotspot_servers: EndpointSnapshot<Vec<HotspotServer>>,
    /// `/ip/ipsec/identity/print` rows.
    #[serde(default)]
    pub ipsec_identities: EndpointSnapshot<Vec<IpsecIdentity>>,
    /// `/ip/tftp/print` rows.
    #[serde(default)]
    pub tftp_rules: EndpointSnapshot<Vec<TftpRule>>,
    /// `/ip/traffic-flow/target/print` rows.
    #[serde(default)]
    pub traffic_flow_targets: EndpointSnapshot<Vec<TrafficFlowTarget>>,
    /// `/ip/dhcp-relay/print` rows.
    #[serde(default)]
    pub dhcp_relays: EndpointSnapshot<Vec<DhcpRelay>>,
    /// `/ip/firewall/layer7-protocol/print` rows.
    #[serde(default)]
    pub firewall_layer7_protocols: EndpointSnapshot<Vec<FirewallLayer7Protocol>>,
    /// `/ip/traffic-flow/ipfix/print` rows.
    #[serde(default)]
    pub ip_traffic_flow_ipfix_rows: EndpointSnapshot<Vec<IpTrafficFlowIpfix>>,
    /// `/ip/tftp/settings/print` rows.
    #[serde(default)]
    pub ip_tftp_settings_rows: EndpointSnapshot<Vec<IpTftpSettings>>,
    /// `/ip/smb/users/print` rows.
    #[serde(default)]
    pub ip_smb_users_rows: EndpointSnapshot<Vec<IpSmbUsers>>,
    /// `/ip/service/webserver/print` rows.
    #[serde(default)]
    pub ip_service_webserver_rows: EndpointSnapshot<Vec<IpServiceWebserver>>,
    /// `/ip/proxy/refreshes/print` rows.
    #[serde(default)]
    pub ip_proxy_refreshes_rows: EndpointSnapshot<Vec<IpProxyRefreshes>>,
    /// `/ip/proxy/lookups/print` rows.
    #[serde(default)]
    pub ip_proxy_lookups_rows: EndpointSnapshot<Vec<IpProxyLookups>>,
    /// `/ip/proxy/inserts/print` rows.
    #[serde(default)]
    pub ip_proxy_inserts_rows: EndpointSnapshot<Vec<IpProxyInserts>>,
    /// `/ip/media/settings/print` rows.
    #[serde(default)]
    pub ip_media_settings_rows: EndpointSnapshot<Vec<IpMediaSettings>>,
    /// `/ip/ipsec/policy/group/print` rows.
    #[serde(default)]
    pub ip_ipsec_policy_group_rows: EndpointSnapshot<Vec<IpIpsecPolicyGroup>>,
    /// `/ip/ipsec/key/qkd/print` rows.
    #[serde(default)]
    pub ip_ipsec_key_qkd_rows: EndpointSnapshot<Vec<IpIpsecKeyQkd>>,
    /// `/ip/ipsec/key/rsa/print` rows.
    #[serde(default)]
    pub ipsec_rsa_keys: EndpointSnapshot<Vec<IpsecRsaKey>>,
    /// Legacy `/ip/ipsec/key/print` rows.
    #[serde(default)]
    pub legacy_ipsec_rsa_keys: EndpointSnapshot<Vec<IpsecRsaKey>>,
    /// `/ip/ipsec/key/psk/print` rows; key material is excluded from serialization.
    #[serde(default)]
    pub ipsec_psk_keys: EndpointSnapshot<Vec<IpsecPskKey>>,
    /// `/ip/hotspot/service-port/print` rows.
    #[serde(default)]
    pub ip_hotspot_service_port_rows: EndpointSnapshot<Vec<IpHotspotServicePort>>,
    /// `/ip/dhcp-server/config/print` rows.
    #[serde(default)]
    pub ip_dhcp_server_config_rows: EndpointSnapshot<Vec<IpDhcpServerConfig>>,
    /// `/ip/cloud/back-to-home-file/settings/print` rows.
    #[serde(default)]
    pub ip_cloud_back_to_home_file_settings_rows: EndpointSnapshot<Vec<IpCloudBackToHomeFileSettings>>,
    /// `/ip/cloud/advanced/print` rows.
    #[serde(default)]
    pub ip_cloud_advanced_rows: EndpointSnapshot<Vec<IpCloudAdvanced>>,
    /// `/ip/dns/cache/all/print` rows.
    #[serde(default)]
    pub dns_cache_all_entries: EndpointSnapshot<Vec<DnsCacheEntry>>,
    /// `/ip/dhcp-client/option/print` rows.
    #[serde(default)]
    pub dhcp_client_options: EndpointSnapshot<Vec<DhcpClientOption>>,
    /// `/ip/ipsec/mode-config/print` rows.
    #[serde(default)]
    pub ipsec_mode_configs: EndpointSnapshot<Vec<IpsecModeConfig>>,
    /// `/ip/ipsec/settings/print` rows.
    #[serde(default)]
    pub ipsec_settings: EndpointSnapshot<Vec<IpsecSettings>>,
    /// `/ip/hotspot/user/profile/print` rows.
    #[serde(default)]
    pub hotspot_user_profiles: EndpointSnapshot<Vec<HotspotUserProfile>>,
    /// `/ip/ipsec/peer/print` rows.
    #[serde(default)]
    pub ipsec_peers: EndpointSnapshot<Vec<IpsecPeer>>,
    /// Live phase-one peer rows.
    #[serde(default)]
    pub ipsec_active_peers: EndpointSnapshot<Vec<IpsecActivePeer>>,
    /// Installed associations; key material is excluded from serialization.
    #[serde(default)]
    pub ipsec_installed_sas: EndpointSnapshot<Vec<IpsecInstalledSa>>,
    /// `/ip/dns/static/print` rows.
    #[serde(default)]
    pub dns_static_entries: EndpointSnapshot<Vec<DnsStaticEntry>>,
    /// `/ip/dns/adlist/print` rows.
    #[serde(default)]
    pub dns_adlists: EndpointSnapshot<Vec<DnsAdlist>>,
    /// `/ip/dns/forwarders/print` rows.
    #[serde(default)]
    pub dns_forwarders: EndpointSnapshot<Vec<DnsForwarder>>,
    /// `/ip/kid-control/print` rows.
    #[serde(default)]
    pub kid_controls: EndpointSnapshot<Vec<KidControl>>,
    /// Synthetic and active kid-control device policies, including endpoint failures.
    #[serde(default)]
    pub kid_control_devices: EndpointSnapshot<Vec<KidControlDevice>>,
    /// `/ip/neighbor/print` rows.
    pub neighbors: EndpointSnapshot<Vec<Neighbor>>,
    /// `/ip/address/print` rows.
    pub addresses: EndpointSnapshot<Vec<Address>>,
    /// `/ip/arp/print` rows.
    pub arp_entries: EndpointSnapshot<Vec<ArpEntry>>,
    /// `/ip/dhcp-client/print` rows.
    pub dhcp_clients: EndpointSnapshot<Vec<DhcpClient>>,
    /// `/ip/dhcp-server/print` rows.
    pub dhcp_servers: EndpointSnapshot<Vec<DhcpServer>>,
    /// `/ip/dhcp-server/network/print` rows.
    pub dhcp_server_networks: EndpointSnapshot<Vec<DhcpServerNetwork>>,
    /// `/ip/dhcp-server/lease/print` rows.
    pub dhcp_leases: EndpointSnapshot<Vec<DhcpLease>>,
    /// `/ip/dns/print` rows.
    pub dns: EndpointSnapshot<Vec<Dns>>,
    /// `/ip/dns/cache/print` rows.
    pub dns_cache_entries: EndpointSnapshot<Vec<DnsCacheEntry>>,
    /// `/ip/route/print` rows.
    pub routes: EndpointSnapshot<Vec<Route>>,
    /// `/ip/firewall/filter/print` rows.
    pub firewall_filter_rules: EndpointSnapshot<Vec<FirewallRule>>,
    /// `/ip/firewall/nat/print` rows.
    pub firewall_nat_rules: EndpointSnapshot<Vec<FirewallRule>>,
    /// `/ip/firewall/address-list/print` rows.
    pub firewall_address_list_entries: EndpointSnapshot<Vec<FirewallAddressListEntry>>,
    /// `/ip/firewall/connection/print` rows.
    pub firewall_connections: EndpointSnapshot<Vec<FirewallConnection>>,
    /// `/ip/firewall/connection/tracking/print` rows.
    pub firewall_connection_tracking: EndpointSnapshot<Vec<FirewallConnectionTracking>>,
    /// `/ip/firewall/mangle/print` rows.
    pub firewall_mangle_rules: EndpointSnapshot<Vec<FirewallRule>>,
    /// `/ip/firewall/raw/print` rows.
    pub firewall_raw_rules: EndpointSnapshot<Vec<FirewallRule>>,
    /// `/ip/firewall/calea/print` rows.
    #[serde(default)]
    pub firewall_calea_rules: EndpointSnapshot<Vec<FirewallCaleaRule>>,
    /// `/ip/firewall/service-port/print` rows.
    pub firewall_service_ports: EndpointSnapshot<Vec<FirewallServicePort>>,
    /// `/ip/hotspot/profile/print` rows.
    pub hotspot_profiles: EndpointSnapshot<Vec<HotspotProfile>>,
    /// `/ip/hotspot/user/print` rows.
    pub hotspot_users: EndpointSnapshot<Vec<HotspotUser>>,
    /// `/ip/cloud/print` rows.
    pub ip_cloud: EndpointSnapshot<Vec<IpCloud>>,
    /// `/ip/pool/print` rows.
    pub ip_pools: EndpointSnapshot<Vec<IpPool>>,
    /// `/ip/pool/used/print` rows.
    pub ip_pool_used: EndpointSnapshot<Vec<IpPoolUsed>>,
    /// `/ip/proxy/print` rows.
    pub ip_proxy: EndpointSnapshot<Vec<IpProxy>>,
    /// `/ip/service/print` rows.
    pub ip_services: EndpointSnapshot<Vec<IpService>>,
    /// `/ip/settings/print` rows.
    pub ip_settings: EndpointSnapshot<Vec<IpSettings>>,
    /// `/ip/ipsec/policy/print` rows.
    pub ipsec_policies: EndpointSnapshot<Vec<IpsecPolicy>>,
    /// `/ip/ipsec/profile/print` rows.
    pub ipsec_profiles: EndpointSnapshot<Vec<IpsecProfile>>,
    /// `/ip/ipsec/proposal/print` rows.
    pub ipsec_proposals: EndpointSnapshot<Vec<IpsecProposal>>,
    /// `/ip/ipsec/statistics/print` rows.
    pub ipsec_statistics: EndpointSnapshot<Vec<IpsecStatistics>>,
    /// `/ip/nat-pmp/print` rows.
    pub nat_pmp: EndpointSnapshot<Vec<NatPmp>>,
    /// `/ip/neighbor/discovery-settings/print` rows.
    pub neighbor_discovery_settings: EndpointSnapshot<Vec<NeighborDiscoverySettings>>,
    /// `/ip/smb/print` rows.
    pub smb: EndpointSnapshot<Vec<Smb>>,
    /// `/ip/smb/shares/print` rows.
    pub smb_shares: EndpointSnapshot<Vec<SmbShare>>,
    /// `/ip/socks/print` rows.
    pub socks: EndpointSnapshot<Vec<Socks>>,
    /// `/ip/ssh/print` rows.
    pub ssh: EndpointSnapshot<Vec<Ssh>>,
    /// `/ip/traffic-flow/print` rows.
    pub traffic_flow: EndpointSnapshot<Vec<TrafficFlow>>,
    /// `/ip/upnp/print` rows.
    pub upnp: EndpointSnapshot<Vec<Upnp>>,
    /// `/ip/vrf/print` rows.
    pub vrfs: EndpointSnapshot<Vec<Vrf>>,
}
