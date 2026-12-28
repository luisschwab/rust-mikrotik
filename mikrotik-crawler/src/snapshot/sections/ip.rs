// SPDX-License-Identifier: MIT OR Apache-2.0

//! `/ip` and `/ipv6` snapshot collection.

use mikrotik_client::commands::PrintCommand;
use mikrotik_client::commands::ip::Ip;
use mikrotik_types::device::EndpointSnapshot;
use mikrotik_types::device::IpSnapshot;
use mikrotik_types::device::Ipv6Snapshot;

use super::EndpointCollector;
use crate::SnapshotSource;
use crate::error::Result;

/// Collect required addressing and neighbor data plus optional `/ip` endpoints.
pub(super) async fn collect_ip(collector: &EndpointCollector<'_, impl SnapshotSource>) -> Result<IpSnapshot> {
    // Bound each async poll frame; this collector spans dozens of typed commands.
    let mut snapshot = IpSnapshot::default();
    Box::pin(collect_ip_services(&mut snapshot, collector)).await?;
    Box::pin(collect_ip_settings(&mut snapshot, collector)).await?;
    Box::pin(collect_ip_network(&mut snapshot, collector)).await?;
    Box::pin(collect_ip_routing(&mut snapshot, collector)).await?;
    Ok(snapshot)
}

/// Collect one bounded group of `/ip` endpoint rows.
async fn collect_ip_services(
    snapshot: &mut IpSnapshot,
    collector: &EndpointCollector<'_, impl SnapshotSource>,
) -> Result<()> {
    snapshot.accounting = collector.optional_many(command(Ip::IpAccounting)).await;
    snapshot.accounting_uncounted = collector.optional_many(command(Ip::IpAccountingUncounted)).await;
    snapshot.accounting_web_access = collector.optional_many(command(Ip::IpAccountingWebAccess)).await;
    snapshot.ip_packing_rows = collector.optional_many(command(Ip::IpPacking)).await;
    snapshot.socksify_rows = collector.optional_many(command(Ip::Socksify)).await;
    snapshot.reverse_proxy_rows = collector.optional_many(command(Ip::ReverseProxy)).await;
    snapshot.hotspot_walled_garden_ip_rules = collector.optional_many(command(Ip::HotspotWalledGardenIpRule)).await;
    snapshot.dhcp_server_matchers = collector.optional_many(command(Ip::DhcpServerMatcher)).await;
    snapshot.dhcp_server_vendor_class_ids = collector.optional_many(command(Ip::DhcpServerVendorClassId)).await;
    snapshot.nat_pmp_interfaces = collector.optional_many(command(Ip::NatPmpInterface)).await;
    snapshot.proxy_direct_rules = collector.optional_many(command(Ip::ProxyDirectRule)).await;
    snapshot.proxy_cache_rules = collector.optional_many(command(Ip::ProxyCacheRule)).await;
    snapshot.proxy_connections = collector.optional_many(command(Ip::ProxyConnection)).await;
    snapshot.socks_connections = collector.optional_many(command(Ip::SocksConnection)).await;
    snapshot.socks_users = collector.optional_many(command(Ip::SocksUser)).await;
    snapshot.dhcp_server_alerts = collector.optional_many(command(Ip::DhcpServerAlert)).await;
    snapshot.dhcp_server_option_sets = collector.optional_many(command(Ip::DhcpServerOptionSet)).await;
    snapshot.hotspot_walled_garden = collector.optional_many(command(Ip::HotspotWalledGarden)).await;
    snapshot.proxy_access = collector.optional_many(command(Ip::ProxyAccess)).await;
    snapshot.socks_access = collector.optional_many(command(Ip::SocksAccess)).await;
    snapshot.upnp_interfaces = collector.optional_many(command(Ip::UpnpInterface)).await;
    snapshot.dhcp_server_options = collector.optional_many(command(Ip::DhcpServerOption)).await;
    snapshot.hotspot_ip_bindings = collector.optional_many(command(Ip::HotspotIpBinding)).await;
    snapshot.hotspot_servers = collector.optional_many(command(Ip::HotspotServer)).await;
    snapshot.ipsec_identities = collector.optional_many(command(Ip::IpsecIdentity)).await;
    snapshot.tftp_rules = collector.optional_many(command(Ip::TftpRule)).await;
    snapshot.traffic_flow_targets = collector.optional_many(command(Ip::TrafficFlowTarget)).await;
    snapshot.dhcp_relays = collector.optional_many(command(Ip::DhcpRelay)).await;
    snapshot.firewall_layer7_protocols = collector.optional_many(command(Ip::FirewallLayer7Protocol)).await;
    snapshot.ip_traffic_flow_ipfix_rows = collector.optional_many(command(Ip::IpTrafficFlowIpfix)).await;
    Ok(())
}

/// Collect one bounded group of `/ip` endpoint rows.
async fn collect_ip_settings(
    snapshot: &mut IpSnapshot,
    collector: &EndpointCollector<'_, impl SnapshotSource>,
) -> Result<()> {
    snapshot.ip_tftp_settings_rows = collector.optional_many(command(Ip::IpTftpSettings)).await;
    snapshot.ip_smb_users_rows = collector.optional_many(command(Ip::IpSmbUsers)).await;
    snapshot.ip_service_webserver_rows = collector.optional_many(command(Ip::IpServiceWebserver)).await;
    snapshot.ip_proxy_refreshes_rows = collector.optional_many(command(Ip::IpProxyRefreshes)).await;
    snapshot.ip_proxy_lookups_rows = collector.optional_many(command(Ip::IpProxyLookups)).await;
    snapshot.ip_proxy_inserts_rows = collector.optional_many(command(Ip::IpProxyInserts)).await;
    snapshot.ip_media_settings_rows = collector.optional_many(command(Ip::IpMediaSettings)).await;
    snapshot.ip_ipsec_policy_group_rows = collector.optional_many(command(Ip::IpIpsecPolicyGroup)).await;
    snapshot.legacy_ipsec_rsa_keys = collector.optional_many(command(Ip::LegacyIpsecRsaKey)).await;
    snapshot.ipsec_rsa_keys = collector.optional_many(command(Ip::IpsecRsaKey)).await;
    snapshot.ipsec_psk_keys = collector.optional_many(command(Ip::IpsecPskKey)).await;
    snapshot.ip_ipsec_key_qkd_rows = collector.optional_many(command(Ip::IpIpsecKeyQkd)).await;
    snapshot.ip_hotspot_service_port_rows = collector.optional_many(command(Ip::IpHotspotServicePort)).await;
    snapshot.ip_dhcp_server_config_rows = collector.optional_many(command(Ip::IpDhcpServerConfig)).await;
    snapshot.ip_cloud_back_to_home_file_settings_rows = collector
        .optional_many(command(Ip::IpCloudBackToHomeFileSettings))
        .await;
    snapshot.ip_cloud_advanced_rows = collector.optional_many(command(Ip::IpCloudAdvanced)).await;
    snapshot.dns_cache_all_entries = collector.optional_many(command(Ip::DnsCacheAllEntry)).await;
    snapshot.dhcp_client_options = collector.optional_many(command(Ip::DhcpClientOption)).await;
    snapshot.ipsec_mode_configs = collector.optional_many(command(Ip::IpsecModeConfig)).await;
    snapshot.ipsec_settings = collector.optional_many(command(Ip::IpsecSettings)).await;
    snapshot.hotspot_user_profiles = collector.optional_many(command(Ip::HotspotUserProfile)).await;
    snapshot.ipsec_active_peers = collector.optional_many(command(Ip::IpsecActivePeer)).await;
    snapshot.ipsec_installed_sas = collector.optional_many(command(Ip::IpsecInstalledSa)).await;
    snapshot.ipsec_peers = collector.optional_many(command(Ip::IpsecPeer)).await;
    snapshot.dns_static_entries = collector.optional_many(command(Ip::DnsStaticEntry)).await;
    snapshot.dns_adlists = collector.optional_many(command(Ip::DnsAdlist)).await;
    snapshot.dns_forwarders = collector.optional_many(command(Ip::DnsForwarder)).await;
    snapshot.kid_control_devices = collector.optional_many(command(Ip::KidControlDevice)).await;
    snapshot.kid_controls = collector.optional_many(command(Ip::KidControl)).await;
    Ok(())
}

/// Collect one bounded group of `/ip` endpoint rows.
async fn collect_ip_network(
    snapshot: &mut IpSnapshot,
    collector: &EndpointCollector<'_, impl SnapshotSource>,
) -> Result<()> {
    snapshot.route_cache = collector.optional_many(command(Ip::IpRouteCache)).await;
    snapshot.route_nexthops = collector.optional_many(command(Ip::IpRouteNexthop)).await;
    snapshot.route_rules_v6 = collector.optional_many(command(Ip::IpRouteRuleV6)).await;
    snapshot.route_vrfs_v6 = collector.optional_many(command(Ip::IpRouteVrfV6)).await;
    snapshot.neighbors = collector.required_many(command(Ip::Neighbor)).await?;
    snapshot.addresses = collector.required_many(command(Ip::Address)).await?;
    snapshot.arp_entries = collector.optional_many(command(Ip::ArpEntry)).await;
    snapshot.dhcp_clients = collector.optional_many(command(Ip::DhcpClient)).await;
    snapshot.dhcp_servers = collector.optional_many(command(Ip::DhcpServer)).await;
    snapshot.dhcp_server_networks = collector.optional_many(command(Ip::DhcpServerNetwork)).await;
    snapshot.dhcp_leases = collector.optional_many(command(Ip::DhcpLease)).await;
    snapshot.dns = collector.optional_many(command(Ip::Dns)).await;
    snapshot.dns_cache_entries = collector.optional_many(command(Ip::DnsCacheEntry)).await;
    snapshot.routes = collector.optional_many(command(Ip::Route)).await;
    snapshot.firewall_filter_rules = collector.optional_many(command(Ip::FirewallRuleFilter)).await;
    snapshot.firewall_nat_rules = collector.optional_many(command(Ip::FirewallRuleNat)).await;
    snapshot.firewall_address_list_entries = collector.optional_many(command(Ip::FirewallAddressListEntry)).await;
    snapshot.firewall_connections = collector.optional_many(command(Ip::FirewallConnection)).await;
    snapshot.firewall_connection_tracking = collector.optional_many(command(Ip::FirewallConnectionTracking)).await;
    snapshot.firewall_mangle_rules = collector.optional_many(command(Ip::FirewallRuleMangle)).await;
    snapshot.firewall_raw_rules = collector.optional_many(command(Ip::FirewallRuleRaw)).await;
    snapshot.firewall_calea_rules = collector.optional_many(command(Ip::FirewallCaleaRule)).await;
    snapshot.firewall_service_ports = collector.optional_many(command(Ip::FirewallServicePort)).await;
    snapshot.hotspot_profiles = collector.optional_many(command(Ip::HotspotProfile)).await;
    snapshot.hotspot_users = collector.optional_many(command(Ip::HotspotUser)).await;
    Ok(())
}

/// Collect one bounded group of `/ip` endpoint rows.
async fn collect_ip_routing(
    snapshot: &mut IpSnapshot,
    collector: &EndpointCollector<'_, impl SnapshotSource>,
) -> Result<()> {
    snapshot.ip_cloud = collector.optional_many(command(Ip::IpCloud)).await;
    snapshot.ip_pools = collector.optional_many(command(Ip::IpPool)).await;
    snapshot.ip_pool_used = collector.optional_many(command(Ip::IpPoolUsed)).await;
    snapshot.ip_proxy = collector.optional_many(command(Ip::IpProxy)).await;
    snapshot.ip_services = EndpointSnapshot::default();
    snapshot.ip_settings = collector.optional_many(command(Ip::IpSettings)).await;
    snapshot.ipsec_policies = collector.optional_many(command(Ip::IpsecPolicy)).await;
    snapshot.ipsec_profiles = collector.optional_many(command(Ip::IpsecProfile)).await;
    snapshot.ipsec_proposals = collector.optional_many(command(Ip::IpsecProposal)).await;
    snapshot.ipsec_statistics = collector.optional_many(command(Ip::IpsecStatistics)).await;
    snapshot.nat_pmp = collector.optional_many(command(Ip::NatPmp)).await;
    snapshot.neighbor_discovery_settings = collector.optional_many(command(Ip::NeighborDiscoverySettings)).await;
    snapshot.smb = collector.optional_many(command(Ip::Smb)).await;
    snapshot.smb_shares = collector.optional_many(command(Ip::SmbShare)).await;
    snapshot.socks = collector.optional_many(command(Ip::Socks)).await;
    snapshot.ssh = collector.optional_many(command(Ip::Ssh)).await;
    snapshot.traffic_flow = collector.optional_many(command(Ip::TrafficFlow)).await;
    snapshot.upnp = collector.optional_many(command(Ip::Upnp)).await;
    snapshot.vrfs = collector.optional_many(command(Ip::Vrf)).await;
    Ok(())
}

/// Collect optional `/ipv6` endpoints.
pub(super) async fn collect_ipv6(collector: &EndpointCollector<'_, impl SnapshotSource>) -> Ipv6Snapshot {
    Ipv6Snapshot {
        dhcp_clients: collector.optional_many(command(Ip::Ipv6DhcpClient)).await,
        dhcp_client_options: collector.optional_many(command(Ip::Ipv6DhcpClientOption)).await,
        dhcp_servers: collector.optional_many(command(Ip::Ipv6DhcpServer)).await,
        dhcp_server_bindings: collector.optional_many(command(Ip::Ipv6DhcpServerBinding)).await,
        dhcp_server_options: collector.optional_many(command(Ip::Ipv6DhcpServerOption)).await,
        dhcp_server_option_sets: collector.optional_many(command(Ip::Ipv6DhcpServerOptionSet)).await,
        dhcp_relays: collector.optional_many(command(Ip::Ipv6DhcpRelay)).await,
        firewall_connections: collector.optional_many(command(Ip::Ipv6FirewallConnection)).await,
        firewall_address_list_entries: collector.optional_many(command(Ip::Ipv6FirewallAddressList)).await,
        firewall_filter_rules: collector.optional_many(command(Ip::Ipv6FirewallFilter)).await,
        firewall_mangle_rules: collector.optional_many(command(Ip::Ipv6FirewallMangle)).await,
        firewall_nat_rules: collector.optional_many(command(Ip::Ipv6FirewallNat)).await,
        firewall_raw_rules: collector.optional_many(command(Ip::Ipv6FirewallRaw)).await,
        pools: collector.optional_many(command(Ip::Ipv6Pool)).await,
        ipv6_nd_settings_rows: collector.optional_many(command(Ip::Ipv6NdSettings)).await,
        ipv6_nd_prefix_rows: collector.optional_many(command(Ip::Ipv6NdPrefix)).await,
        ipv6_nd_proxy_rows: collector.optional_many(command(Ip::Ipv6NdProxy)).await,
        ipv6_nd_prefix_default_rows: collector.optional_many(command(Ip::Ipv6NdPrefixDefault)).await,
        ipv6_dhcp_relay_option_rows: collector.optional_many(command(Ip::Ipv6DhcpRelayOption)).await,
        ipv6_addresses: collector.optional_many(command(Ip::Ipv6Address)).await,
        ipv6_neighbors: collector.optional_many(command(Ip::Ipv6Neighbor)).await,
        ipv6_neighbor_discovery: collector.optional_many(command(Ip::Ipv6NeighborDiscovery)).await,
        ipv6_routes: collector.optional_many(command(Ip::Ipv6Route)).await,
        ipv6_settings: collector.optional_many(command(Ip::Ipv6Settings)).await,
    }
}

/// Wrap an `/ip` or `/ipv6` command in the top-level print command.
const fn command(command: Ip) -> PrintCommand {
    PrintCommand::Ip(command)
}
