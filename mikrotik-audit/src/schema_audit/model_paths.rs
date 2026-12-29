// SPDX-License-Identifier: MIT OR Apache-2.0

//! Resolve model names in stored CHR evidence after moving private implementation modules.
//!
//! A public re-export preserves imports, but `type_name` records the defining module.
//! Only migrate exact historical paths. A different family or an unknown model must
//! still fail strict replay, even if its last path component matches a known row.

use core::any::type_name;
use std::collections::HashMap;
use std::sync::LazyLock;

use mikrotik_types::api;
use serde::Deserialize;
use serde::Deserializer;
use serde::Serializer;

use super::replay::registry;

/// Each key is the pre-refactor defining path. Resolve its current spelling through
/// the public type so the evidence never depends on a guessed module suffix.
static MOVED: LazyLock<HashMap<&'static str, &'static str>> = LazyLock::new(|| {
    let mut paths = HashMap::new();
    macro_rules! moved {
        ($family:ident $(:: $part:ident)* => $($row:ident),+ $(,)?) => {{
            macro_rules! prefix {
                () => { concat!("mikrotik_types::api::", stringify!($family), $("::", stringify!($part),)* "::") };
            }
            $(paths.insert(concat!(prefix!(), stringify!($row)), type_name::<api::$family::$row>());)+
        }};
    }
    moved!(interface => Bridge, BridgeFilter, BridgeHost, BridgeMdb, BridgePort, BridgeSettings, BridgeVlan,
        DetectInternet, EoipInterface, EthernetCounters, EthernetInterface, EthernetSwitch, EthernetSwitchPort,
        EthernetSwitchPortIsolation, Interface, InterfaceList, InterfaceListMember, IpTunnel, LteApn,
        MacsecProfile, VlanInterface, VxlanInterface, WifiRegistration, WireGuardInterface, WireGuardPeer,
        WirelessRegistration, WirelessSecurityProfile);
    moved!(interface::additional => InterfaceBridgeMsti, InterfaceDetectInternetState, InterfaceL2tpServerServer,
        InterfaceLteSettings, InterfaceOvpnServerServer, InterfacePppoeServerServer, InterfacePptpServerServer,
        InterfaceSstpServerServer, InterfaceWifiCap, InterfaceWifiCapsman, InterfaceWifiRadioSettings);
    moved!(interface::bonding_monitor => BondingSlaveMonitor);
    moved!(interface::calea => BridgeCaleaRule);
    moved!(interface::configured => BondingInterface, BridgeNat, MacvlanInterface, SixToFourInterface,
        VrrpInterface);
    moved!(interface::l2tp_ether => L2tpEtherInterface);
    moved!(interface::legacy => BridgePortController, BridgePortExtender, WirelessAlign, WirelessCap,
        WirelessSniffer, WirelessSnooper);
    moved!(interface::legacy_vpls => LegacyBgpVpls, LegacyCiscoBgpVpls);
    moved!(interface::mesh_port => MeshPort);
    moved!(interface::mst_override => BridgePortMstOverride, MstPortPriority);
    moved!(interface::software => MeshInterface, PppoeClientInterface);
    moved!(interface::vpn_clients => L2tpClientInterface, OvpnClientInterface, PptpClientInterface,
        SstpClientInterface);
    moved!(interface::vxlan_vtep => VxlanVtep);
    moved!(interface::wifi_interface => WifiInterface);
    moved!(interface::wifi_multi_passphrase => WifiMultiPassphrase);
    moved!(interface::wifi_profiles => WifiAaaProfile, WifiAccessListRule, WifiChannelProfile,
        WifiConfigurationProfile, WifiDatapathProfile, WifiInterworkingProfile, WifiNetworkProfile,
        WifiProvisioningRule, WifiSecurityProfile, WifiSteeringProfile);
    moved!(interface::wireless_policy => WirelessAccessList, WirelessChannel, WirelessConnectList);
    moved!(ip => Address, ArpEntry, DhcpClient, DhcpClientOption, DhcpLease, DhcpServer, DhcpServerNetwork, Dns,
        DnsCacheEntry, DnsRecordType, DnsStaticEntry, FirewallAddressListEntry, FirewallConnection,
        FirewallConnectionTracking, FirewallRule, FirewallServicePort, HotspotProfile, HotspotUser,
        HotspotUserProfile, IpCloud, IpPool, IpPoolUsed, IpProxy, IpService, IpSettings, IpsecExchangeMode,
        IpsecModeAddress, IpsecModeConfig, IpsecPeer, IpsecPolicy, IpsecProfile, IpsecProposal, IpsecSettings,
        IpsecStatistics, Ipv6Address, Ipv6Neighbor, Ipv6NeighborDiscovery, Ipv6Route, Ipv6Settings, NatPmp,
        Neighbor, NeighborDiscoverySettings, ProxyCounters, ResponderDnsMode, Route, Smb, SmbShare, Socks, Ssh,
        TrafficFlow, Upnp, Vrf);
    moved!(ip::access => HotspotWalledGarden, HotspotWalledGardenIpRule, NatPmpInterface, ProxyAccess, SocksAccess,
        UpnpInterface);
    moved!(ip::additional => IpCloudAdvanced, IpCloudBackToHomeFileSettings, IpDhcpServerConfig,
        IpHotspotServicePort, IpIpsecKeyQkd, IpIpsecPolicyGroup, IpMediaSettings, IpProxyInserts, IpProxyLookups,
        IpProxyRefreshes, IpServiceWebserver, IpSmbUsers, IpTftpSettings, IpTrafficFlowIpfix, Ipv6DhcpRelayOption,
        Ipv6NdPrefix, Ipv6NdPrefixDefault, Ipv6NdSettings);
    moved!(ip::calea => FirewallCaleaRule);
    moved!(ip::configured => DhcpRelay, DhcpServerAlert, DhcpServerOption, DhcpServerOptionSet,
        FirewallLayer7Protocol, HotspotIpBinding, TrafficFlowTarget);
    moved!(ip::coverage => DnsForwarder, KidControl);
    moved!(ip::ipsec_keys => IpsecPskKey, IpsecRsaKey);
    moved!(ip::ipsec_runtime => IpsecActivePeer, IpsecInstalledSa, IpsecPeerSide, IpsecSaState);
    moved!(ip::ipv6_configured => Ipv6DhcpClient, Ipv6DhcpRelay, Ipv6DhcpServer, Ipv6DhcpServerBinding,
        Ipv6FirewallAddressListEntry, Ipv6FirewallFilterRule, Ipv6FirewallMangleRule, Ipv6FirewallNatRule,
        Ipv6FirewallRawRule, Ipv6Pool);
    moved!(ip::ipv6_dhcp_options => Ipv6DhcpClientOption, Ipv6DhcpServerOption, Ipv6DhcpServerOptionSet);
    moved!(ip::kid_device => KidControlAddress, KidControlDevice);
    moved!(ip::legacy => IpAccounting, IpAccountingUncounted, IpAccountingWebAccess, IpPacking, IpPackingMode,
        IpRouteCache, IpRouteNexthop);
    moved!(ip::legacy_routing => IpRouteRuleV6, IpRouteVrfV6);
    moved!(ip::nd_proxy => Ipv6NdProxy);
    moved!(ip::proxy_cache => ProxyCacheAction, ProxyCacheRule);
    moved!(ip::proxy_connections => ProxyConnection, ProxyConnectionState, SocksConnection);
    moved!(ip::software => DhcpServerMatcher, DnsAdlist, HotspotServer, IpsecIdentity, ProxyDirectRule, SocksUser,
        TftpRule);
    moved!(ip::vendor_class => DhcpServerVendorClassId);
    moved!(routing => BgpConnection, BgpInstance, BgpPeer, BgpRemoteAddress, BgpSession, BgpTemplate, IgmpProxy,
        RoutingId, RoutingNexthop, RoutingRoute, RoutingSettings, RoutingStatsMemory, RoutingStatsOrigin,
        RoutingStatsProcess, RoutingStatsStep, RoutingTable);
    moved!(routing::additional => OspfRangeCost, RoutingFilterRule, RoutingOspfArea, RoutingOspfAreaRange,
        RoutingOspfInstance, RoutingRule, RoutingRuleAction);
    moved!(routing::bgp_advertisement => BgpAdvertisement);
    moved!(routing::bgp_services => BgpEvpn, BgpLabelAllocationPolicy, BgpVpls, BgpVpn);
    moved!(routing::coverage => RoutingFilterNumList);
    moved!(routing::isis => RoutingRipKey);
    moved!(routing::legacy => BfdInterval, RoutingBfdInterface, RoutingMme, RoutingRip);
    moved!(routing::legacy_interfaces => RoutingMmeInterfaceV6, RoutingMmeNetworkV6, RoutingOspfInterfaceV6,
        RoutingOspfNbmaNeighborV6, RoutingOspfShamLinkV6, RoutingRipNeighborV6);
    moved!(routing::legacy_networks => RoutingBgpAggregateV6, RoutingBgpInstanceVrfV6, RoutingBgpNetworkV6,
        RoutingOspfNetworkV6, RoutingRipInterfaceV6, RoutingRipNetworkV6);
    moved!(routing::legacy_rules => RoutingFilterV6, RoutingPrefixListV6);
    moved!(routing::legacy_virtual_link => OspfVirtualLinkAuthentication, RoutingOspfVirtualLinkV6);
    moved!(routing::ospf_lsa => RoutingOspfLsa);
    moved!(routing::ospf_template => RoutingOspfInterfaceTemplate);
    moved!(routing::software_profiles => RipDefaultOrigination, RoutingBfdConfiguration, RoutingCommunityList,
        RoutingExtendedCommunityList, RoutingIgmpProxyInterface, RoutingLargeCommunityList, RoutingRipInstance,
        RoutingRipInterfaceTemplate);
    moved!(routing::static_software => RoutingFilterSelectRule, RoutingOspfStaticNeighbor, RoutingPimsmStaticRp,
        RoutingRipStaticNeighbor, RoutingRpki);
    moved!(service => CapsManAaa, CapsManManager, CapsManManagerInterface, Certificate, CertificateSettings,
        ConsoleSettings, Disk, DiskSettings, File, MplsSettings, Partition, PppAaa, PppL2tpSecret, PppProfile,
        RadiusIncoming, RadiusServer);
    moved!(service::additional => CertificateBuiltin, MplsInterface, MplsLdp, Port, PppSecret);
    moved!(service::caps_man => CapsManAccessList, CapsManChannel, CapsManConfiguration, CapsManDatapath,
        CapsManProvisioning, CapsManRates, CapsManSecurity);
    moved!(service::caps_man_interface => CapsManInterface);
    moved!(service::certificate => CertificateCrl, CertificateImportResult, CertificateRequestProgress,
        CertificateScepOtp, CertificateScepOtpGenerated, CertificateScepRa, CertificateScepRequest,
        CertificateScepServer);
    moved!(service::disk_format => DiskFormatProgress);
    moved!(service::disk_scan => DiskScanResponse);
    moved!(service::disk_test => DiskTestDirection, DiskTestKind, DiskTestPattern, DiskTestProgress);
    moved!(service::disk_test::sequence => DiskTestSequence);
    moved!(service::disk_traffic => DiskTraffic);
    moved!(service::file_read => FileReadChunk);
    moved!(service::legacy => Dude, DudeDevice, DudeDeviceType, DudeNotification, DudeProbe, DudeService,
        DudeSettings, Mpls, PortFirmware);
    moved!(service::mpls_bindings => MplsLdpNeighbor, MplsLocalMapping, MplsRemoteMapping);
    moved!(service::mpls_ldp => MplsLdpAcceptFilter, MplsLdpAdvertiseFilter, MplsLdpInterface);
    moved!(service::mpls_mangle => MplsMangleChain, MplsMangleRule);
    moved!(service::ppp => PppActive, PppCallerId, PppService, PppSessionId);
    moved!(service::serial => SerialAccessProtocol, SerialRemoteAccess);
    moved!(service::traffic_eng => MplsTrafficEngInterface, TrafficEngineeringTunnel);
    moved!(service::traffic_eng_path => MplsTrafficEngPath);
    moved!(system => Clock, DeviceMode, Health, HistoryEntry, Identity, Led, License, LogEntry, LoggingAction,
        LoggingRule, Note, NtpClient, NtpServer, Package, PackageUpdate, Resource, ResourceCpu, ResourceHardware,
        ResourceIrq, ResourceUsbSettings, Routerboard, RouterboardResetButton, RouterboardSettings, Scheduler,
        Script, ScriptJob, UpgradeMirror, Watchdog);
    moved!(system::additional => SafeMode, SystemClockManual, SystemConsole, SystemDefaultConfiguration,
        SystemDefaultConfigurationCapsModeScript, SystemDefaultConfigurationCustomScript,
        SystemDefaultConfigurationScript, SystemHealthSettings, SystemKeymatProvider, SystemLedsSettings,
        SystemNtpClientServers, SystemPackageLocalUpdateMirror, SystemRegulatory,
        SystemResourceHardwareUsbSettings, SystemRouterboardUsb, SystemRtrace);
    moved!(system::installation => InstallationCheckProgress);
    moved!(system::legacy => SystemConsoleScreen, SystemHardware, SystemResourcePci, SystemRouterboardBios);
    moved!(system::ntp_key => NtpKey);
    moved!(system::script_environment => ScriptEnvironment);
    moved!(tool => BandwidthServer, Email, Graphing, MacServer, MacServerPing, Netwatch, Romon, RomonPort, Sms,
        Sniffer, TrafficGenerator, TrafficGeneratorLatencyDistribution);
    moved!(tool::additional => ToolGraphingInterface, ToolGraphingQueue, ToolGraphingResource, ToolMacServer,
        ToolMacServerMacWinbox, TrafficMonitor);
    moved!(tool::diagnostics => FetchProgress, FloodPingStatistics, PingResult, PingSpeedStatistics, TracerouteHop);
    moved!(tool::sniffer => SnifferConnection, SnifferHost, SnifferPacket, SnifferProtocol);
    moved!(tool::throughput => BandwidthServerSession, BandwidthTestDirection, BandwidthTestProgress,
        BandwidthTestProtocol, SpeedTestProgress);
    moved!(tool::traffic_statistics => TrafficGeneratorStatistics);
    moved!(tool::traffic_template => TrafficGeneratorPort, TrafficGeneratorStream, TrafficPacketTemplate,
        TrafficRawPacketTemplate, TrafficTemplateAddress, TrafficTemplateData);
    moved!(tool::traffic_template::flags => TcpFlag);
    moved!(tool::traffic_template::random => TrafficTemplateRandomRange);
    moved!(tool::traffic_template::selectors => TrafficTemplateMacAddress, TrafficTemplatePort);

    paths
});

/// Preserve unrecognized paths so the strict decoder can reject unrelated models.
fn current(name: String) -> String {
    if let Some(model) = registry::resolve(&name) {
        return model.to_owned();
    }
    MOVED.get(name.as_str()).map_or(name, |path| (*path).to_owned())
}

/// Load an observation, baseline, decode failure or replay capture.
pub(super) fn required<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    String::deserialize(deserializer).map(current)
}

/// Inventory commands may have no associated row model.
pub(super) fn optional<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<String>, D::Error> {
    Option::<String>::deserialize(deserializer).map(|name| name.map(current))
}

/// Keep the concrete Rust name internal to the current executable.
pub(super) fn write_required<S: Serializer>(model: &str, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(registry::persisted(model))
}

/// Preserve absent model declarations in inventory reports.
#[allow(
    clippy::ref_option,
    reason = "Serde passes a reference to the complete optional field"
)]
pub(super) fn write_optional<S: Serializer>(model: &Option<String>, serializer: S) -> Result<S::Ok, S::Error> {
    match model {
        Some(model) => serializer.serialize_some(registry::persisted(model)),
        None => serializer.serialize_none(),
    }
}
