// SPDX-License-Identifier: MIT OR Apache-2.0

//! `/interface` snapshot collection.

use mikrotik_client::commands::PrintCommand;
use mikrotik_client::commands::interface::Interface;
use mikrotik_types::device::InterfaceSnapshot;

use super::EndpointCollector;
use crate::SnapshotSource;
use crate::error::Result;

/// Collect required interface inventory and optional interface-family endpoints.
pub(super) async fn collect(collector: &EndpointCollector<'_, impl SnapshotSource>) -> Result<InterfaceSnapshot> {
    // Box the bounded groups to keep each future off Tokio worker stacks.
    let mut snapshot = InterfaceSnapshot::default();
    Box::pin(collect_part_1(&mut snapshot, collector)).await?;
    Box::pin(collect_part_2(&mut snapshot, collector)).await?;
    Box::pin(collect_part_3(&mut snapshot, collector)).await?;
    Ok(snapshot)
}

/// Collect interface endpoint group 1 without retaining one giant async future.
async fn collect_part_1(
    snapshot: &mut InterfaceSnapshot,
    collector: &EndpointCollector<'_, impl SnapshotSource>,
) -> Result<()> {
    snapshot.bridge_port_controllers = collector.optional_many(command(Interface::BridgePortController)).await;
    snapshot.bridge_port_extenders = collector.optional_many(command(Interface::BridgePortExtender)).await;
    snapshot.wireless_access_lists = collector.optional_many(command(Interface::WirelessAccessList)).await;
    snapshot.wireless_connect_lists = collector.optional_many(command(Interface::WirelessConnectList)).await;
    snapshot.wireless_channels = collector.optional_many(command(Interface::WirelessChannel)).await;
    snapshot.wireless_align = collector.optional_many(command(Interface::WirelessAlign)).await;
    snapshot.wireless_cap = collector.optional_many(command(Interface::WirelessCap)).await;
    snapshot.wireless_sniffer = collector.optional_many(command(Interface::WirelessSniffer)).await;
    snapshot.wireless_snooper = collector.optional_many(command(Interface::WirelessSnooper)).await;
    snapshot.l2tp_client_interfaces = collector.optional_many(command(Interface::L2tpClientInterface)).await;
    snapshot.l2tp_ether_interfaces = collector.optional_many(command(Interface::L2tpEtherInterface)).await;
    snapshot.pptp_client_interfaces = collector.optional_many(command(Interface::PptpClientInterface)).await;
    snapshot.sstp_client_interfaces = collector.optional_many(command(Interface::SstpClientInterface)).await;
    snapshot.ovpn_client_interfaces = collector.optional_many(command(Interface::OvpnClientInterface)).await;
    snapshot.mesh_interfaces = collector.optional_many(command(Interface::MeshInterface)).await;
    snapshot.mesh_ports = collector.optional_many(command(Interface::MeshPort)).await;
    snapshot.vpls_interfaces = collector.optional_many(command(Interface::VplsInterface)).await;
    snapshot.legacy_bgp_vpls = collector.optional_many(command(Interface::LegacyBgpVpls)).await;
    snapshot.legacy_cisco_bgp_vpls = collector.optional_many(command(Interface::LegacyCiscoBgpVpls)).await;
    snapshot.dot1x_servers = collector.optional_many(command(Interface::Dot1xServer)).await;
    snapshot.dot1x_clients = collector.optional_many(command(Interface::Dot1xClient)).await;
    snapshot.serial_ppp_client_interfaces = collector
        .optional_many(command(Interface::SerialPppClientInterface))
        .await;
    snapshot.serial_ppp_server_interfaces = collector
        .optional_many(command(Interface::SerialPppServerInterface))
        .await;
    snapshot.wifi_interfaces = collector.optional_many(command(Interface::WifiInterface)).await;
    snapshot.pppoe_client_interfaces = collector.optional_many(command(Interface::PppoeClientInterface)).await;
    snapshot.pppoe_server_interfaces = collector.optional_many(command(Interface::PppoeServerInterface)).await;
    snapshot.l2tp_server_interfaces = collector.optional_many(command(Interface::L2tpServerInterface)).await;
    snapshot.pptp_server_interfaces = collector.optional_many(command(Interface::PptpServerInterface)).await;
    snapshot.sstp_server_interfaces = collector.optional_many(command(Interface::SstpServerInterface)).await;
    snapshot.ovpn_server_interfaces = collector.optional_many(command(Interface::OvpnServerInterface)).await;

    snapshot.bonding_interfaces = collector.optional_many(command(Interface::BondingInterface)).await;
    snapshot.macvlan_interfaces = collector.optional_many(command(Interface::MacvlanInterface)).await;
    snapshot.six_to_four_interfaces = collector.optional_many(command(Interface::SixToFourInterface)).await;
    snapshot.bridge_nat_rules = collector.optional_many(command(Interface::BridgeNat)).await;
    snapshot.bridge_calea_rules = collector.optional_many(command(Interface::BridgeCaleaRule)).await;
    snapshot.vrrp_interfaces = collector.optional_many(command(Interface::VrrpInterface)).await;
    snapshot.interface_pppoe_server_server_rows = collector
        .optional_many(command(Interface::InterfacePppoeServerServer))
        .await;
    snapshot.interface_detect_internet_state_rows = collector
        .optional_many(command(Interface::InterfaceDetectInternetState))
        .await;
    snapshot.interface_wifi_radio_settings_rows = collector
        .optional_many(command(Interface::InterfaceWifiRadioSettings))
        .await;
    snapshot.wifi_channel_profiles = collector.optional_many(command(Interface::WifiChannelProfile)).await;
    Ok(())
}

/// Collect interface endpoint group 2 without retaining one giant async future.
async fn collect_part_2(
    snapshot: &mut InterfaceSnapshot,
    collector: &EndpointCollector<'_, impl SnapshotSource>,
) -> Result<()> {
    snapshot.wifi_datapath_profiles = collector.optional_many(command(Interface::WifiDatapathProfile)).await;
    snapshot.wifi_configuration_profiles = collector
        .optional_many(command(Interface::WifiConfigurationProfile))
        .await;
    snapshot.wifi_aaa_profiles = collector.optional_many(command(Interface::WifiAaaProfile)).await;
    snapshot.wifi_steering_profiles = collector.optional_many(command(Interface::WifiSteeringProfile)).await;
    snapshot.wifi_interworking_profiles = collector
        .optional_many(command(Interface::WifiInterworkingProfile))
        .await;
    snapshot.wifi_security_profiles = collector.optional_many(command(Interface::WifiSecurityProfile)).await;
    snapshot.wifi_multi_passphrases = collector.optional_many(command(Interface::WifiMultiPassphrase)).await;
    snapshot.wifi_access_list_rules = collector.optional_many(command(Interface::WifiAccessListRule)).await;
    snapshot.wifi_provisioning_rules = collector.optional_many(command(Interface::WifiProvisioningRule)).await;
    snapshot.wifi_network_profiles = collector.optional_many(command(Interface::WifiNetworkProfile)).await;
    snapshot.interface_wifi_capsman_rows = collector.optional_many(command(Interface::InterfaceWifiCapsman)).await;
    snapshot.interface_wifi_cap_rows = collector.optional_many(command(Interface::InterfaceWifiCap)).await;
    snapshot.interface_sstp_server_server_rows = collector
        .optional_many(command(Interface::InterfaceSstpServerServer))
        .await;
    snapshot.interface_pptp_server_server_rows = collector
        .optional_many(command(Interface::InterfacePptpServerServer))
        .await;
    snapshot.interface_ovpn_server_server_rows = collector
        .optional_many(command(Interface::InterfaceOvpnServerServer))
        .await;
    snapshot.interface_lte_settings_rows = collector.optional_many(command(Interface::InterfaceLteSettings)).await;
    snapshot.interface_l2tp_server_server_rows = collector
        .optional_many(command(Interface::InterfaceL2tpServerServer))
        .await;
    snapshot.interface_bridge_msti_rows = collector.optional_many(command(Interface::InterfaceBridgeMsti)).await;
    snapshot.bridge_port_mst_overrides = collector.optional_many(command(Interface::BridgePortMstOverride)).await;
    snapshot.bridge_mdb = collector.optional_many(command(Interface::BridgeMdb)).await;
    snapshot.macsec_profiles = collector.optional_many(command(Interface::MacsecProfile)).await;
    snapshot.macsec_interfaces = collector.optional_many(command(Interface::MacsecInterface)).await;
    snapshot.vxlan_interfaces = collector.optional_many(command(Interface::VxlanInterface)).await;
    snapshot.vxlan_vteps = collector.optional_many(command(Interface::VxlanVtep)).await;
    snapshot.eoip_interfaces = collector.optional_many(command(Interface::EoipInterface)).await;
    snapshot.ipip_interfaces = collector.optional_many(command(Interface::IpipInterface)).await;
    snapshot.gre_interfaces = collector.optional_many(command(Interface::GreInterface)).await;
    Ok(())
}

/// Collect interface endpoint group 3 without retaining one giant async future.
async fn collect_part_3(
    snapshot: &mut InterfaceSnapshot,
    collector: &EndpointCollector<'_, impl SnapshotSource>,
) -> Result<()> {
    snapshot.gre6_interfaces = collector.optional_many(command(Interface::Gre6Interface)).await;
    snapshot.eoipv6_interfaces = collector.optional_many(command(Interface::Eoipv6Interface)).await;
    snapshot.ipipv6_interfaces = collector.optional_many(command(Interface::Ipipv6Interface)).await;
    snapshot.interfaces = collector.required_many(command(Interface::Interface)).await?;
    snapshot.ethernet_interfaces = collector.optional_many(command(Interface::EthernetInterface)).await;
    snapshot.bridges = collector.optional_many(command(Interface::Bridge)).await;
    snapshot.bridge_filters = collector.optional_many(command(Interface::BridgeFilter)).await;
    snapshot.bridge_hosts = collector.optional_many(command(Interface::BridgeHost)).await;
    snapshot.bridge_ports = collector.optional_many(command(Interface::BridgePort)).await;
    snapshot.bridge_settings = collector.optional_many(command(Interface::BridgeSettings)).await;
    snapshot.bridge_vlans = collector.optional_many(command(Interface::BridgeVlan)).await;
    snapshot.detect_internet = collector.optional_many(command(Interface::DetectInternet)).await;
    snapshot.ethernet_switches = collector.optional_many(command(Interface::EthernetSwitch)).await;
    snapshot.ethernet_switch_ports = collector.optional_many(command(Interface::EthernetSwitchPort)).await;
    snapshot.ethernet_switch_port_isolations = collector
        .optional_many(command(Interface::EthernetSwitchPortIsolation))
        .await;
    snapshot.interface_lists = collector.optional_many(command(Interface::InterfaceList)).await;
    snapshot.interface_list_members = collector.optional_many(command(Interface::InterfaceListMember)).await;
    snapshot.lte_apns = collector.optional_many(command(Interface::LteApn)).await;
    snapshot.vlan_interfaces = collector.optional_many(command(Interface::VlanInterface)).await;
    snapshot.wireguard_interfaces = collector.optional_many(command(Interface::WireGuardInterface)).await;
    snapshot.wireguard_peers = collector.optional_many(command(Interface::WireGuardPeer)).await;
    snapshot.wireless_security_profiles = collector
        .optional_many(command(Interface::WirelessSecurityProfile))
        .await;
    snapshot.wireless_registrations = collector.optional_many(command(Interface::WirelessRegistration)).await;
    snapshot.wifi_registrations = collector.optional_many(command(Interface::WifiRegistration)).await;
    Ok(())
}

/// Wrap an `/interface` command in the top-level print command.
const fn command(command: Interface) -> PrintCommand {
    PrintCommand::Interface(command)
}
