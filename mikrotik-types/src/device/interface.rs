// SPDX-License-Identifier: MIT OR Apache-2.0

//! Interface state, link settings, bridge membership and wireless registrations.

use alloc::vec::Vec;

use serde::Deserialize;
use serde::Serialize;

use super::EndpointSnapshot;
use crate::api::interface::BondingInterface;
use crate::api::interface::Bridge;
use crate::api::interface::BridgeCaleaRule;
use crate::api::interface::BridgeFilter;
use crate::api::interface::BridgeHost;
use crate::api::interface::BridgeMdb;
use crate::api::interface::BridgeNat;
use crate::api::interface::BridgePort;
use crate::api::interface::BridgePortController;
use crate::api::interface::BridgePortExtender;
use crate::api::interface::BridgePortMstOverride;
use crate::api::interface::BridgeSettings;
use crate::api::interface::BridgeVlan;
use crate::api::interface::DetectInternet;
use crate::api::interface::Dot1xClient;
use crate::api::interface::Dot1xServer;
use crate::api::interface::EoipInterface;
use crate::api::interface::EthernetInterface;
use crate::api::interface::EthernetSwitch;
use crate::api::interface::EthernetSwitchPort;
use crate::api::interface::EthernetSwitchPortIsolation;
use crate::api::interface::Interface;
use crate::api::interface::InterfaceBridgeMsti;
use crate::api::interface::InterfaceDetectInternetState;
use crate::api::interface::InterfaceL2tpServerServer;
use crate::api::interface::InterfaceList;
use crate::api::interface::InterfaceListMember;
use crate::api::interface::InterfaceLteSettings;
use crate::api::interface::InterfaceOvpnServerServer;
use crate::api::interface::InterfacePppoeServerServer;
use crate::api::interface::InterfacePptpServerServer;
use crate::api::interface::InterfaceSstpServerServer;
use crate::api::interface::InterfaceWifiCap;
use crate::api::interface::InterfaceWifiCapsman;
use crate::api::interface::InterfaceWifiRadioSettings;
use crate::api::interface::IpTunnel;
use crate::api::interface::L2tpClientInterface;
use crate::api::interface::L2tpEtherInterface;
use crate::api::interface::LegacyBgpVpls;
use crate::api::interface::LegacyCiscoBgpVpls;
use crate::api::interface::LteApn;
use crate::api::interface::MacsecInterface;
use crate::api::interface::MacsecProfile;
use crate::api::interface::MacvlanInterface;
use crate::api::interface::MeshInterface;
use crate::api::interface::MeshPort;
use crate::api::interface::OvpnClientInterface;
use crate::api::interface::PppIpServerInterface;
use crate::api::interface::PppoeClientInterface;
use crate::api::interface::PppoeServerInterface;
use crate::api::interface::PptpClientInterface;
use crate::api::interface::SerialPppClientInterface;
use crate::api::interface::SerialPppServerInterface;
use crate::api::interface::SixToFourInterface;
use crate::api::interface::SstpClientInterface;
use crate::api::interface::VlanInterface;
use crate::api::interface::VplsInterface;
use crate::api::interface::VrrpInterface;
use crate::api::interface::VxlanInterface;
use crate::api::interface::VxlanVtep;
use crate::api::interface::WifiAaaProfile;
use crate::api::interface::WifiAccessListRule;
use crate::api::interface::WifiChannelProfile;
use crate::api::interface::WifiConfigurationProfile;
use crate::api::interface::WifiDatapathProfile;
use crate::api::interface::WifiInterface;
use crate::api::interface::WifiInterworkingProfile;
use crate::api::interface::WifiMultiPassphrase;
use crate::api::interface::WifiNetworkProfile;
use crate::api::interface::WifiProvisioningRule;
use crate::api::interface::WifiRegistration;
use crate::api::interface::WifiSecurityProfile;
use crate::api::interface::WifiSteeringProfile;
use crate::api::interface::WireGuardInterface;
use crate::api::interface::WireGuardPeer;
use crate::api::interface::WirelessAccessList;
use crate::api::interface::WirelessAlign;
use crate::api::interface::WirelessCap;
use crate::api::interface::WirelessChannel;
use crate::api::interface::WirelessConnectList;
use crate::api::interface::WirelessRegistration;
use crate::api::interface::WirelessSecurityProfile;
use crate::api::interface::WirelessSniffer;
use crate::api::interface::WirelessSnooper;

/// Endpoint snapshots collected from the `/interface` section.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct InterfaceSnapshot {
    /// `/interface/bridge/port-controller/print` rows.
    #[serde(default)]
    pub bridge_port_controllers: EndpointSnapshot<Vec<BridgePortController>>,
    /// `/interface/bridge/port-extender/print` rows.
    #[serde(default)]
    pub bridge_port_extenders: EndpointSnapshot<Vec<BridgePortExtender>>,
    /// `/interface/wireless/access-list/print` rows.
    #[serde(default)]
    pub wireless_access_lists: EndpointSnapshot<Vec<WirelessAccessList>>,
    /// `/interface/wireless/connect-list/print` rows.
    #[serde(default)]
    pub wireless_connect_lists: EndpointSnapshot<Vec<WirelessConnectList>>,
    /// `/interface/wireless/channels/print` rows.
    #[serde(default)]
    pub wireless_channels: EndpointSnapshot<Vec<WirelessChannel>>,
    /// `/interface/wireless/align/print` rows.
    #[serde(default)]
    pub wireless_align: EndpointSnapshot<Vec<WirelessAlign>>,
    /// `/interface/wireless/cap/print` rows.
    #[serde(default)]
    pub wireless_cap: EndpointSnapshot<Vec<WirelessCap>>,
    /// `/interface/wireless/sniffer/print` rows.
    #[serde(default)]
    pub wireless_sniffer: EndpointSnapshot<Vec<WirelessSniffer>>,
    /// `/interface/wireless/snooper/print` rows.
    #[serde(default)]
    pub wireless_snooper: EndpointSnapshot<Vec<WirelessSnooper>>,
    /// `/interface/l2tp-client/print` rows.
    #[serde(default)]
    pub l2tp_client_interfaces: EndpointSnapshot<Vec<L2tpClientInterface>>,
    /// `/interface/l2tp-ether/print` rows.
    #[serde(default)]
    pub l2tp_ether_interfaces: EndpointSnapshot<Vec<L2tpEtherInterface>>,
    /// `/interface/pptp-client/print` rows.
    #[serde(default)]
    pub pptp_client_interfaces: EndpointSnapshot<Vec<PptpClientInterface>>,
    /// `/interface/sstp-client/print` rows.
    #[serde(default)]
    pub sstp_client_interfaces: EndpointSnapshot<Vec<SstpClientInterface>>,
    /// `/interface/ovpn-client/print` rows.
    #[serde(default)]
    pub ovpn_client_interfaces: EndpointSnapshot<Vec<OvpnClientInterface>>,
    /// `/interface/mesh/print` rows.
    #[serde(default)]
    pub mesh_interfaces: EndpointSnapshot<Vec<MeshInterface>>,
    /// `/interface/mesh/port/print` rows.
    #[serde(default)]
    pub mesh_ports: EndpointSnapshot<Vec<MeshPort>>,
    /// `/interface/vpls/print` rows.
    #[serde(default)]
    pub vpls_interfaces: EndpointSnapshot<Vec<VplsInterface>>,
    /// `/interface/vpls/bgp-vpls/print` legacy configuration rows.
    #[serde(default)]
    pub legacy_bgp_vpls: EndpointSnapshot<Vec<LegacyBgpVpls>>,
    /// `/interface/vpls/cisco-bgp-vpls/print` legacy configuration rows.
    #[serde(default)]
    pub legacy_cisco_bgp_vpls: EndpointSnapshot<Vec<LegacyCiscoBgpVpls>>,
    /// `/interface/dot1x/server/print` rows.
    #[serde(default)]
    pub dot1x_servers: EndpointSnapshot<Vec<Dot1xServer>>,
    /// `/interface/dot1x/client/print` rows.
    #[serde(default)]
    pub dot1x_clients: EndpointSnapshot<Vec<Dot1xClient>>,
    /// `/interface/ppp-client/print` serial PPP rows.
    #[serde(default)]
    pub serial_ppp_client_interfaces: EndpointSnapshot<Vec<SerialPppClientInterface>>,
    /// `/interface/ppp-server/print` serial PPP rows.
    #[serde(default)]
    pub serial_ppp_server_interfaces: EndpointSnapshot<Vec<SerialPppServerInterface>>,
    /// `/interface/wifi/print` controller interface rows.
    #[serde(default)]
    pub wifi_interfaces: EndpointSnapshot<Vec<WifiInterface>>,
    /// `/interface/pppoe-client/print` rows.
    #[serde(default)]
    pub pppoe_client_interfaces: EndpointSnapshot<Vec<PppoeClientInterface>>,
    /// `/interface/pppoe-server/print` static and active connection rows.
    #[serde(default)]
    pub pppoe_server_interfaces: EndpointSnapshot<Vec<PppoeServerInterface>>,
    /// `/interface/l2tp-server/print` static and dynamic server rows.
    #[serde(default)]
    pub l2tp_server_interfaces: EndpointSnapshot<Vec<PppIpServerInterface>>,
    /// `/interface/pptp-server/print` static and dynamic server rows.
    #[serde(default)]
    pub pptp_server_interfaces: EndpointSnapshot<Vec<PppIpServerInterface>>,
    /// `/interface/sstp-server/print` static and dynamic server rows.
    #[serde(default)]
    pub sstp_server_interfaces: EndpointSnapshot<Vec<PppIpServerInterface>>,
    /// `/interface/ovpn-server/print` static and dynamic server rows.
    #[serde(default)]
    pub ovpn_server_interfaces: EndpointSnapshot<Vec<PppIpServerInterface>>,

    /// `/interface/bonding/print` rows.
    #[serde(default)]
    pub bonding_interfaces: EndpointSnapshot<Vec<BondingInterface>>,
    /// `/interface/macvlan/print` rows.
    #[serde(default)]
    pub macvlan_interfaces: EndpointSnapshot<Vec<MacvlanInterface>>,
    /// `/interface/6to4/print` rows.
    #[serde(default)]
    pub six_to_four_interfaces: EndpointSnapshot<Vec<SixToFourInterface>>,
    /// `/interface/bridge/nat/print` rows.
    #[serde(default)]
    pub bridge_nat_rules: EndpointSnapshot<Vec<BridgeNat>>,
    /// `/interface/bridge/calea/print` rows.
    #[serde(default)]
    pub bridge_calea_rules: EndpointSnapshot<Vec<BridgeCaleaRule>>,
    /// `/interface/vrrp/print` rows.
    #[serde(default)]
    pub vrrp_interfaces: EndpointSnapshot<Vec<VrrpInterface>>,
    /// `/interface/pppoe-server/server/print` rows.
    #[serde(default)]
    pub interface_pppoe_server_server_rows: EndpointSnapshot<Vec<InterfacePppoeServerServer>>,
    /// `/interface/detect-internet/state/print` rows.
    #[serde(default)]
    pub interface_detect_internet_state_rows: EndpointSnapshot<Vec<InterfaceDetectInternetState>>,
    /// `/interface/wifi/radio/settings/print` rows.
    #[serde(default)]
    pub interface_wifi_radio_settings_rows: EndpointSnapshot<Vec<InterfaceWifiRadioSettings>>,
    /// `/interface/wifi/channel/print` rows, configurable without a radio.
    #[serde(default)]
    pub wifi_channel_profiles: EndpointSnapshot<Vec<WifiChannelProfile>>,
    /// `/interface/wifi/datapath/print` rows, configurable without a radio.
    #[serde(default)]
    pub wifi_datapath_profiles: EndpointSnapshot<Vec<WifiDatapathProfile>>,
    /// `/interface/wifi/configuration/print` rows, configurable without a radio.
    #[serde(default)]
    pub wifi_configuration_profiles: EndpointSnapshot<Vec<WifiConfigurationProfile>>,
    /// `/interface/wifi/aaa/print` rows.
    #[serde(default)]
    pub wifi_aaa_profiles: EndpointSnapshot<Vec<WifiAaaProfile>>,
    /// `/interface/wifi/steering/print` rows.
    #[serde(default)]
    pub wifi_steering_profiles: EndpointSnapshot<Vec<WifiSteeringProfile>>,
    /// `/interface/wifi/interworking/print` rows.
    #[serde(default)]
    pub wifi_interworking_profiles: EndpointSnapshot<Vec<WifiInterworkingProfile>>,
    /// `/interface/wifi/security/print` rows.
    #[serde(default)]
    pub wifi_security_profiles: EndpointSnapshot<Vec<WifiSecurityProfile>>,
    /// `/interface/wifi/security/multi-passphrase/print` rows.
    #[serde(default)]
    pub wifi_multi_passphrases: EndpointSnapshot<Vec<WifiMultiPassphrase>>,
    /// `/interface/wifi/access-list/print` rows.
    #[serde(default)]
    pub wifi_access_list_rules: EndpointSnapshot<Vec<WifiAccessListRule>>,
    /// `/interface/wifi/provisioning/print` rows.
    #[serde(default)]
    pub wifi_provisioning_rules: EndpointSnapshot<Vec<WifiProvisioningRule>>,
    /// `/interface/wifi/network/print` rows.
    #[serde(default)]
    pub wifi_network_profiles: EndpointSnapshot<Vec<WifiNetworkProfile>>,
    /// `/interface/wifi/capsman/print` rows.
    #[serde(default)]
    pub interface_wifi_capsman_rows: EndpointSnapshot<Vec<InterfaceWifiCapsman>>,
    /// `/interface/wifi/cap/print` rows.
    #[serde(default)]
    pub interface_wifi_cap_rows: EndpointSnapshot<Vec<InterfaceWifiCap>>,
    /// `/interface/sstp-server/server/print` rows.
    #[serde(default)]
    pub interface_sstp_server_server_rows: EndpointSnapshot<Vec<InterfaceSstpServerServer>>,
    /// `/interface/pptp-server/server/print` rows.
    #[serde(default)]
    pub interface_pptp_server_server_rows: EndpointSnapshot<Vec<InterfacePptpServerServer>>,
    /// `/interface/ovpn-server/server/print` rows.
    #[serde(default)]
    pub interface_ovpn_server_server_rows: EndpointSnapshot<Vec<InterfaceOvpnServerServer>>,
    /// `/interface/lte/settings/print` rows.
    #[serde(default)]
    pub interface_lte_settings_rows: EndpointSnapshot<Vec<InterfaceLteSettings>>,
    /// `/interface/l2tp-server/server/print` rows.
    #[serde(default)]
    pub interface_l2tp_server_server_rows: EndpointSnapshot<Vec<InterfaceL2tpServerServer>>,
    /// `/interface/bridge/msti/print` rows.
    #[serde(default)]
    pub interface_bridge_msti_rows: EndpointSnapshot<Vec<InterfaceBridgeMsti>>,
    /// `/interface/bridge/port/mst-override/print` rows.
    #[serde(default)]
    pub bridge_port_mst_overrides: EndpointSnapshot<Vec<BridgePortMstOverride>>,
    /// `/interface/bridge/mdb/print` rows.
    #[serde(default)]
    pub bridge_mdb: EndpointSnapshot<Vec<BridgeMdb>>,
    /// `/interface/macsec/profile/print` rows.
    #[serde(default)]
    pub macsec_profiles: EndpointSnapshot<Vec<MacsecProfile>>,
    /// `/interface/macsec/print` rows.
    #[serde(default)]
    pub macsec_interfaces: EndpointSnapshot<Vec<MacsecInterface>>,
    /// `/interface/vxlan/print` rows.
    #[serde(default)]
    pub vxlan_interfaces: EndpointSnapshot<Vec<VxlanInterface>>,
    /// `/interface/vxlan/vteps/print` rows.
    #[serde(default)]
    pub vxlan_vteps: EndpointSnapshot<Vec<VxlanVtep>>,
    /// `/interface/eoip/print` rows.
    #[serde(default)]
    pub eoip_interfaces: EndpointSnapshot<Vec<EoipInterface>>,
    /// `/interface/ipip/print` rows.
    #[serde(default)]
    pub ipip_interfaces: EndpointSnapshot<Vec<IpTunnel>>,
    /// `/interface/gre/print` rows.
    #[serde(default)]
    pub gre_interfaces: EndpointSnapshot<Vec<IpTunnel>>,
    /// `/interface/gre6/print` rows.
    #[serde(default)]
    pub gre6_interfaces: EndpointSnapshot<Vec<IpTunnel>>,
    /// `/interface/eoipv6/print` rows.
    #[serde(default)]
    pub eoipv6_interfaces: EndpointSnapshot<Vec<EoipInterface>>,
    /// `/interface/ipipv6/print` rows.
    #[serde(default)]
    pub ipipv6_interfaces: EndpointSnapshot<Vec<IpTunnel>>,
    /// `/interface/print` rows.
    pub interfaces: EndpointSnapshot<Vec<Interface>>,
    /// `/interface/ethernet/print` rows.
    pub ethernet_interfaces: EndpointSnapshot<Vec<EthernetInterface>>,
    /// `/interface/bridge/print` rows.
    pub bridges: EndpointSnapshot<Vec<Bridge>>,
    /// `/interface/bridge/filter/print` rows.
    #[serde(default)]
    pub bridge_filters: EndpointSnapshot<Vec<BridgeFilter>>,
    /// `/interface/bridge/host/print` rows.
    pub bridge_hosts: EndpointSnapshot<Vec<BridgeHost>>,
    /// `/interface/bridge/port/print` rows.
    pub bridge_ports: EndpointSnapshot<Vec<BridgePort>>,
    /// `/interface/bridge/settings/print` rows.
    pub bridge_settings: EndpointSnapshot<Vec<BridgeSettings>>,
    /// `/interface/bridge/vlan/print` rows.
    pub bridge_vlans: EndpointSnapshot<Vec<BridgeVlan>>,
    /// `/interface/detect-internet/print` rows.
    pub detect_internet: EndpointSnapshot<Vec<DetectInternet>>,
    /// `/interface/ethernet/switch/print` rows.
    pub ethernet_switches: EndpointSnapshot<Vec<EthernetSwitch>>,
    /// `/interface/ethernet/switch/port/print` rows.
    pub ethernet_switch_ports: EndpointSnapshot<Vec<EthernetSwitchPort>>,
    /// `/interface/ethernet/switch/port-isolation/print` rows.
    pub ethernet_switch_port_isolations: EndpointSnapshot<Vec<EthernetSwitchPortIsolation>>,
    /// `/interface/list/print` rows.
    pub interface_lists: EndpointSnapshot<Vec<InterfaceList>>,
    /// `/interface/list/member/print` rows.
    pub interface_list_members: EndpointSnapshot<Vec<InterfaceListMember>>,
    /// `/interface/lte/apn/print` rows.
    pub lte_apns: EndpointSnapshot<Vec<LteApn>>,
    /// `/interface/vlan/print` rows.
    pub vlan_interfaces: EndpointSnapshot<Vec<VlanInterface>>,
    /// `/interface/wireguard/print` rows.
    pub wireguard_interfaces: EndpointSnapshot<Vec<WireGuardInterface>>,
    /// `/interface/wireguard/peers/print` rows.
    pub wireguard_peers: EndpointSnapshot<Vec<WireGuardPeer>>,
    /// `/interface/wireless/security-profiles/print` rows.
    pub wireless_security_profiles: EndpointSnapshot<Vec<WirelessSecurityProfile>>,
    /// `/interface/wireless/registration-table/print` rows.
    #[serde(default)]
    pub wireless_registrations: EndpointSnapshot<Vec<WirelessRegistration>>,
    /// `/interface/wifi/registration-table/print` rows.
    #[serde(default)]
    pub wifi_registrations: EndpointSnapshot<Vec<WifiRegistration>>,
}
