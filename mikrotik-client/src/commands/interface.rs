// SPDX-License-Identifier: MIT OR Apache-2.0

//! `RouterOS` `/interface` print command paths.

/// `RouterOS` print command `/interface/bridge/print`.
const INTERFACE_BRIDGE_PRINT: &str = "/interface/bridge/print";

/// `RouterOS` print command `/interface/bridge/filter/print`.
const INTERFACE_BRIDGE_FILTER_PRINT: &str = "/interface/bridge/filter/print";

/// `RouterOS` print command `/interface/bridge/host/print`.
const INTERFACE_BRIDGE_HOST_PRINT: &str = "/interface/bridge/host/print";

/// `RouterOS` print command `/interface/bridge/port/print`.
const INTERFACE_BRIDGE_PORT_PRINT: &str = "/interface/bridge/port/print";

/// `RouterOS` print command `/interface/bridge/settings/print`.
const INTERFACE_BRIDGE_SETTINGS_PRINT: &str = "/interface/bridge/settings/print";

/// `RouterOS` print command `/interface/bridge/vlan/print`.
const INTERFACE_BRIDGE_VLAN_PRINT: &str = "/interface/bridge/vlan/print";

/// `RouterOS` print command `/interface/detect-internet/print`.
const INTERFACE_DETECT_INTERNET_PRINT: &str = "/interface/detect-internet/print";

/// `RouterOS` print command `/interface/ethernet/print`.
const INTERFACE_ETHERNET_INTERFACE_PRINT: &str = "/interface/ethernet/print";

/// `RouterOS` print command `/interface/ethernet/switch/print`.
const INTERFACE_ETHERNET_SWITCH_PRINT: &str = "/interface/ethernet/switch/print";

/// `RouterOS` print command `/interface/ethernet/switch/port/print`.
const INTERFACE_ETHERNET_SWITCH_PORT_PRINT: &str = "/interface/ethernet/switch/port/print";

/// `RouterOS` print command `/interface/ethernet/switch/port-isolation/print`.
const INTERFACE_ETHERNET_SWITCH_PORT_ISOLATION_PRINT: &str = "/interface/ethernet/switch/port-isolation/print";

/// `RouterOS` print command `/interface/print`.
const INTERFACE_INTERFACE_PRINT: &str = "/interface/print";

/// `RouterOS` print command `/interface/list/print`.
const INTERFACE_INTERFACE_LIST_PRINT: &str = "/interface/list/print";

/// `RouterOS` print command `/interface/list/member/print`.
const INTERFACE_INTERFACE_LIST_MEMBER_PRINT: &str = "/interface/list/member/print";

/// `RouterOS` print command `/interface/lte/apn/print`.
const INTERFACE_LTE_APN_PRINT: &str = "/interface/lte/apn/print";

/// `RouterOS` print command `/interface/vlan/print`.
const INTERFACE_VLAN_INTERFACE_PRINT: &str = "/interface/vlan/print";

/// `RouterOS` print command `/interface/wireguard/print`.
const INTERFACE_WIRE_GUARD_INTERFACE_PRINT: &str = "/interface/wireguard/print";

/// `RouterOS` print command `/interface/wireguard/peers/print`.
const INTERFACE_WIRE_GUARD_PEER_PRINT: &str = "/interface/wireguard/peers/print";

/// `RouterOS` print command `/interface/wireless/security-profiles/print`.
const INTERFACE_WIRELESS_SECURITY_PROFILE_PRINT: &str = "/interface/wireless/security-profiles/print";

/// `RouterOS` print command `/interface/wireless/registration-table/print`.
const INTERFACE_WIRELESS_REGISTRATION_PRINT: &str = "/interface/wireless/registration-table/print";

/// `RouterOS` print command `/interface/wifi/registration-table/print`.
const INTERFACE_WIFI_REGISTRATION_PRINT: &str = "/interface/wifi/registration-table/print";

/// `RouterOS` print commands in this command family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Interface {
    /// `/interface/bridge/port-controller/print`.
    BridgePortController,
    /// `/interface/bridge/port-extender/print`.
    BridgePortExtender,
    /// `/interface/wireless/access-list/print`.
    WirelessAccessList,
    /// `/interface/wireless/connect-list/print`.
    WirelessConnectList,
    /// `/interface/wireless/channels/print`.
    WirelessChannel,
    /// `/interface/wireless/align/print`.
    WirelessAlign,
    /// `/interface/wireless/cap/print`.
    WirelessCap,
    /// `/interface/wireless/sniffer/print`.
    WirelessSniffer,
    /// `/interface/wireless/snooper/print`.
    WirelessSnooper,
    /// `/interface/l2tp-client/print`.
    L2tpClientInterface,
    /// `/interface/l2tp-ether/print`.
    L2tpEtherInterface,
    /// `/interface/pptp-client/print`.
    PptpClientInterface,
    /// `/interface/sstp-client/print`.
    SstpClientInterface,
    /// `/interface/ovpn-client/print`.
    OvpnClientInterface,
    /// `/interface/mesh/print`.
    MeshInterface,
    /// `/interface/mesh/port/print`.
    MeshPort,
    /// `/interface/vpls/print`.
    VplsInterface,
    /// `/interface/vpls/bgp-vpls/print` legacy signaling profiles.
    LegacyBgpVpls,
    /// `/interface/vpls/cisco-bgp-vpls/print` legacy Cisco signaling profiles.
    LegacyCiscoBgpVpls,
    /// `/interface/dot1x/server/print`.
    Dot1xServer,
    /// `/interface/dot1x/client/print`.
    Dot1xClient,
    /// `/interface/pppoe-client/print`.
    PppoeClientInterface,
    /// `/interface/ppp-client/print` serial PPP clients.
    SerialPppClientInterface,
    /// `/interface/ppp-server/print` serial PPP servers.
    SerialPppServerInterface,
    /// `/interface/wifi/print` controller interfaces.
    WifiInterface,
    /// `/interface/pppoe-server/print`.
    PppoeServerInterface,
    /// `/interface/l2tp-server/print`.
    L2tpServerInterface,
    /// `/interface/pptp-server/print`.
    PptpServerInterface,
    /// `/interface/sstp-server/print`.
    SstpServerInterface,
    /// `/interface/ovpn-server/print`.
    OvpnServerInterface,
    /// `/interface/bonding/print`.
    BondingInterface,
    /// `/interface/macvlan/print`.
    MacvlanInterface,
    /// `/interface/6to4/print`.
    SixToFourInterface,
    /// `/interface/bridge/nat/print`.
    BridgeNat,
    /// `/interface/bridge/calea/print`.
    BridgeCaleaRule,
    /// `/interface/vrrp/print`.
    VrrpInterface,
    /// `/interface/pppoe-server/server/print`.
    InterfacePppoeServerServer,
    /// `/interface/detect-internet/state/print`.
    InterfaceDetectInternetState,
    /// `/interface/bridge/msti/print`.
    InterfaceBridgeMsti,
    /// `/interface/bridge/port/mst-override/print`.
    BridgePortMstOverride,
    /// `/interface/l2tp-server/server/print`.
    InterfaceL2tpServerServer,
    /// `/interface/lte/settings/print`.
    InterfaceLteSettings,
    /// `/interface/ovpn-server/server/print`.
    InterfaceOvpnServerServer,
    /// `/interface/pptp-server/server/print`.
    InterfacePptpServerServer,
    /// `/interface/sstp-server/server/print`.
    InterfaceSstpServerServer,
    /// `/interface/wifi/cap/print`.
    InterfaceWifiCap,
    /// `/interface/wifi/capsman/print`.
    InterfaceWifiCapsman,
    /// `/interface/wifi/radio/settings/print`.
    InterfaceWifiRadioSettings,
    /// `/interface/wifi/channel/print`.
    WifiChannelProfile,
    /// `/interface/wifi/datapath/print`.
    WifiDatapathProfile,
    /// `/interface/wifi/configuration/print`.
    WifiConfigurationProfile,
    /// `/interface/wifi/aaa/print`.
    WifiAaaProfile,
    /// `/interface/wifi/steering/print`.
    WifiSteeringProfile,
    /// `/interface/wifi/interworking/print`.
    WifiInterworkingProfile,
    /// `/interface/wifi/security/print`.
    WifiSecurityProfile,
    /// `/interface/wifi/security/multi-passphrase/print`.
    WifiMultiPassphrase,
    /// `/interface/wifi/access-list/print`.
    WifiAccessListRule,
    /// `/interface/wifi/provisioning/print`.
    WifiProvisioningRule,
    /// `/interface/wifi/network/print`.
    WifiNetworkProfile,
    /// `/interface/bridge/mdb/print`.
    BridgeMdb,
    /// `/interface/macsec/profile/print`.
    MacsecProfile,
    /// `/interface/macsec/print`.
    MacsecInterface,
    /// `RouterOS` print command `/interface/vxlan/print`.
    VxlanInterface,
    /// `/interface/vxlan/vteps/print`.
    VxlanVtep,
    /// `RouterOS` print command `/interface/eoip/print`.
    EoipInterface,
    /// `RouterOS` print command `/interface/ipip/print`.
    IpipInterface,
    /// `RouterOS` print command `/interface/gre/print`.
    GreInterface,
    /// `RouterOS` print command `/interface/gre6/print`.
    Gre6Interface,
    /// `RouterOS` print command `/interface/eoipv6/print`.
    Eoipv6Interface,
    /// `RouterOS` print command `/interface/ipipv6/print`.
    Ipipv6Interface,
    /// `RouterOS` print command.
    Bridge,
    /// `RouterOS` print command.
    BridgeFilter,
    /// `RouterOS` print command.
    BridgeHost,
    /// `RouterOS` print command.
    BridgePort,
    /// `RouterOS` print command.
    BridgeSettings,
    /// `RouterOS` print command.
    BridgeVlan,
    /// `RouterOS` print command.
    DetectInternet,
    /// `RouterOS` print command.
    EthernetInterface,
    /// `RouterOS` print command.
    EthernetSwitch,
    /// `RouterOS` print command.
    EthernetSwitchPort,
    /// `RouterOS` print command.
    EthernetSwitchPortIsolation,
    /// `RouterOS` print command.
    Interface,
    /// `RouterOS` print command.
    InterfaceList,
    /// `RouterOS` print command.
    InterfaceListMember,
    /// `RouterOS` print command.
    LteApn,
    /// `RouterOS` print command.
    VlanInterface,
    /// `RouterOS` print command.
    WireGuardInterface,
    /// `RouterOS` print command.
    WireGuardPeer,
    /// `RouterOS` print command.
    WirelessSecurityProfile,
    /// `RouterOS` print command.
    WirelessRegistration,
    /// `RouterOS` print command.
    WifiRegistration,
}

impl Interface {
    /// All command variants in generated order.
    pub const ALL: &[Self] = &[
        Self::BridgePortController,
        Self::BridgePortExtender,
        Self::WirelessAccessList,
        Self::WirelessConnectList,
        Self::WirelessChannel,
        Self::WirelessAlign,
        Self::WirelessCap,
        Self::WirelessSniffer,
        Self::WirelessSnooper,
        Self::L2tpClientInterface,
        Self::L2tpEtherInterface,
        Self::PptpClientInterface,
        Self::SstpClientInterface,
        Self::OvpnClientInterface,
        Self::MeshInterface,
        Self::MeshPort,
        Self::VplsInterface,
        Self::LegacyBgpVpls,
        Self::LegacyCiscoBgpVpls,
        Self::Dot1xServer,
        Self::Dot1xClient,
        Self::PppoeClientInterface,
        Self::SerialPppClientInterface,
        Self::SerialPppServerInterface,
        Self::WifiInterface,
        Self::PppoeServerInterface,
        Self::L2tpServerInterface,
        Self::PptpServerInterface,
        Self::SstpServerInterface,
        Self::OvpnServerInterface,
        Self::BondingInterface,
        Self::MacvlanInterface,
        Self::SixToFourInterface,
        Self::BridgeNat,
        Self::BridgeCaleaRule,
        Self::VrrpInterface,
        Self::InterfacePppoeServerServer,
        Self::InterfaceDetectInternetState,
        Self::InterfaceBridgeMsti,
        Self::BridgePortMstOverride,
        Self::InterfaceL2tpServerServer,
        Self::InterfaceLteSettings,
        Self::InterfaceOvpnServerServer,
        Self::InterfacePptpServerServer,
        Self::InterfaceSstpServerServer,
        Self::InterfaceWifiCap,
        Self::InterfaceWifiCapsman,
        Self::InterfaceWifiRadioSettings,
        Self::WifiChannelProfile,
        Self::WifiDatapathProfile,
        Self::WifiConfigurationProfile,
        Self::WifiAaaProfile,
        Self::WifiSteeringProfile,
        Self::WifiInterworkingProfile,
        Self::WifiSecurityProfile,
        Self::WifiMultiPassphrase,
        Self::WifiAccessListRule,
        Self::WifiProvisioningRule,
        Self::WifiNetworkProfile,
        Self::BridgeMdb,
        Self::MacsecProfile,
        Self::MacsecInterface,
        Self::VxlanInterface,
        Self::VxlanVtep,
        Self::EoipInterface,
        Self::IpipInterface,
        Self::GreInterface,
        Self::Gre6Interface,
        Self::Eoipv6Interface,
        Self::Ipipv6Interface,
        Self::Bridge,
        Self::BridgeFilter,
        Self::BridgeHost,
        Self::BridgePort,
        Self::BridgeSettings,
        Self::BridgeVlan,
        Self::DetectInternet,
        Self::EthernetInterface,
        Self::EthernetSwitch,
        Self::EthernetSwitchPort,
        Self::EthernetSwitchPortIsolation,
        Self::Interface,
        Self::InterfaceList,
        Self::InterfaceListMember,
        Self::LteApn,
        Self::VlanInterface,
        Self::WireGuardInterface,
        Self::WireGuardPeer,
        Self::WirelessSecurityProfile,
        Self::WirelessRegistration,
        Self::WifiRegistration,
    ];

    /// Return the `RouterOS` API command path.
    pub const fn as_path(self) -> &'static str {
        match self {
            Self::BridgePortController => "/interface/bridge/port-controller/print",
            Self::BridgePortExtender => "/interface/bridge/port-extender/print",
            Self::WirelessAccessList => "/interface/wireless/access-list/print",
            Self::WirelessConnectList => "/interface/wireless/connect-list/print",
            Self::WirelessChannel => "/interface/wireless/channels/print",
            Self::WirelessAlign => "/interface/wireless/align/print",
            Self::WirelessCap => "/interface/wireless/cap/print",
            Self::WirelessSniffer => "/interface/wireless/sniffer/print",
            Self::WirelessSnooper => "/interface/wireless/snooper/print",
            Self::L2tpClientInterface => "/interface/l2tp-client/print",
            Self::L2tpEtherInterface => "/interface/l2tp-ether/print",
            Self::PptpClientInterface => "/interface/pptp-client/print",
            Self::SstpClientInterface => "/interface/sstp-client/print",
            Self::OvpnClientInterface => "/interface/ovpn-client/print",
            Self::MeshInterface => "/interface/mesh/print",
            Self::MeshPort => "/interface/mesh/port/print",
            Self::VplsInterface => "/interface/vpls/print",
            Self::LegacyBgpVpls => "/interface/vpls/bgp-vpls/print",
            Self::LegacyCiscoBgpVpls => "/interface/vpls/cisco-bgp-vpls/print",
            Self::Dot1xServer => "/interface/dot1x/server/print",
            Self::Dot1xClient => "/interface/dot1x/client/print",
            Self::SerialPppClientInterface => "/interface/ppp-client/print",
            Self::SerialPppServerInterface => "/interface/ppp-server/print",
            Self::WifiInterface => "/interface/wifi/print",
            Self::PppoeClientInterface => "/interface/pppoe-client/print",
            Self::PppoeServerInterface => "/interface/pppoe-server/print",
            Self::L2tpServerInterface => "/interface/l2tp-server/print",
            Self::PptpServerInterface => "/interface/pptp-server/print",
            Self::SstpServerInterface => "/interface/sstp-server/print",
            Self::OvpnServerInterface => "/interface/ovpn-server/print",

            Self::BondingInterface => "/interface/bonding/print",
            Self::MacvlanInterface => "/interface/macvlan/print",
            Self::SixToFourInterface => "/interface/6to4/print",
            Self::BridgeNat => "/interface/bridge/nat/print",
            Self::BridgeCaleaRule => "/interface/bridge/calea/print",
            Self::VrrpInterface => "/interface/vrrp/print",
            Self::InterfacePppoeServerServer => "/interface/pppoe-server/server/print",
            Self::InterfaceDetectInternetState => "/interface/detect-internet/state/print",
            Self::InterfaceBridgeMsti => "/interface/bridge/msti/print",
            Self::BridgePortMstOverride => "/interface/bridge/port/mst-override/print",
            Self::InterfaceL2tpServerServer => "/interface/l2tp-server/server/print",
            Self::InterfaceLteSettings => "/interface/lte/settings/print",
            Self::InterfaceOvpnServerServer => "/interface/ovpn-server/server/print",
            Self::InterfacePptpServerServer => "/interface/pptp-server/server/print",
            Self::InterfaceSstpServerServer => "/interface/sstp-server/server/print",
            Self::InterfaceWifiCap => "/interface/wifi/cap/print",
            Self::InterfaceWifiCapsman => "/interface/wifi/capsman/print",
            Self::InterfaceWifiRadioSettings => "/interface/wifi/radio/settings/print",
            Self::WifiChannelProfile => "/interface/wifi/channel/print",
            Self::WifiDatapathProfile => "/interface/wifi/datapath/print",
            Self::WifiConfigurationProfile => "/interface/wifi/configuration/print",
            Self::WifiAaaProfile => "/interface/wifi/aaa/print",
            Self::WifiSteeringProfile => "/interface/wifi/steering/print",
            Self::WifiInterworkingProfile => "/interface/wifi/interworking/print",
            Self::WifiSecurityProfile => "/interface/wifi/security/print",
            Self::WifiMultiPassphrase => "/interface/wifi/security/multi-passphrase/print",
            Self::WifiAccessListRule => "/interface/wifi/access-list/print",
            Self::WifiProvisioningRule => "/interface/wifi/provisioning/print",
            Self::WifiNetworkProfile => "/interface/wifi/network/print",
            Self::BridgeMdb => "/interface/bridge/mdb/print",
            Self::MacsecProfile => "/interface/macsec/profile/print",
            Self::MacsecInterface => "/interface/macsec/print",
            Self::VxlanInterface => "/interface/vxlan/print",
            Self::VxlanVtep => "/interface/vxlan/vteps/print",
            Self::EoipInterface => "/interface/eoip/print",
            Self::IpipInterface => "/interface/ipip/print",
            Self::GreInterface => "/interface/gre/print",
            Self::Gre6Interface => "/interface/gre6/print",
            Self::Eoipv6Interface => "/interface/eoipv6/print",
            Self::Ipipv6Interface => "/interface/ipipv6/print",
            Self::Bridge => INTERFACE_BRIDGE_PRINT,
            Self::BridgeFilter => INTERFACE_BRIDGE_FILTER_PRINT,
            Self::BridgeHost => INTERFACE_BRIDGE_HOST_PRINT,
            Self::BridgePort => INTERFACE_BRIDGE_PORT_PRINT,
            Self::BridgeSettings => INTERFACE_BRIDGE_SETTINGS_PRINT,
            Self::BridgeVlan => INTERFACE_BRIDGE_VLAN_PRINT,
            Self::DetectInternet => INTERFACE_DETECT_INTERNET_PRINT,
            Self::EthernetInterface => INTERFACE_ETHERNET_INTERFACE_PRINT,
            Self::EthernetSwitch => INTERFACE_ETHERNET_SWITCH_PRINT,
            Self::EthernetSwitchPort => INTERFACE_ETHERNET_SWITCH_PORT_PRINT,
            Self::EthernetSwitchPortIsolation => INTERFACE_ETHERNET_SWITCH_PORT_ISOLATION_PRINT,
            Self::Interface => INTERFACE_INTERFACE_PRINT,
            Self::InterfaceList => INTERFACE_INTERFACE_LIST_PRINT,
            Self::InterfaceListMember => INTERFACE_INTERFACE_LIST_MEMBER_PRINT,
            Self::LteApn => INTERFACE_LTE_APN_PRINT,
            Self::VlanInterface => INTERFACE_VLAN_INTERFACE_PRINT,
            Self::WireGuardInterface => INTERFACE_WIRE_GUARD_INTERFACE_PRINT,
            Self::WireGuardPeer => INTERFACE_WIRE_GUARD_PEER_PRINT,
            Self::WirelessSecurityProfile => INTERFACE_WIRELESS_SECURITY_PROFILE_PRINT,
            Self::WirelessRegistration => INTERFACE_WIRELESS_REGISTRATION_PRINT,
            Self::WifiRegistration => INTERFACE_WIFI_REGISTRATION_PRINT,
        }
    }
}

mikrotik_common::impl_command_display!(Interface);
