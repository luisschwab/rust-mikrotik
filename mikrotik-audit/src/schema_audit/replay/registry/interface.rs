// SPDX-License-Identifier: MIT OR Apache-2.0

//! Concrete interface response models for offline native replay.

use mikrotik_types::api::interface::BondingInterface;
use mikrotik_types::api::interface::BondingSlaveMonitor;
use mikrotik_types::api::interface::Bridge;
use mikrotik_types::api::interface::BridgeCaleaRule;
use mikrotik_types::api::interface::BridgeFilter;
use mikrotik_types::api::interface::BridgeHost;
use mikrotik_types::api::interface::BridgeMdb;
use mikrotik_types::api::interface::BridgeNat;
use mikrotik_types::api::interface::BridgePort;
use mikrotik_types::api::interface::BridgePortController;
use mikrotik_types::api::interface::BridgePortExtender;
use mikrotik_types::api::interface::BridgePortMstOverride;
use mikrotik_types::api::interface::BridgeSettings;
use mikrotik_types::api::interface::BridgeVlan;
use mikrotik_types::api::interface::DetectInternet;
use mikrotik_types::api::interface::Dot1xClient;
use mikrotik_types::api::interface::Dot1xServer;
use mikrotik_types::api::interface::EoipInterface;
use mikrotik_types::api::interface::EthernetInterface;
use mikrotik_types::api::interface::EthernetSwitch;
use mikrotik_types::api::interface::EthernetSwitchPort;
use mikrotik_types::api::interface::EthernetSwitchPortIsolation;
use mikrotik_types::api::interface::Interface;
use mikrotik_types::api::interface::InterfaceBridgeMsti;
use mikrotik_types::api::interface::InterfaceDetectInternetState;
use mikrotik_types::api::interface::InterfaceL2tpServerServer;
use mikrotik_types::api::interface::InterfaceList;
use mikrotik_types::api::interface::InterfaceListMember;
use mikrotik_types::api::interface::InterfaceLteSettings;
use mikrotik_types::api::interface::InterfaceOvpnServerServer;
use mikrotik_types::api::interface::InterfacePppoeServerServer;
use mikrotik_types::api::interface::InterfacePptpServerServer;
use mikrotik_types::api::interface::InterfaceSstpServerServer;
use mikrotik_types::api::interface::InterfaceWifiCap;
use mikrotik_types::api::interface::InterfaceWifiCapsman;
use mikrotik_types::api::interface::InterfaceWifiRadioSettings;
use mikrotik_types::api::interface::IpTunnel;
use mikrotik_types::api::interface::L2tpClientInterface;
use mikrotik_types::api::interface::L2tpEtherInterface;
use mikrotik_types::api::interface::LegacyBgpVpls;
use mikrotik_types::api::interface::LegacyCiscoBgpVpls;
use mikrotik_types::api::interface::LteApn;
use mikrotik_types::api::interface::MacsecInterface;
use mikrotik_types::api::interface::MacsecProfile;
use mikrotik_types::api::interface::MacvlanInterface;
use mikrotik_types::api::interface::MeshInterface;
use mikrotik_types::api::interface::MeshPort;
use mikrotik_types::api::interface::OvpnClientInterface;
use mikrotik_types::api::interface::PppIpServerInterface;
use mikrotik_types::api::interface::PppoeClientInterface;
use mikrotik_types::api::interface::PppoeScanResult;
use mikrotik_types::api::interface::PppoeServerInterface;
use mikrotik_types::api::interface::PptpClientInterface;
use mikrotik_types::api::interface::SerialPppClientInterface;
use mikrotik_types::api::interface::SerialPppServerInterface;
use mikrotik_types::api::interface::SixToFourInterface;
use mikrotik_types::api::interface::SstpClientInterface;
use mikrotik_types::api::interface::VlanInterface;
use mikrotik_types::api::interface::VplsInterface;
use mikrotik_types::api::interface::VrrpInterface;
use mikrotik_types::api::interface::VxlanInterface;
use mikrotik_types::api::interface::VxlanVtep;
use mikrotik_types::api::interface::WifiAaaProfile;
use mikrotik_types::api::interface::WifiAccessListRule;
use mikrotik_types::api::interface::WifiChannelProfile;
use mikrotik_types::api::interface::WifiConfigurationProfile;
use mikrotik_types::api::interface::WifiDatapathProfile;
use mikrotik_types::api::interface::WifiInterface;
use mikrotik_types::api::interface::WifiInterworkingProfile;
use mikrotik_types::api::interface::WifiMultiPassphrase;
use mikrotik_types::api::interface::WifiNetworkProfile;
use mikrotik_types::api::interface::WifiProvisioningRule;
use mikrotik_types::api::interface::WifiRegistration;
use mikrotik_types::api::interface::WifiSecurityProfile;
use mikrotik_types::api::interface::WifiSteeringProfile;
use mikrotik_types::api::interface::WireGuardInterface;
use mikrotik_types::api::interface::WireGuardPeer;
use mikrotik_types::api::interface::WirelessAccessList;
use mikrotik_types::api::interface::WirelessAlign;
use mikrotik_types::api::interface::WirelessCap;
use mikrotik_types::api::interface::WirelessChannel;
use mikrotik_types::api::interface::WirelessConnectList;
use mikrotik_types::api::interface::WirelessRegistration;
use mikrotik_types::api::interface::WirelessSecurityProfile;
use mikrotik_types::api::interface::WirelessSniffer;
use mikrotik_types::api::interface::WirelessSnooper;

use super::Entry;
use super::entry;

/// Return the concrete endpoint/model decoder registrations for this section.
pub(super) fn entries() -> Vec<Entry> {
    vec![
        entry::<PppoeScanResult>("/interface/pppoe-client/scan", "interface.pppoe-scan-result"),
        entry::<LegacyBgpVpls>("/interface/vpls/bgp-vpls/print", "interface.legacy-bgp-vpls"),
        entry::<LegacyCiscoBgpVpls>(
            "/interface/vpls/cisco-bgp-vpls/print",
            "interface.legacy-cisco-bgp-vpls",
        ),
        entry::<InterfaceBridgeMsti>("/interface/bridge/msti/print", "interface.interface-bridge-msti"),
        entry::<InterfaceL2tpServerServer>(
            "/interface/l2tp-server/server/print",
            "interface.interface-l2tp-server-server",
        ),
        entry::<InterfaceLteSettings>("/interface/lte/settings/print", "interface.interface-lte-settings"),
        entry::<InterfaceOvpnServerServer>(
            "/interface/ovpn-server/server/print",
            "interface.interface-ovpn-server-server",
        ),
        entry::<InterfacePptpServerServer>(
            "/interface/pptp-server/server/print",
            "interface.interface-pptp-server-server",
        ),
        entry::<InterfaceSstpServerServer>(
            "/interface/sstp-server/server/print",
            "interface.interface-sstp-server-server",
        ),
        entry::<InterfaceWifiCap>("/interface/wifi/cap/print", "interface.interface-wifi-cap"),
        entry::<InterfaceWifiCapsman>("/interface/wifi/capsman/print", "interface.interface-wifi-capsman"),
        entry::<InterfaceWifiRadioSettings>(
            "/interface/wifi/radio/settings/print",
            "interface.interface-wifi-radio-settings",
        ),
        entry::<InterfaceDetectInternetState>(
            "/interface/detect-internet/state/print",
            "interface.interface-detect-internet-state",
        ),
        entry::<InterfacePppoeServerServer>(
            "/interface/pppoe-server/server/print",
            "interface.interface-pppoe-server-server",
        ),
        entry::<BridgeCaleaRule>("/interface/bridge/calea/print", "interface.bridge-calea-rule"),
        entry::<BondingSlaveMonitor>("/interface/bonding/monitor-slaves", "interface.bonding-slave-monitor"),
        entry::<BondingInterface>("/interface/bonding/print", "interface.bonding-interface"),
        entry::<MacvlanInterface>("/interface/macvlan/print", "interface.macvlan-interface"),
        entry::<SixToFourInterface>("/interface/6to4/print", "interface.six-to-four-interface"),
        entry::<BridgeNat>("/interface/bridge/nat/print", "interface.bridge-nat"),
        entry::<VrrpInterface>("/interface/vrrp/print", "interface.vrrp-interface"),
        entry::<Dot1xClient>("/interface/dot1x/client/print", "interface.dot1x-client"),
        entry::<Dot1xServer>("/interface/dot1x/server/print", "interface.dot1x-server"),
        entry::<L2tpEtherInterface>("/interface/l2tp-ether/print", "interface.l2tp-ether-interface"),
        entry::<BridgePortController>(
            "/interface/bridge/port-controller/print",
            "interface.bridge-port-controller",
        ),
        entry::<BridgePortExtender>(
            "/interface/bridge/port-extender/print",
            "interface.bridge-port-extender",
        ),
        entry::<WirelessAccessList>(
            "/interface/wireless/access-list/print",
            "interface.wireless-access-list",
        ),
        entry::<WirelessConnectList>(
            "/interface/wireless/connect-list/print",
            "interface.wireless-connect-list",
        ),
        entry::<WirelessChannel>("/interface/wireless/channels/print", "interface.wireless-channel"),
        entry::<WirelessAlign>("/interface/wireless/align/print", "interface.wireless-align"),
        entry::<WirelessCap>("/interface/wireless/cap/print", "interface.wireless-cap"),
        entry::<WirelessSniffer>("/interface/wireless/sniffer/print", "interface.wireless-sniffer"),
        entry::<WirelessSnooper>("/interface/wireless/snooper/print", "interface.wireless-snooper"),
        entry::<MacsecInterface>("/interface/macsec/print", "interface.macsec-interface"),
        entry::<MeshPort>("/interface/mesh/port/print", "interface.mesh-port"),
        entry::<BridgePortMstOverride>(
            "/interface/bridge/port/mst-override/print",
            "interface.bridge-port-mst-override",
        ),
        entry::<PppIpServerInterface>("/interface/l2tp-server/print", "interface.ppp-ip-server-interface"),
        entry::<PppIpServerInterface>("/interface/ovpn-server/print", "interface.ppp-ip-server-interface"),
        entry::<PppIpServerInterface>("/interface/pptp-server/print", "interface.ppp-ip-server-interface"),
        entry::<PppIpServerInterface>("/interface/sstp-server/print", "interface.ppp-ip-server-interface"),
        entry::<PppoeServerInterface>("/interface/pppoe-server/print", "interface.pppoe-server-interface"),
        entry::<SerialPppClientInterface>("/interface/ppp-client/print", "interface.serial-ppp-client-interface"),
        entry::<SerialPppServerInterface>("/interface/ppp-server/print", "interface.serial-ppp-server-interface"),
        entry::<MeshInterface>("/interface/mesh/print", "interface.mesh-interface"),
        entry::<PppoeClientInterface>("/interface/pppoe-client/print", "interface.pppoe-client-interface"),
        entry::<VplsInterface>("/interface/vpls/print", "interface.vpls-interface"),
        entry::<L2tpClientInterface>("/interface/l2tp-client/print", "interface.l2tp-client-interface"),
        entry::<PptpClientInterface>("/interface/pptp-client/print", "interface.pptp-client-interface"),
        entry::<SstpClientInterface>("/interface/sstp-client/print", "interface.sstp-client-interface"),
        entry::<OvpnClientInterface>("/interface/ovpn-client/print", "interface.ovpn-client-interface"),
        entry::<VxlanVtep>("/interface/vxlan/vteps/print", "interface.vxlan-vtep"),
        entry::<WifiInterface>("/interface/wifi/print", "interface.wifi-interface"),
        entry::<WifiMultiPassphrase>(
            "/interface/wifi/security/multi-passphrase/print",
            "interface.wifi-multi-passphrase",
        ),
        entry::<WifiChannelProfile>("/interface/wifi/channel/print", "interface.wifi-channel-profile"),
        entry::<WifiDatapathProfile>("/interface/wifi/datapath/print", "interface.wifi-datapath-profile"),
        entry::<WifiConfigurationProfile>(
            "/interface/wifi/configuration/print",
            "interface.wifi-configuration-profile",
        ),
        entry::<WifiAaaProfile>("/interface/wifi/aaa/print", "interface.wifi-aaa-profile"),
        entry::<WifiSteeringProfile>("/interface/wifi/steering/print", "interface.wifi-steering-profile"),
        entry::<WifiInterworkingProfile>(
            "/interface/wifi/interworking/print",
            "interface.wifi-interworking-profile",
        ),
        entry::<WifiSecurityProfile>("/interface/wifi/security/print", "interface.wifi-security-profile"),
        entry::<WifiAccessListRule>("/interface/wifi/access-list/print", "interface.wifi-access-list-rule"),
        entry::<WifiProvisioningRule>("/interface/wifi/provisioning/print", "interface.wifi-provisioning-rule"),
        entry::<WifiNetworkProfile>("/interface/wifi/network/print", "interface.wifi-network-profile"),
        entry::<BridgeMdb>("/interface/bridge/mdb/print", "interface.bridge-mdb"),
        entry::<MacsecProfile>("/interface/macsec/profile/print", "interface.macsec-profile"),
        entry::<Interface>("/interface/print", "interface.interface"),
        entry::<WirelessRegistration>(
            "/interface/wireless/registration-table/print",
            "interface.wireless-registration",
        ),
        entry::<WifiRegistration>(
            "/interface/wifi/registration-table/print",
            "interface.wifi-registration",
        ),
        entry::<BridgeFilter>("/interface/bridge/filter/print", "interface.bridge-filter"),
        entry::<BridgeHost>("/interface/bridge/host/print", "interface.bridge-host"),
        entry::<BridgePort>("/interface/bridge/port/print", "interface.bridge-port"),
        entry::<Bridge>("/interface/bridge/print", "interface.bridge"),
        entry::<BridgeVlan>("/interface/bridge/vlan/print", "interface.bridge-vlan"),
        entry::<InterfaceList>("/interface/list/print", "interface.interface-list"),
        entry::<InterfaceListMember>("/interface/list/member/print", "interface.interface-list-member"),
        entry::<VlanInterface>("/interface/vlan/print", "interface.vlan-interface"),
        entry::<WireGuardInterface>("/interface/wireguard/print", "interface.wire-guard-interface"),
        entry::<WireGuardPeer>("/interface/wireguard/peers/print", "interface.wire-guard-peer"),
        entry::<BridgeSettings>("/interface/bridge/settings/print", "interface.bridge-settings"),
        entry::<DetectInternet>("/interface/detect-internet/print", "interface.detect-internet"),
        entry::<EthernetInterface>("/interface/ethernet/print", "interface.ethernet-interface"),
        entry::<EthernetSwitch>("/interface/ethernet/switch/print", "interface.ethernet-switch"),
        entry::<EthernetSwitchPort>(
            "/interface/ethernet/switch/port/print",
            "interface.ethernet-switch-port",
        ),
        entry::<EthernetSwitchPortIsolation>(
            "/interface/ethernet/switch/port-isolation/print",
            "interface.ethernet-switch-port-isolation",
        ),
        entry::<LteApn>("/interface/lte/apn/print", "interface.lte-apn"),
        entry::<WirelessSecurityProfile>(
            "/interface/wireless/security-profiles/print",
            "interface.wireless-security-profile",
        ),
        entry::<IpTunnel>("/interface/gre/print", "interface.ip-tunnel"),
        entry::<IpTunnel>("/interface/ipip/print", "interface.ip-tunnel"),
        entry::<IpTunnel>("/interface/gre6/print", "interface.ip-tunnel"),
        entry::<IpTunnel>("/interface/ipipv6/print", "interface.ip-tunnel"),
        entry::<EoipInterface>("/interface/eoip/print", "interface.eoip-interface"),
        entry::<EoipInterface>("/interface/eoipv6/print", "interface.eoip-interface"),
        entry::<VxlanInterface>("/interface/vxlan/print", "interface.vxlan-interface"),
    ]
}

#[cfg(test)]
mod tests {
    use core::any::type_name;

    use super::*;

    #[test]
    fn ip_transport_servers_are_distinct_from_ethernet_sessions() {
        for protocol in ["l2tp", "ovpn", "pptp", "sstp"] {
            let command = format!("/interface/{protocol}-server/print");
            assert!(super::super::known(&command, type_name::<PppIpServerInterface>()));
            assert!(!super::super::known(&command, type_name::<PppoeServerInterface>()));
        }
        assert!(!super::super::known(
            "/interface/pppoe-server/print",
            type_name::<PppIpServerInterface>()
        ));
    }
}
