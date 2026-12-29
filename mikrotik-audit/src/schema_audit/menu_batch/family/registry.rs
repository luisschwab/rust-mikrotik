// SPDX-License-Identifier: MIT OR Apache-2.0

//! The variant order defines sorting. The explicit slot preserves historical execution order.

use core::str::FromStr;

use serde::Deserialize;
use serde::Serialize;

/// Declare each CLI spelling and wire path together with its typed variant.
macro_rules! families {
    ($( $(#[$doc:meta])* $variant:ident, $slot:literal, $alias:literal, $path:literal; )+) => {
        /// Independent software menus supported by the reusable operation runner.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(rename_all = "kebab-case")]
        pub enum MenuFamily {
            $($(#[$doc])* $variant,)+
        }
        impl MenuFamily {
            /// Registered contracts in the original batch execution order.
            pub const ALL: [Self; [$(Self::$variant),+].len()] = {
                let mut entries = [$(Self::$variant),+];
                $(entries[$slot] = Self::$variant;)+
                entries
            };

            /// Absolute `RouterOS` menu path.
            #[must_use]
            pub const fn menu(self) -> &'static str {
                match self {$(Self::$variant => $path,)+}
            }

            /// Explicit CLI spelling for the family.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {$(Self::$variant => $alias,)+}
            }
        }
        impl FromStr for MenuFamily {
            type Err = &'static str;
            fn from_str(value: &str) -> Result<Self, Self::Err> {
                match value { $($alias => Ok(Self::$variant),)+ _ => Err("unknown menu family") }
            }
        }
    };
}

families! {
    /// Optional prefix-limit clearing on disabled legacy BGP peers.
    LegacyBgpPeerClearing, 0, "legacy-bgp-peer-clearing", "/routing/bgp/peer";
    /// Route-target clearing on disabled legacy VRFs.
    LegacyRouteVrfClearing, 1, "legacy-route-vrf-clearing", "/ip/route/vrf";
    /// Route-target clearing on disabled legacy BGP VPLS profiles.
    LegacyBgpVplsClearing, 2, "legacy-bgp-vpls-clearing", "/interface/vpls/bgp-vpls";
    /// Route-target clearing on disabled legacy Cisco BGP VPLS profiles.
    LegacyCiscoBgpVplsClearing, 3, "legacy-cisco-bgp-vpls-clearing", "/interface/vpls/cisco-bgp-vpls";
    /// Prefix clearing on disabled rules in unbound legacy filter chains.
    LegacyRoutingFilterClearing, 4, "legacy-routing-filter-clearing", "/routing/filter";
    /// Prefix-length clearing on disabled unbound legacy prefix lists.
    LegacyPrefixListClearing, 5, "legacy-prefix-list-clearing", "/routing/prefix-lists";
    /// External-address clearing on disabled `UPnP` rows on isolated interfaces.
    UpnpInterfaceClearing, 6, "upnp-interface-clearing", "/ip/upnp/interfaces";
    /// VLAN clearing on disabled legacy `CAPsMAN` access rules without radios.
    CapsManAccessListClearing, 7, "caps-man-access-list-clearing", "/caps-man/access-list";
    /// Disabled virtual `CAPsMAN` interfaces with synthetic radio identities.
    CapsManInterfaceClearing, 8, "caps-man-interface-clearing", "/caps-man/interface";
    /// Independent disabled static bridge hosts with documentation VLAN identities.
    BridgeHostClearing, 9, "bridge-host-clearing", "/interface/bridge/host";
    /// `DHCPv6` prefix association identity clearing on isolated disabled clients.
    Ipv6DhcpClientClearing, 10, "ipv6-dhcp-client-clearing", "/ipv6/dhcp-client";
    /// Beacon interval clearing on unattached software Wi-Fi network profiles.
    WifiNetworkClearing, 11, "wifi-network-clearing", "/interface/wifi/network";
    /// Optional-field clearing on disabled Wi-Fi access rules without radio hardware.
    WifiAccessListClearing, 12, "wifi-access-list-clearing", "/interface/wifi/access-list";
    /// Optional-field clearing on disabled Wi-Fi provisioning rules.
    WifiProvisioningClearing, 13, "wifi-provisioning-clearing", "/interface/wifi/provisioning";
    /// Optional VLAN clearing on disabled Wi-Fi multi-passphrase rows.
    WifiMultiPassphraseClearing, 14, "wifi-multi-passphrase-clearing", "/interface/wifi/security/multi-passphrase";
    /// Clearing and disabled transitions on owned IPv6 documentation routes.
    Ipv6RouteControls, 15, "ipv6-route-controls", "/ipv6/route";
    /// Clearing optional fields on disabled BGP connections to documentation addresses.
    BgpConnectionClearing, 16, "bgp-connection-clearing", "/routing/bgp/connection";
    /// Clearing optional fields on disabled, unreferenced BGP instances.
    BgpInstanceClearing, 17, "bgp-instance-clearing", "/routing/bgp/instance";
    /// Clearing optional fields on disabled, unreferenced BGP templates.
    BgpTemplateClearing, 18, "bgp-template-clearing", "/routing/bgp/template";
    /// Ordering of disabled BFD rules on isolated virtual ports.
    BfdConfigurationOrdering, 19, "bfd-configuration-ordering", "/routing/bfd/configuration";
    /// Ordering of inactive, owned `IPsec` policy templates.
    IpsecPolicyOrdering, 20, "ipsec-policy-ordering", "/ip/ipsec/policy";
    /// Disabled DHCP clients on owned virtual ports.
    DhcpClient, 21, "dhcp-client", "/ip/dhcp-client";
    /// Hotspot user profiles without active hotspot sessions.
    HotspotUserProfile, 22, "hotspot-user-profile", "/ip/hotspot/user/profile";
    /// Disabled bonds using separate isolated Ethernet members.
    Bonding, 23, "bonding", "/interface/bonding";
    /// Disabled IPv6-over-IPv4 tunnels to documentation addresses.
    SixToFour, 24, "six-to-four", "/interface/6to4";
    /// Disabled static VPLS pseudowires without remote peers.
    Vpls, 25, "vpls", "/interface/vpls";
    /// Bridge ports on isolated Ethernet interfaces under one private bridge.
    BridgePort, 26, "bridge-port", "/interface/bridge/port";
    /// Unconnected bridge interfaces.
    Bridge, 86, "bridge", "/interface/bridge";
    /// Interface lists without members.
    InterfaceList, 87, "interface-list", "/interface/list";
    /// Unallocated IPv4 pools.
    IpPool, 88, "ip-pool", "/ip/pool";
    /// Firewall address-list entries in a private list.
    AddressList, 89, "address-list", "/ip/firewall/address-list";
    /// Filter rules in a private, unreferenced chain.
    Filter, 90, "filter", "/ip/firewall/filter";
    /// Mangle rules in a private, unreferenced chain.
    Mangle, 91, "mangle", "/ip/firewall/mangle";
    /// NAT rules in a private, unreferenced chain.
    Nat, 92, "nat", "/ip/firewall/nat";
    /// Raw rules in a private, unreferenced chain.
    Raw, 93, "raw", "/ip/firewall/raw";
    /// Reserved `.invalid` DNS names.
    Dns, 94, "dns", "/ip/dns/static";
    /// Queues targeting a documentation address.
    Queue, 95, "queue", "/queue/simple";
    /// Disabled web-proxy cache policy rules for reserved hostnames.
    ProxyCache, 96, "proxy-cache", "/ip/proxy/cache";
    /// VLAN interfaces on reserved tag IDs.
    Vlan, 97, "vlan", "/interface/vlan";
    /// GRE tunnels to documentation addresses.
    Gre, 98, "gre", "/interface/gre";
    /// IP-in-IP tunnels to documentation addresses.
    IpIp, 99, "ipip", "/interface/ipip";
    /// Ethernet tunnels with private tunnel IDs.
    EoIp, 100, "eoip", "/interface/eoip";
    /// VXLAN interfaces without remote VTEPs.
    Vxlan, 101, "vxlan", "/interface/vxlan";
    /// `WireGuard` interfaces without peers.
    WireGuard, 102, "wireguard", "/interface/wireguard";
    /// MACVLAN interfaces without addresses.
    Macvlan, 103, "macvlan", "/interface/macvlan";
    /// Mesh interfaces without ports.
    Mesh, 104, "mesh", "/interface/mesh";
    /// Routing gateway checks without active routes.
    RoutingSettings, 105, "routing-settings", "/routing/settings";
    /// Password policy on a disposable guest.
    UserSettings, 106, "user-settings", "/user/settings";
    /// Clock zone detection on a disposable guest.
    ClockSettings, 107, "clock-settings", "/system/clock";
    /// Manual time-zone offset on an otherwise unmodified guest.
    ManualClockSettings, 108, "manual-clock-settings", "/system/clock/manual";
    /// Package channel selection without checking or installing updates.
    PackageUpdateSettings, 109, "package-update-settings", "/system/package/update";
    /// Disabled QKD configuration and checked service-state rejections.
    QkdSettings, 110, "qkd-settings", "/ip/ipsec/key/qkd";
    /// Sniffer memory behavior without starting a capture.
    SnifferSettings, 111, "sniffer-settings", "/tool/sniffer";
    /// Cloud address selection without a cloud transaction.
    CloudAdvancedSettings, 112, "cloud-advanced-settings", "/ip/cloud/advanced";
    /// Neighbor discovery routing preferences.
    NdSettings, 113, "nd-settings", "/ipv6/nd/settings";
    /// Unbound IPv6 prefix advertisement defaults.
    NdPrefixDefaults, 114, "nd-prefix-defaults", "/ipv6/nd/prefix/default";
    /// Webserver graph access settings on an isolated guest.
    WebserverSettings, 115, "webserver-settings", "/ip/service/webserver";
    /// DNS resolver settings.
    DnsSettings, 116, "dns-settings", "/ip/dns";
    /// SOCKS listener settings on an isolated guest.
    SocksSettings, 117, "socks-settings", "/ip/socks";
    /// NAT-PMP settings without registered interfaces.
    NatPmpSettings, 118, "nat-pmp-settings", "/ip/nat-pmp";
    /// TFTP block limits without transfer rules.
    TftpSettings, 119, "tftp-settings", "/ip/tftp/settings";
    /// SNMP contact text without enabling an agent or sending traps.
    SnmpSettings, 120, "snmp-settings", "/snmp";
    /// RADIUS incoming port without an authorized RADIUS peer.
    RadiusIncomingSettings, 121, "radius-incoming-settings", "/radius/incoming";
    /// Local graph page refresh interval without graph targets.
    GraphingSettings, 122, "graphing-settings", "/tool/graphing";
    /// Email sender text without connecting to a mail server.
    EmailSettings, 123, "email-settings", "/tool/e-mail";
    /// IPFIX fields without an export target.
    IpfixSettings, 124, "ipfix-settings", "/ip/traffic-flow/ipfix";
    /// DHCP server accounting without a server or RADIUS peer.
    DhcpServerConfig, 125, "dhcp-server-config", "/ip/dhcp-server/config";
    /// Unbound LTE configuration without a modem.
    LteSettings, 126, "lte-settings", "/interface/lte/settings";
    /// Interface classification with detection left disabled.
    DetectInternetSettings, 127, "detect-internet-settings", "/interface/detect-internet";
    /// Unbound Wi-Fi CAP settings without radios.
    WifiCapSettings, 128, "wifi-cap-settings", "/interface/wifi/cap";
    /// Wi-Fi `CAPsMAN` settings without radios or CAP peers.
    WifiCapsmanSettings, 129, "wifi-capsman-settings", "/interface/wifi/capsman";
    /// Web-proxy settings.
    ProxySettings, 130, "proxy-settings", "/ip/proxy";
    /// IPv4 settings.
    IpSettings, 131, "ip-settings", "/ip/settings";
    /// SSH configuration through the binary API.
    SshSettings, 132, "ssh-settings", "/ip/ssh";
    /// Traffic-flow settings without export targets.
    TrafficFlowSettings, 133, "traffic-flow-settings", "/ip/traffic-flow";
    /// SMB settings.
    SmbSettings, 134, "smb-settings", "/ip/smb";
    /// `UPnP` settings without registered interfaces.
    UpnpSettings, 135, "upnp-settings", "/ip/upnp";
    /// System identity.
    IdentitySettings, 136, "identity-settings", "/system/identity";
    /// Login note display settings.
    NoteSettings, 137, "note-settings", "/system/note";
    /// NTP client settings.
    NtpClientSettings, 138, "ntp-client-settings", "/system/ntp/client";
    /// NTP server settings.
    NtpServerSettings, 139, "ntp-server-settings", "/system/ntp/server";
    /// Bandwidth server settings.
    BandwidthSettings, 140, "bandwidth-settings", "/tool/bandwidth-server";
    /// Global bridge forwarding settings.
    BridgeSettings, 141, "bridge-settings", "/interface/bridge/settings";
    /// IPv6 forwarding settings.
    Ipv6Settings, 142, "ipv6-settings", "/ipv6/settings";
    /// `IPsec` accounting settings without active peers.
    IpsecSettings, 143, "ipsec-settings", "/ip/ipsec/settings";
    /// Neighbor discovery interface selection.
    NeighborSettings, 144, "neighbor-settings", "/ip/neighbor/discovery-settings";
    /// MAC server interface selection.
    MacServerSettings, 145, "mac-server-settings", "/tool/mac-server";
    /// MAC `WinBox` interface selection.
    MacWinboxSettings, 146, "mac-winbox-settings", "/tool/mac-server/mac-winbox";
    /// MAC ping responder settings.
    MacPingSettings, 147, "mac-ping-settings", "/tool/mac-server/ping";
    /// `RoMON` settings without registered peers.
    RomonSettings, 148, "romon-settings", "/tool/romon";
    /// Automatic support output settings.
    WatchdogSettings, 149, "watchdog-settings", "/system/watchdog";
    /// Console name sanitization settings.
    ConsoleSettings, 150, "console-settings", "/console/settings";
    /// Disk sharing settings without attached media.
    DiskSettings, 151, "disk-settings", "/disk/settings";
    /// IPv6 filter rules in a private chain.
    Ipv6Filter, 152, "ipv6-filter", "/ipv6/firewall/filter";
    /// IPv6 mangle rules in a private chain.
    Ipv6Mangle, 153, "ipv6-mangle", "/ipv6/firewall/mangle";
    /// IPv6 raw rules in a private chain.
    Ipv6Raw, 154, "ipv6-raw", "/ipv6/firewall/raw";
    /// IPv6 addresses in a private firewall list.
    Ipv6AddressList, 155, "ipv6-address-list", "/ipv6/firewall/address-list";
    /// Static `PPPoE` bindings without connected clients.
    PppoeServer, 156, "pppoe-server", "/interface/pppoe-server";
    /// Owned Ethernet PPP clients without a matching access concentrator.
    PppoeClient, 157, "pppoe-client", "/interface/pppoe-client";
    /// L2TP clients targeting a documentation address.
    L2tpClient, 158, "l2tp-client", "/interface/l2tp-client";
    /// PPTP clients targeting a documentation address.
    PptpClient, 159, "pptp-client", "/interface/pptp-client";
    /// SSTP clients targeting a documentation address.
    SstpClient, 160, "sstp-client", "/interface/sstp-client";
    /// `OpenVPN` clients targeting a documentation address.
    OvpnClient, 161, "ovpn-client", "/interface/ovpn-client";
    /// Disposable singleton configuration for `/interface/l2tp-server/server`.
    L2tpServerSettings, 162, "l2tp-server-settings", "/interface/l2tp-server/server";
    /// Disposable singleton configuration for `/interface/pptp-server/server`.
    PptpServerSettings, 163, "pptp-server-settings", "/interface/pptp-server/server";
    /// Disposable singleton configuration for `/interface/sstp-server/server`.
    SstpServerSettings, 164, "sstp-server-settings", "/interface/sstp-server/server";
    /// Disposable singleton configuration for `/ppp/aaa`.
    PppAaaSettings, 165, "ppp-aaa-settings", "/ppp/aaa";
    /// Disposable singleton configuration for `/user/aaa`.
    UserAaaSettings, 166, "user-aaa-settings", "/user/aaa";
    /// Disposable singleton configuration for `/certificate/settings`.
    CertificateSettings, 167, "certificate-settings", "/certificate/settings";
    /// Disposable singleton configuration for `/mpls/settings`.
    MplsSettings, 168, "mpls-settings", "/mpls/settings";
    /// Owned configuration rows for `/ppp/secret`.
    PppSecret, 169, "ppp-secret", "/ppp/secret";
    /// Owned configuration rows for `/ppp/profile`.
    PppProfile, 170, "ppp-profile", "/ppp/profile";
    /// Owned configuration rows for `/ip/firewall/layer7-protocol`.
    Layer7, 171, "layer7", "/ip/firewall/layer7-protocol";
    /// Owned configuration rows for `/system/scheduler`.
    Scheduler, 172, "scheduler", "/system/scheduler";
    /// Static server bindings for `l2tp-server` without active peers.
    L2tpServer, 173, "l2tp-server", "/interface/l2tp-server";
    /// Static server bindings for `pptp-server` without active peers.
    PptpServer, 174, "pptp-server", "/interface/pptp-server";
    /// Static server bindings for `sstp-server` without active peers.
    SstpServer, 175, "sstp-server", "/interface/sstp-server";
    /// Static server bindings for `ovpn-server` without active peers.
    OvpnServer, 176, "ovpn-server", "/interface/ovpn-server";
    /// Unbound software profile for `/interface/wifi/channel`.
    WifiChannel, 177, "wifi-channel", "/interface/wifi/channel";
    /// Legacy wireless station policy without attached radios.
    WirelessAccessList, 178, "wireless-access-list", "/interface/wireless/access-list";
    /// Legacy connection policy with an unassigned radio interface.
    WirelessConnectList, 179, "wireless-connect-list", "/interface/wireless/connect-list";
    /// Legacy channel definitions without attached radios.
    WirelessChannel, 180, "wireless-channel", "/interface/wireless/channels";
    /// Owned stored RSA keys generated without relying on a returned row ID.
    IpsecRsaKey, 181, "ipsec-rsa-key", "/ip/ipsec/key/rsa";
    /// Legacy stored RSA keys directly below the v6 `IPsec` key menu.
    LegacyIpsecRsaKey, 182, "legacy-ipsec-rsa-key", "/ip/ipsec/key";
    /// Owned preshared keys associated with disabled IKE2 peers.
    IpsecPskKey, 183, "ipsec-psk-key", "/ip/ipsec/key/psk";
    /// Owned software HKDF key material providers.
    KeymatProvider, 184, "keymat-provider", "/system/keymat-provider";
    /// Unbound software profile for `/interface/wifi/datapath`.
    WifiDatapath, 185, "wifi-datapath", "/interface/wifi/datapath";
    /// Unbound software profile for `/interface/wifi/configuration`.
    WifiConfiguration, 186, "wifi-configuration", "/interface/wifi/configuration";
    /// Unbound software profile for `/interface/wifi/security`.
    WifiSecurity, 187, "wifi-security", "/interface/wifi/security";
    /// Unbound software profile for `/interface/wifi/aaa`.
    WifiAaa, 188, "wifi-aaa", "/interface/wifi/aaa";
    /// Unbound software profile for `/interface/wifi/steering`.
    WifiSteering, 189, "wifi-steering", "/interface/wifi/steering";
    /// Unbound software profile for `/interface/wifi/interworking`.
    WifiInterworking, 190, "wifi-interworking", "/interface/wifi/interworking";
    /// Unbound software profile for `/caps-man/channel`.
    CapsManChannel, 191, "caps-man-channel", "/caps-man/channel";
    /// Unbound software profile for `/caps-man/datapath`.
    CapsManDatapath, 192, "caps-man-datapath", "/caps-man/datapath";
    /// Unbound software profile for `/caps-man/security`.
    CapsManSecurity, 193, "caps-man-security", "/caps-man/security";
    /// Unbound software profile for `/caps-man/rates`.
    CapsManRates, 194, "caps-man-rates", "/caps-man/rates";
    /// Unbound software profile for `/caps-man/configuration`.
    CapsManConfiguration, 195, "caps-man-configuration", "/caps-man/configuration";
    /// Unbound software profile for `/interface/lte/apn`.
    LteApn, 196, "lte-apn", "/interface/lte/apn";
    /// Private, initially disabled policy rows for `/interface/bridge/nat`.
    BridgeNat, 197, "bridge-nat", "/interface/bridge/nat";
    /// Private, initially disabled policy rows for `/interface/bridge/filter`.
    BridgeFilter, 198, "bridge-filter", "/interface/bridge/filter";
    /// Private, initially disabled policy rows for `/interface/bridge/calea`.
    BridgeCalea, 199, "bridge-calea", "/interface/bridge/calea";
    /// Private, initially disabled policy rows for `/ip/firewall/calea`.
    FirewallCalea, 200, "firewall-calea", "/ip/firewall/calea";
    /// Private, initially disabled policy rows for `/ip/hotspot/walled-garden`.
    HotspotWalledGarden, 201, "hotspot-walled-garden", "/ip/hotspot/walled-garden";
    /// Private, initially disabled policy rows for `/ip/hotspot/walled-garden/ip`.
    HotspotWalledGardenIp, 202, "hotspot-walled-garden-ip", "/ip/hotspot/walled-garden/ip";
    /// Private, initially disabled policy rows for `/ip/proxy/access`.
    ProxyAccess, 203, "proxy-access", "/ip/proxy/access";
    /// Private, initially disabled policy rows for `/ip/proxy/direct`.
    ProxyDirect, 204, "proxy-direct", "/ip/proxy/direct";
    /// Private, initially disabled policy rows for `/ip/socks/access`.
    SocksAccess, 205, "socks-access", "/ip/socks/access";
    /// The second virtual Ethernet port in a fresh owned guest; the API stays on ether1.
    Ethernet, 206, "ethernet", "/interface/ethernet";
    /// Serial PPP clients configured without an assigned hardware port.
    SerialPppClient, 207, "serial-ppp-client", "/interface/ppp-client";
    /// Serial PPP listeners configured without an assigned hardware port.
    SerialPppServer, 208, "serial-ppp-server", "/interface/ppp-server";
    /// Unbound Wi-Fi controller interfaces with private synthetic radio identities.
    WifiInterface, 209, "wifi-interface", "/interface/wifi";
    /// Independent routing identities with documentation addresses.
    RoutingId, 210, "routing-id", "/routing/id";
    /// Private RIP authentication key chains, never attached to an instance.
    RipKey, 211, "rip-key", "/routing/rip/keys";
    /// Documentation IPv6 prefixes advertised only on the isolated virtual port.
    NdPrefix, 212, "nd-prefix", "/ipv6/nd/prefix";
    /// Private BGP VPLS advertisements without transport peers.
    BgpVpls, 213, "bgp-vpls", "/routing/bgp/vpls";
    /// Owned RAM disks, without formatting or touching boot media.
    TmpfsDisk, 214, "tmpfs-disk", "/disk";
    /// Authentication servers restricted to the isolated virtual port.
    Dot1xServer, 215, "dot1x-server", "/interface/dot1x/server";
    /// Unsigned disposable certificate templates without generated private keys.
    CertificateTemplate, 216, "certificate-template", "/certificate";
    /// Owned BGP VPNs with private disabled instance dependencies.
    BgpVpn, 217, "bgp-vpn", "/routing/bgp/vpn";
    /// Owned EVPN profiles with private disabled instance dependencies.
    BgpEvpn, 218, "bgp-evpn", "/routing/bgp/evpn";
    /// Synthetic device policies with a private disabled schedule.
    KidControlDevice, 219, "kid-control-device", "/ip/kid-control/device";
    /// Serial forwarding configuration, including unassigned-port CHR rows.
    SerialRemoteAccess, 220, "serial-remote-access", "/port/remote-access";
    /// Resource reservations on isolated virtual Ethernet ports.
    MplsTeInterface, 221, "mpls-te-interface", "/mpls/traffic-eng/interface";
    /// v7 tunnel configurations with documentation egress addresses.
    MplsTeTunnel, 222, "mpls-te-tunnel", "/mpls/traffic-eng/tunnel";
    /// v6 tunnel interfaces with documentation ingress and egress addresses.
    LegacyTeInterface, 223, "legacy-te-interface", "/interface/traffic-eng";
    /// Private `RoMON` port policies, without enabling the global service.
    RomonPort, 224, "romon-port", "/tool/romon/port";
    /// MPLS MTU settings on isolated virtual ports.
    MplsInterface, 225, "mpls-interface", "/mpls/interface";
    /// LDP discovery settings on isolated virtual ports.
    MplsLdpInterface, 226, "mpls-ldp-interface", "/mpls/ldp/interface";
    /// Owned LDP incoming label policies.
    MplsAcceptFilter, 227, "mpls-accept-filter", "/mpls/ldp/accept-filter";
    /// Owned LDP outgoing label policies.
    MplsAdvertiseFilter, 228, "mpls-advertise-filter", "/mpls/ldp/advertise-filter";
    /// Owned EXP rewrite rules without external traffic.
    MplsMangle, 229, "mpls-mangle", "/mpls/mangle";
    /// v7 paths restricted to documentation addresses.
    MplsTePath, 230, "mpls-te-path", "/mpls/traffic-eng/path";
    /// v6 paths restricted to documentation addresses.
    LegacyTePath, 231, "legacy-te-path", "/mpls/traffic-eng/tunnel-path";
    /// Static LDP transports without targeted hellos.
    MplsLdpNeighbor, 232, "mpls-ldp-neighbor", "/mpls/ldp/neighbor";
    /// v7 local label mapping configurations.
    MplsLocalMapping, 233, "mpls-local-mapping", "/mpls/ldp/local-mapping";
    /// v7 remote label mapping configurations.
    MplsRemoteMapping, 234, "mpls-remote-mapping", "/mpls/ldp/remote-mapping";
    /// v6 local bindings using labels outside the dynamic allocation range.
    LegacyMplsLocalBinding, 235, "legacy-mpls-local-binding", "/mpls/local-bindings";
    /// v6 remote label binding configurations.
    LegacyMplsRemoteBinding, 236, "legacy-mpls-remote-binding", "/mpls/remote-bindings";
    /// Serial login routes for private disabled accounts without physical ports.
    SpecialLogin, 237, "special-login", "/special-login";
    /// Private disabled SCEP registration agents with owned unsigned templates.
    ScepRa, 238, "scep-ra", "/certificate/scep-server/ra";
    /// Private unassigned console rows, preserving built-in consoles.
    SystemConsole, 239, "system-console", "/system/console";
    /// Script variables created through checked `/execute` calls.
    ScriptEnvironment, 240, "script-environment", "/system/script/environment";
    /// Static RIP neighbors without an active routing instance.
    RipStaticNeighbor, 241, "rip-static-neighbor", "/routing/rip/static-neighbor";
    /// Inactive PIM bootstrap candidates using documentation addresses.
    PimBsrCandidate, 242, "pim-bsr-candidate", "/routing/pimsm/bsr/candidate";
    /// Inactive PIM rendezvous candidates using documentation addresses.
    PimRpCandidate, 243, "pim-rp-candidate", "/routing/pimsm/bsr/rp-candidate";
    /// Independent RIP instances with no active interfaces.
    RipInstance, 252, "rip-instance", "/routing/rip/instance";
    /// Independent PIM instances with no active interfaces.
    PimInstance, 253, "pim-instance", "/routing/pimsm/instance";
    /// RIP templates attached to their own disabled instances.
    RipInterfaceTemplate, 254, "rip-interface-template", "/routing/rip/interface-template";
    /// PIM templates attached to their own disabled instances.
    PimInterfaceTemplate, 255, "pim-interface-template", "/routing/pimsm/interface-template";
    /// Static rendezvous points under owned disabled instances.
    PimStaticRp, 256, "pim-static-rp", "/routing/pimsm/static-rp";
    /// RPKI caches using local endpoints without an external server.
    Rpki, 257, "rpki", "/routing/rpki";
    /// Independent OSPF instances without interface templates.
    OspfInstance, 244, "ospf-instance", "/routing/ospf/instance";
    /// Private OSPF areas with owned disabled instance dependencies.
    OspfArea, 245, "ospf-area", "/routing/ospf/area";
    /// Private OSPF interface templates under disabled instances.
    OspfInterfaceTemplate, 246, "ospf-interface-template", "/routing/ospf/interface-template";
    /// OSPF summaries using documentation prefixes.
    OspfRange, 247, "ospf-range", "/routing/ospf/area/range";
    /// OSPF neighbors scoped to isolated virtual ports.
    OspfStaticNeighbor, 248, "ospf-static-neighbor", "/routing/ospf/static-neighbor";
    /// Legacy OSPF network selectors under disabled instances.
    LegacyOspfNetwork, 249, "legacy-ospf-network", "/routing/ospf/network";
    /// Legacy NBMA neighbors using documentation addresses.
    LegacyOspfNbmaNeighbor, 250, "legacy-ospf-nbma-neighbor", "/routing/ospf/nbma-neighbor";
    /// Legacy RIP network selectors without active interfaces.
    LegacyRipNetwork, 251, "legacy-rip-network", "/routing/rip/network";
    /// Named standard BGP community expressions.
    CommunityList, 258, "community-list", "/routing/filter/community-list";
    /// Named large BGP community expressions.
    LargeCommunityList, 259, "large-community-list", "/routing/filter/community-large-list";
    /// Named extended BGP community expressions.
    ExtendedCommunityList, 260, "extended-community-list", "/routing/filter/community-ext-list";
    /// Unreferenced NTP authentication keys with private numeric identifiers.
    NtpKey, 261, "ntp-key", "/system/ntp/key";
    /// Owned unconnected Dude devices.
    DudeDevice, 262, "dude-device", "/dude/device";
    /// Owned Dude services without devices or probes.
    DudeService, 263, "dude-service", "/dude/service";
    /// Owned Dude device classifications.
    DudeDeviceType, 264, "dude-device-type", "/dude/device-type";
    /// Owned inactive Dude notification definitions.
    DudeNotification, 265, "dude-notification", "/dude/notification";
    /// Owned unused Dude service probes.
    DudeProbe, 266, "dude-probe", "/dude/probe";
    /// Disabled documentation-range IPv4 interface addresses.
    Ipv4Address, 78, "ipv4-address", "/ip/address";
    /// Disabled documentation-range IPv6 interface addresses.
    Ipv6Address, 79, "ipv6-address", "/ipv6/address";
    /// Unreferenced DHCP client option definitions.
    DhcpClientOption, 80, "dhcp-client-option", "/ip/dhcp-client/option";
    /// Unreferenced DHCP server option definitions.
    DhcpServerOption, 81, "dhcp-server-option", "/ip/dhcp-server/option";
    /// Empty DHCP server option sets.
    DhcpServerOptionSet, 82, "dhcp-server-option-set", "/ip/dhcp-server/option/sets";
    /// Unused named routing tables.
    RoutingTable, 83, "routing-table", "/routing/table";
    /// Stored local programs without scheduler bindings.
    Script, 84, "script", "/system/script";
    /// Unbound memory logging action definitions.
    LoggingAction, 85, "logging-action", "/system/logging/action";
    /// Inactive DHCP relays toward documentation addresses.
    DhcpRelay, 70, "dhcp-relay", "/ip/dhcp-relay";
    /// Unallocated IPv6 documentation prefix pools.
    Ipv6Pool, 71, "ipv6-pool", "/ipv6/pool";
    /// Unreferenced `IPsec` profiles.
    IpsecProfile, 72, "ipsec-profile", "/ip/ipsec/profile";
    /// Kid-control schedules without devices.
    KidControl, 73, "kid-control", "/ip/kid-control";
    /// VRFs with no assigned interfaces.
    Vrf, 74, "vrf", "/ip/vrf";
    /// Local traffic monitors with public inert trigger code.
    TrafficMonitor, 75, "traffic-monitor", "/tool/traffic-monitor";
    /// Owned IPv6 router-advertisement rows on isolated interfaces.
    Ipv6Nd, 76, "ipv6-nd", "/ipv6/nd";
    /// Unbound static DHCP leases.
    DhcpLease, 77, "dhcp-lease", "/ip/dhcp-server/lease";
    /// Owned checked /ipv6/dhcp-client/option configuration.
    Ipv6DhcpClientOption, 54, "ipv6-dhcp-client-option", "/ipv6/dhcp-client/option";
    /// Owned checked /ipv6/dhcp-server/option configuration.
    Ipv6DhcpServerOption, 55, "ipv6-dhcp-server-option", "/ipv6/dhcp-server/option";
    /// Owned checked /ipv6/dhcp-relay/option configuration.
    Ipv6DhcpRelayOption, 56, "ipv6-dhcp-relay-option", "/ipv6/dhcp-relay/option";
    /// Owned checked /ipv6/dhcp-server/option/sets configuration.
    Ipv6DhcpServerOptionSet, 57, "ipv6-dhcp-server-option-set", "/ipv6/dhcp-server/option/sets";
    /// Owned checked /ipv6/nd/proxy configuration.
    Ipv6NdProxy, 58, "ipv6-nd-proxy", "/ipv6/nd/proxy";
    /// Owned checked /ip/ipsec/identity configuration.
    IpsecIdentity, 59, "ipsec-identity", "/ip/ipsec/identity";
    /// Owned checked /ip/hotspot/ip-binding configuration.
    HotspotIpBinding, 60, "hotspot-ip-binding", "/ip/hotspot/ip-binding";
    /// Owned checked /ip/smb/shares configuration.
    SmbShare, 61, "smb-share", "/ip/smb/shares";
    /// Owned checked /routing/filter/num-list configuration.
    RoutingFilterNumList, 62, "routing-filter-num-list", "/routing/filter/num-list";
    /// Owned checked /routing/filter/rule configuration.
    RoutingFilterRule, 63, "routing-filter-rule", "/routing/filter/rule";
    /// Owned checked /routing/filter/select-rule configuration.
    RoutingFilterSelectRule, 64, "routing-filter-select-rule", "/routing/filter/select-rule";
    /// Owned checked /routing/isis/instance configuration.
    IsisInstance, 65, "isis-instance", "/routing/isis/instance";
    /// Owned checked /routing/isis/interface-template configuration.
    IsisInterfaceTemplate, 66, "isis-interface-template", "/routing/isis/interface-template";
    /// Owned checked /tool/graphing/queue configuration.
    GraphingQueue, 67, "graphing-queue", "/tool/graphing/queue";
    /// Owned checked /user/group configuration.
    UserGroup, 68, "user-group", "/user/group";
    /// Owned checked /user configuration.
    User, 69, "user", "/user";
    /// Owned checked /interface/bridge/msti software configuration.
    BridgeMsti, 45, "bridge-msti", "/interface/bridge/msti";
    /// Owned checked /interface/dot1x/client software configuration.
    Dot1xClient, 46, "dot1x-client", "/interface/dot1x/client";
    /// Owned checked /interface/macsec software configuration.
    Macsec, 47, "macsec", "/interface/macsec";
    /// Owned checked /ip/dns/forwarders software configuration.
    DnsForwarder, 48, "dns-forwarder", "/ip/dns/forwarders";
    /// Owned checked /ip/packing software configuration.
    Packing, 49, "packing", "/ip/packing";
    /// Owned checked /ip/socksify software configuration.
    Socksify, 50, "socksify", "/ip/socksify";
    /// Owned checked /system/ntp/client/servers software configuration.
    NtpClientServer, 51, "ntp-client-server", "/system/ntp/client/servers";
    /// Owned checked /tool/graphing/interface software configuration.
    GraphingInterface, 52, "graphing-interface", "/tool/graphing/interface";
    /// Owned checked `/tool/graphing/resource` configuration and comment behavior.
    GraphingResource, 53, "graphing-resource", "/tool/graphing/resource";
    /// Owned checked /tool/traffic-generator/port software configuration.
    TrafficGeneratorPort, 40, "traffic-generator-port", "/tool/traffic-generator/port";
    /// Owned checked /tool/traffic-generator/packet-template software configuration.
    TrafficPacketTemplate, 41, "traffic-packet-template", "/tool/traffic-generator/packet-template";
    /// Owned checked /tool/traffic-generator/raw-packet-template software configuration.
    TrafficRawPacketTemplate, 42, "traffic-raw-packet-template", "/tool/traffic-generator/raw-packet-template";
    /// Owned checked /tool/traffic-generator/stream software configuration.
    TrafficGeneratorStream, 43, "traffic-generator-stream", "/tool/traffic-generator/stream";
    /// Owned checked /interface/wireguard/peers software configuration.
    WireGuardPeer, 44, "wireguard-peer", "/interface/wireguard/peers";
    /// Owned checked /interface/bridge/port/mst-override configuration.
    BridgeMstOverride, 35, "bridge-mst-override", "/interface/bridge/port/mst-override";
    /// Owned checked named /interface/ovpn-server/server configuration.
    OvpnServerConfiguration, 36, "ovpn-server-configuration", "/interface/ovpn-server/server";
    /// Owned checked /routing/gmp configuration.
    Gmp, 37, "gmp", "/routing/gmp";
    /// Owned checked /ip/reverse-proxy listeners.
    ReverseProxy, 38, "reverse-proxy", "/ip/reverse-proxy";
    /// Owned checked /routing/rule policy configuration.
    RoutingRule, 39, "routing-rule", "/routing/rule";
    /// Traffic-generator statistics retention without starting a generator.
    TrafficGeneratorSettings, 34, "traffic-generator-settings", "/tool/traffic-generator";
    /// Bounded synthetic documentation routes inside an owned guest.
    RoutingFantasy, 33, "routing-fantasy", "/routing/fantasy";
    /// Unreferenced initiator mode configurations without a live `IPsec` peer.
    IpsecModeConfig, 29, "ipsec-mode-config", "/ip/ipsec/mode-config";
    /// Unreferenced private `IPsec` policy groups.
    IpsecPolicyGroup, 30, "ipsec-policy-group", "/ip/ipsec/policy/group";
    /// Denied TFTP rules for nonexistent private fixture filenames.
    Tftp, 31, "tftp", "/ip/tftp";
    /// Unused RADIUS servers with disabled external authentication.
    Radius, 32, "radius", "/radius";
    /// Legacy BFD rules bound only to isolated virtual interfaces.
    LegacyBfdInterface, 27, "legacy-bfd-interface", "/routing/bfd/interface";
    /// Legacy OSPF virtual links under owned disabled transit areas.
    LegacyOspfVirtualLink, 28, "legacy-ospf-virtual-link", "/routing/ospf/virtual-link";
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::MenuFamily;

    #[test]
    fn every_slot_is_unique_and_selectable() {
        let mut seen = BTreeSet::new();
        for family in MenuFamily::ALL {
            assert!(seen.insert(family));
            assert_eq!(family.name().parse(), Ok(family));
            assert!(family.menu().starts_with('/'));
        }
    }
}
