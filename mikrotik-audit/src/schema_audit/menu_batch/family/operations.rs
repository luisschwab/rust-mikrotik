// SPDX-License-Identifier: MIT OR Apache-2.0

//! Menu family operations.

use super::MenuFamily;
use super::ROOT_CONTROL_PATHS;
use super::legacy_clearing;
use super::rows;
use super::software;

impl MenuFamily {
    /// Commands this contract can verify with its owned rows, including associated absolute root paths.
    #[must_use]
    pub fn operations(self) -> Vec<&'static str> {
        let mut operations = self.base_operations();
        if self == Self::QkdSettings {
            operations.extend(["get-status", "get-key-cached", "get-key", "get-key-with-ids"]);
        }
        if matches!(
            self,
            Self::BgpEvpn
                | Self::CommunityList
                | Self::LargeCommunityList
                | Self::ExtendedCommunityList
                | Self::OspfInterfaceTemplate
                | Self::PimInterfaceTemplate
                | Self::MplsInterface
                | Self::Vrf
        ) {
            operations.push("move");
        }
        operations
    }

    /// Constructors, readable fields, and reversible configuration transitions.
    fn base_operations(self) -> Vec<&'static str> {
        if let Some(operations) = rows::control_operations(self) {
            return operations;
        }
        if self == Self::RoutingTable {
            return vec!["add", "print", "get", "set", "reset", "remove", "unset"];
        }
        if matches!(self, Self::Script | Self::LoggingAction) {
            return vec!["add", "print", "get", "set", "reset", "remove"];
        }
        if software::dude::matches(self) {
            return vec!["add", "print", "get", "set", "remove", "comment"];
        }
        if self == Self::ScriptEnvironment {
            let mut operations = vec![
                "print", "get", "set", "reset", "remove", "comment", "unset", "/global", "/local", "/set",
            ];
            operations.extend_from_slice(ROOT_CONTROL_PATHS);
            return operations;
        }
        if self == Self::Ethernet {
            return vec![
                "print",
                "get",
                "set",
                "reset",
                "unset",
                "comment",
                "enable",
                "disable",
                "reset-mac-address",
            ];
        }
        if self.settings_values().is_some() {
            return vec!["print", "get", "set", "reset"];
        }
        let mut operations = vec!["add", "print", "get", "set", "reset", "remove"];
        if self != Self::IpPool {
            operations.push("comment");
            if self != Self::NtpKey {
                operations.push("unset");
            }
        }
        if self.settings_values().is_none() && self.supports_disabled() {
            operations.push("enable");
            if self != Self::SerialPppServer {
                operations.push("disable");
            }
        }
        if matches!(
            self,
            Self::Filter
                | Self::Mangle
                | Self::Nat
                | Self::Raw
                | Self::Ipv6Filter
                | Self::Ipv6Mangle
                | Self::Ipv6Raw
                | Self::Dns
                | Self::Queue
                | Self::ProxyCache
                | Self::BridgeNat
                | Self::BridgeFilter
                | Self::BridgeCalea
                | Self::FirewallCalea
                | Self::HotspotWalledGarden
                | Self::HotspotWalledGardenIp
                | Self::ProxyAccess
                | Self::ProxyDirect
                | Self::SocksAccess
                | Self::MplsAcceptFilter
                | Self::MplsAdvertiseFilter
                | Self::MplsMangle
        ) {
            operations.push("move");
        }
        operations
    }

    /// Resolve a local operation or an associated root contract without fabricating a menu path.
    pub(in crate::schema_audit::menu_batch) fn operation_path(self, operation: &str) -> String {
        if operation.starts_with('/') {
            operation.into()
        } else {
            format!("{}/{operation}", self.menu())
        }
    }

    /// Optional field and a nondefault value suitable for an actual unset transition.
    pub(in crate::schema_audit::menu_batch) const fn unset_value(self) -> (&'static str, &'static str) {
        if let Some(value) = legacy_clearing::unset_value(self) {
            return value;
        }
        match self {
            Self::Ipv6DhcpClientClearing => ("custom-iapd-id", "4091"),
            Self::WifiNetworkClearing => ("beacon-interval", "120ms"),
            Self::WifiAccessListClearing => ("allow-signal-out-of-range", "10s"),
            Self::WifiProvisioningClearing => ("identity-regexp", "^auditOwned$"),
            Self::WifiMultiPassphraseClearing => ("vlan-id", "4091"),
            Self::Ipv6RouteControls => ("distance", "9"),
            Self::BgpInstanceClearing => ("router-id", "192.0.2.200"),
            Self::BgpTemplateClearing | Self::BgpConnectionClearing => ("hold-time", "2m"),
            Self::BfdConfigurationOrdering => ("min-rx", "300ms"),
            Self::IsisInstance => ("l1.lsp-max-size", "1400"),
            Self::DhcpClient => ("dhcp-options", "hostname"),
            Self::HotspotUserProfile => ("idle-timeout", "10m"),
            Self::WirelessAccessList => ("time", "1h-2h,mon"),
            Self::DhcpLease => ("allow-dual-stack-queue", "no"),
            Self::DhcpRelay => ("local-address", "192.0.2.200"),
            Self::Ipv6Nd => ("dns", "2001:db8::53"),
            Self::IpsecModeConfig => ("connection-mark", "audit-batch-mark"),
            Self::Radius => ("realm", "audit.invalid"),
            Self::Gmp => ("sources", "192.0.2.42"),
            Self::TrafficPacketTemplate => ("ip-src", "192.0.2.42"),
            Self::IsisInterfaceTemplate => ("bcast.l1.metric", "42"),
            Self::RoutingFilterSelectRule => ("do-take", "2"),
            Self::RoutingRule => ("src-address", "198.19.42.0/24"),
            Self::Bonding => ("forced-mac-address", "02:00:00:00:fd:91"),
            Self::SixToFour => ("keepalive", "10s,3"),
            Self::Vpls => ("bridge-cost", "42"),
            Self::BridgePort => ("path-cost", "33334"),
            Self::Bridge => ("dhcp-agent-circuit-id", "audit-batch-circuit"),
            Self::Ethernet => ("advertise", "10M-half"),
            Self::CapsManSecurity => ("encryption", "aes-ccm"),
            Self::CapsManRates => ("basic", "6Mbps"),
            Self::TmpfsDisk => ("tmpfs-max-size", "32000000"),
            Self::Dot1xServer => ("guest-vlan-id", "4000"),
            Self::MplsTeInterface => ("bandwidth", "3200000"),
            Self::MplsTeTunnel | Self::LegacyTeInterface => ("auto-bandwidth-avg-interval", "10m"),
            Self::RomonPort => ("comment", "audit-batch-before-unset"),
            Self::MplsInterface => ("mpls-mtu", "1800"),
            Self::MplsLocalMapping => ("dst-address", "203.0.113.0/24"),
            Self::PimBsrCandidate => ("scope4", "239.0.0.0/8"),
            Self::PimRpCandidate => ("group", "239.0.0.0/8"),
            Self::OspfInstance => ("domain-tag", "42"),
            Self::OspfArea => ("default-cost", "42"),
            Self::OspfInterfaceTemplate => ("interfaces", "all"),
            Self::LegacyOspfNbmaNeighbor => ("poll-interval", "3m"),
            Self::RipInstance => ("originate-default", "always"),
            Self::PimInstance => ("rp-hash-mask-length", "28"),
            Self::RipInterfaceTemplate | Self::PimInterfaceTemplate => ("source-addresses", "192.0.2.200"),
            Self::PimStaticRp => ("group", "239.0.0.0/8"),
            Self::Rpki => ("refresh-interval", "120"),
            Self::ScriptEnvironment => ("value", "audit-before-unset"),
            Self::ScepRa => ("ca-identity", "audit-ca.invalid"),
            Self::SpecialLogin => ("port", "serial0"),
            Self::SystemConsole => ("term", "xterm"),
            Self::MplsLdpInterface => ("hello-interval", "30s"),
            Self::MplsAcceptFilter | Self::MplsAdvertiseFilter => ("prefix", "203.0.113.0/24"),
            Self::MplsMangle => ("exp", "5"),
            Self::MplsTePath => ("hops", "192.0.2.220/strict"),
            Self::LegacyTePath => ("hops", "192.0.2.220:strict"),
            Self::CertificateTemplate => ("common-name", "unset.audit.invalid"),
            Self::BgpVpn => ("export.route-targets", "64512:40"),
            Self::BgpEvpn => ("rd", "64512:80"),
            Self::BgpVpls => ("bridge-cost", "20"),
            Self::RoutingId => ("id", "192.0.2.230"),
            Self::WifiInterface => ("configuration.ssid", "audit-batch-before-unset"),
            Self::WifiChannel => ("frequency", "5180"),
            Self::WifiDatapath => ("client-isolation", "yes"),
            Self::WifiConfiguration => ("ssid", "audit-batch-ssid"),
            Self::WifiSecurity => ("authentication-types", "wpa2-psk"),
            Self::WifiAaa => ("interim-update", "1h"),
            Self::WifiSteering => ("rrm", "yes"),
            Self::WifiInterworking => ("domain-names", "audit.invalid"),
            Self::BridgeNat | Self::BridgeFilter => ("dst-address", "198.51.100.0/24"),
            Self::HotspotWalledGarden => ("dst-port", "8080"),
            Self::PppSecret => ("local-address", "198.51.100.2"),
            Self::PppProfile => ("rate-limit", "1000000/1000000"),
            Self::CommunityList | Self::LargeCommunityList | Self::ExtendedCommunityList => ("regexp", "64512.*"),
            Self::BridgeCalea | Self::FirewallCalea => ("dst-address", "198.51.100.0/24"),
            Self::HotspotWalledGardenIp | Self::ProxyAccess | Self::ProxyDirect => ("dst-port", "8080"),
            Self::SocksAccess => ("src-port", "8080"),
            Self::Queue => ("target", "192.0.2.60/32"),
            Self::ProxyCache => ("dst-address", "198.51.100.0/24"),
            Self::Vxlan => ("local-address", "192.0.2.60"),
            Self::PppoeServer => ("service", "audit-batch-service"),
            Self::PppoeClient => ("max-mtu", "1400"),
            Self::Gre | Self::IpIp | Self::EoIp => ("keepalive", "30s,3"),
            Self::Filter | Self::Mangle | Self::Nat | Self::Raw => ("dst-address", "198.51.100.0/24"),
            Self::Ipv6Filter | Self::Ipv6Mangle | Self::Ipv6Raw => ("dst-address", "2001:db8:60::/64"),
            _ => ("comment", "audit-batch-before-unset"),
        }
    }

    /// Stable ownership field that can be inspected before any mutation.
    pub(in crate::schema_audit::menu_batch) const fn selector(self) -> &'static str {
        match self {
            Self::IpsecPskKey => "id",
            Self::WirelessAccessList | Self::WirelessConnectList | Self::BridgeHostClearing => "mac-address",
            Self::LegacyBfdInterface => "interface",
            Self::LegacyOspfVirtualLink => "neighbor-id",
            Self::Tftp | Self::Radius => "comment",
            Self::BridgePort | Self::BridgeMstOverride | Self::ReverseProxy | Self::RoutingRule => "comment",
            Self::Gmp => "interfaces",
            Self::Ipv4Address | Self::Ipv6Address => "comment",
            Self::DhcpLease => "comment",
            Self::WireGuardPeer => "comment",
            Self::BridgeMsti => "bridge",
            Self::Dot1xClient => "comment",
            Self::Packing => "interface",
            Self::NtpClientServer => "address",
            Self::GraphingInterface => "interface",
            Self::GraphingResource => "allow-address",

            Self::Ipv6NdProxy => "comment",
            Self::IpsecIdentity => "comment",
            Self::HotspotIpBinding => "comment",
            Self::RoutingFilterNumList => "comment",
            Self::RoutingFilterRule => "comment",
            Self::RoutingFilterSelectRule => "comment",
            Self::IsisInterfaceTemplate => "comment",
            Self::GraphingQueue => "simple-queue",

            Self::UpnpInterfaceClearing => "interface",
            Self::Ipv6Nd => "interface",
            Self::DhcpClient => "comment",
            Self::LegacyRouteVrfClearing
            | Self::LegacyRoutingFilterClearing
            | Self::LegacyPrefixListClearing
            | Self::CapsManAccessListClearing
            | Self::Ipv6DhcpClientClearing
            | Self::WifiNetworkClearing
            | Self::IpsecPolicyOrdering
            | Self::BfdConfigurationOrdering
            | Self::Ipv6RouteControls
            | Self::WifiAccessListClearing
            | Self::WifiProvisioningClearing
            | Self::WifiMultiPassphraseClearing => "comment",
            Self::AddressList | Self::Ipv6AddressList => "list",
            Self::NtpKey => "key-id",
            Self::RipKey => "chain",
            Self::NdPrefix => "prefix",
            Self::TmpfsDisk => "slot",
            Self::SerialRemoteAccess => "ip-port",
            Self::SpecialLogin => "user",
            Self::SystemConsole => "term",
            Self::RipStaticNeighbor | Self::PimBsrCandidate | Self::PimRpCandidate | Self::PimStaticRp => "address",
            Self::RipInterfaceTemplate | Self::PimInterfaceTemplate => "instance",
            Self::Rpki => "group",
            Self::OspfInterfaceTemplate => "area",
            Self::OspfRange => "prefix",
            Self::OspfStaticNeighbor | Self::LegacyOspfNbmaNeighbor => "address",
            Self::LegacyOspfNetwork | Self::LegacyRipNetwork => "network",
            Self::Dot1xServer
            | Self::MplsTeInterface
            | Self::RomonPort
            | Self::MplsInterface
            | Self::MplsLdpInterface => "interface",
            Self::MplsAcceptFilter
            | Self::MplsAdvertiseFilter
            | Self::MplsMangle
            | Self::MplsLdpNeighbor
            | Self::MplsLocalMapping
            | Self::MplsRemoteMapping
            | Self::LegacyMplsLocalBinding
            | Self::LegacyMplsRemoteBinding => "comment",
            Self::ProxyCache
            | Self::HotspotWalledGarden
            | Self::HotspotWalledGardenIp
            | Self::ProxyAccess
            | Self::ProxyDirect => "dst-host",
            Self::SocksAccess => "src-address",
            Self::BridgeCalea | Self::FirewallCalea => "comment",
            Self::Filter
            | Self::Mangle
            | Self::Nat
            | Self::Raw
            | Self::Ipv6Filter
            | Self::Ipv6Mangle
            | Self::Ipv6Raw
            | Self::BridgeNat
            | Self::BridgeFilter => "chain",
            Self::CommunityList | Self::LargeCommunityList | Self::ExtendedCommunityList => "list",
            _ => "name",
        }
    }
}
