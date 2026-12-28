// SPDX-License-Identifier: MIT OR Apache-2.0

//! Menu family capabilities.

use super::MenuFamily;

impl MenuFamily {
    /// Only menus with a real disabled property receive enable/disable contracts.
    pub(in crate::schema_audit::menu_batch) const fn supports_disabled(self) -> bool {
        !matches!(
            self,
            Self::LegacyIpsecRsaKey
                | Self::IpsecRsaKey
                | Self::IpsecPskKey
                | Self::IpsecModeConfig
                | Self::IpsecPolicyGroup
                | Self::DudeDevice
                | Self::DhcpClientOption
                | Self::TrafficPacketTemplate
                | Self::TrafficRawPacketTemplate
                | Self::Ipv6DhcpClientOption
                | Self::Ipv6DhcpServerOption
                | Self::Ipv6DhcpRelayOption
                | Self::Ipv6DhcpServerOptionSet
                | Self::UserGroup
                | Self::DhcpServerOption
                | Self::DhcpServerOptionSet
                | Self::Script
                | Self::LoggingAction
                | Self::RoutingTable
                | Self::Ipv6Pool
                | Self::IpsecProfile
                | Self::DudeService
                | Self::DudeDeviceType
                | Self::DudeNotification
                | Self::DudeProbe
                | Self::IpPool
                | Self::NtpKey
                | Self::ScriptEnvironment
                | Self::CertificateTemplate
                | Self::InterfaceList
                | Self::PppProfile
                | Self::HotspotUserProfile
                | Self::Layer7
                | Self::CapsManChannel
                | Self::CapsManDatapath
                | Self::CapsManSecurity
                | Self::CapsManRates
                | Self::CapsManConfiguration
                | Self::LteApn
        )
    }

    /// Software interface contracts share identity, MTU and disabled transitions.
    pub(in crate::schema_audit::menu_batch) const fn is_interface(self) -> bool {
        matches!(
            self,
            Self::Ethernet
                | Self::Vlan
                | Self::Gre
                | Self::IpIp
                | Self::EoIp
                | Self::Vxlan
                | Self::WireGuard
                | Self::Macvlan
                | Self::Mesh
        )
    }

    /// Static PPP bindings reset the account selector, not their runtime MTU.
    pub(in crate::schema_audit::menu_batch) const fn is_ppp_server(self) -> bool {
        matches!(
            self,
            Self::PppoeServer | Self::L2tpServer | Self::PptpServer | Self::SstpServer | Self::OvpnServer
        )
    }

    /// PPP configurations reset their MTU ceiling rather than a readonly runtime MTU.
    pub(in crate::schema_audit::menu_batch) const fn is_ppp_client(self) -> bool {
        matches!(
            self,
            Self::PppoeClient
                | Self::L2tpClient
                | Self::PptpClient
                | Self::SstpClient
                | Self::OvpnClient
                | Self::SerialPppClient
                | Self::SerialPppServer
        )
    }

    /// Create independent interfaces without addresses, ports or live peers.
    pub(super) fn interface_attributes(self, name: String, index: usize) -> Vec<(&'static str, String)> {
        let mut attributes = vec![("name", name), ("mtu", "1500".into())];
        match self {
            Self::Vlan => attributes.extend([("interface", "ether1".into()), ("vlan-id", (4000 + index).to_string())]),
            Self::Gre | Self::IpIp | Self::EoIp => {
                attributes.push(("remote-address", format!("192.0.2.{}", 200 + index)));
                if self == Self::EoIp {
                    attributes.push(("tunnel-id", (4000 + index).to_string()));
                }
            }
            Self::Vxlan => attributes.push(("vni", (4000 + index).to_string())),
            Self::WireGuard => attributes.push(("listen-port", (40000 + index).to_string())),
            Self::Macvlan => attributes.push(("interface", "ether1".into())),
            _ => {}
        }
        attributes
    }

    /// Singleton properties and two distinct values suitable for reversible tests.
    pub(in crate::schema_audit::menu_batch) const fn settings_values(
        self,
    ) -> Option<(&'static str, &'static str, &'static str)> {
        match self {
            Self::TrafficGeneratorSettings => Some(("stats-samples-to-keep", "17", "23")),
            Self::RoutingSettings => Some(("check-gateway-ping-count", "3", "4")),
            Self::UserSettings => Some(("minimum-password-length", "2", "3")),
            Self::ClockSettings => Some(("time-zone-autodetect", "yes", "no")),
            Self::ManualClockSettings => Some(("time-zone", "+01:00", "+02:00")),
            Self::PackageUpdateSettings => Some(("channel", "testing", "stable")),
            Self::QkdSettings => Some(("cache-size", "4", "5")),
            Self::SnifferSettings => Some(("memory-scroll", "yes", "no")),
            Self::CloudAdvancedSettings => Some(("use-local-address", "yes", "no")),
            Self::NdSettings => Some(("router-advertisement-route-distance", "5", "6")),
            Self::NdPrefixDefaults => Some(("autonomous", "yes", "no")),
            Self::WebserverSettings => Some(("graphs-plain", "yes", "no")),
            Self::DnsSettings => Some(("allow-remote-requests", "yes", "no")),
            Self::SocksSettings => Some(("port", "1081", "1082")),
            Self::NatPmpSettings => Some(("enabled", "yes", "no")),
            Self::TftpSettings => Some(("max-block-size", "1468", "1428")),
            Self::SnmpSettings => Some(("contact", "audit-contact-first", "audit-contact-peer")),
            Self::RadiusIncomingSettings => Some(("port", "3798", "3797")),
            Self::GraphingSettings => Some(("page-refresh", "301", "302")),
            Self::EmailSettings => Some(("from", "audit-first@example.invalid", "audit-peer@example.invalid")),
            Self::IpfixSettings => Some(("bytes", "yes", "no")),
            Self::DhcpServerConfig => Some(("accounting", "yes", "no")),
            Self::LteSettings => Some(("mode", "auto", "serial")),
            Self::DetectInternetSettings => Some(("lan-interface-list", "all", "none")),
            Self::WifiCapSettings => Some(("enabled", "yes", "no")),
            Self::WifiCapsmanSettings => Some(("enabled", "yes", "no")),

            Self::ProxySettings => Some(("enabled", "yes", "no")),
            Self::IpSettings => Some(("allow-fast-path", "yes", "no")),
            Self::SshSettings => Some(("strong-crypto", "yes", "no")),
            Self::TrafficFlowSettings => Some(("enabled", "yes", "no")),
            Self::SmbSettings => Some(("enabled", "yes", "no")),
            Self::UpnpSettings => Some(("enabled", "yes", "no")),
            Self::IdentitySettings => Some(("name", "audit-settings-identity", "audit-settings-alternate")),
            Self::NoteSettings => Some(("show-at-login", "yes", "no")),
            Self::NtpClientSettings => Some(("enabled", "yes", "no")),
            Self::NtpServerSettings => Some(("enabled", "yes", "no")),
            Self::BandwidthSettings => Some(("enabled", "yes", "no")),
            Self::BridgeSettings => Some(("allow-fast-path", "yes", "no")),
            Self::Ipv6Settings => Some(("forward", "yes", "no")),
            Self::IpsecSettings => Some(("accounting", "yes", "no")),
            Self::NeighborSettings => Some(("discover-interface-list", "none", "all")),
            Self::MacServerSettings => Some(("allowed-interface-list", "none", "all")),
            Self::MacWinboxSettings => Some(("allowed-interface-list", "none", "all")),
            Self::MacPingSettings => Some(("enabled", "yes", "no")),
            Self::RomonSettings => Some(("enabled", "yes", "no")),
            Self::WatchdogSettings => Some(("automatic-supout", "yes", "no")),
            Self::ConsoleSettings => Some(("sanitize-names", "yes", "no")),
            Self::DiskSettings => Some(("auto-smb-sharing", "yes", "no")),
            Self::L2tpServerSettings => Some(("max-mtu", "1400", "1300")),
            Self::PptpServerSettings => Some(("max-mtu", "1400", "1300")),
            Self::SstpServerSettings => Some(("max-mtu", "1400", "1300")),
            Self::PppAaaSettings => Some(("accounting", "yes", "no")),
            Self::UserAaaSettings => Some(("accounting", "yes", "no")),
            Self::CertificateSettings => Some(("crl-use", "yes", "no")),
            Self::MplsSettings => Some(("propagate-ttl", "yes", "no")),

            _ => None,
        }
    }
}
