// SPDX-License-Identifier: MIT OR Apache-2.0

//! Menu family attributes.

use super::MenuFamily;
use super::rows;

impl MenuFamily {
    /// Menu-specific fixtures have no dependencies on other families.
    pub(in crate::schema_audit::menu_batch) fn attributes(self, index: usize) -> Vec<(&'static str, String)> {
        let name = format!(
            "audit-batch-{}-{index}",
            self.menu().trim_start_matches('/').replace('/', "-")
        );
        let mut attributes = match self {
            family if rows::matches(family) => rows::attributes(family, name, index),
            Self::Ethernet => vec![("name", if index == 0 { "ether2" } else { "ether1" }.into())],
            family if family.is_software_resource() => family.software_attributes(name, index),
            Self::RoutingId => vec![("name", name), ("id", format!("192.0.2.{}", 210 + index))],
            Self::RipKey => vec![
                ("chain", name),
                ("key-id", (index + 1).to_string()),
                ("key", "audit-test-key".into()),
            ],
            Self::NdPrefix => vec![
                ("prefix", format!("2001:db8:54:{index}::/64")),
                ("interface", "ether2".into()),
                ("valid-lifetime", "1h".into()),
                ("preferred-lifetime", "30m".into()),
            ],
            Self::SerialPppClient | Self::SerialPppServer => vec![("name", name), ("max-mtu", "1480".into())],
            Self::WifiInterface => vec![
                ("name", name),
                ("radio-mac", format!("02:00:00:54:10:{:02X}", index + 1)),
                ("configuration.ssid", format!("audit-batch-ssid-{index}")),
            ],
            Self::BridgeNat
            | Self::BridgeFilter
            | Self::BridgeCalea
            | Self::FirewallCalea
            | Self::HotspotWalledGarden
            | Self::HotspotWalledGardenIp
            | Self::ProxyAccess
            | Self::ProxyDirect
            | Self::SocksAccess => self.access_attributes(name, index),
            Self::Bridge => vec![
                ("name", name),
                ("protocol-mode", "none".into()),
                ("dhcp-snooping", "yes".into()),
                ("vlan-filtering", "yes".into()),
                ("pvid", "1".into()),
            ],
            Self::InterfaceList
            | Self::WifiChannel
            | Self::WifiDatapath
            | Self::WifiConfiguration
            | Self::WifiSecurity
            | Self::WifiAaa
            | Self::WifiSteering
            | Self::WifiInterworking
            | Self::CapsManChannel
            | Self::CapsManDatapath
            | Self::CapsManSecurity
            | Self::CapsManRates
            | Self::CapsManConfiguration => vec![("name", name)],
            Self::LteApn => vec![("name", name), ("apn", format!("audit-{index}.invalid"))],
            Self::PppSecret | Self::PppProfile => self.ppp_service_attributes(name, index),
            Self::Layer7 => vec![("name", name), ("regexp", format!("^audit-{index}$"))],
            Self::Scheduler => vec![("name", name), ("interval", "1d".into())],
            Self::L2tpServer | Self::PptpServer | Self::SstpServer | Self::OvpnServer => {
                Self::static_ppp_attributes(name, index)
            }
            Self::PppoeServer => vec![
                ("name", name),
                ("user", format!("audit-batch-user-{index}")),
                ("service", format!("audit-batch-service-{index}")),
            ],
            Self::PppoeClient | Self::L2tpClient | Self::PptpClient | Self::SstpClient | Self::OvpnClient => {
                self.ppp_client_attributes(name, index)
            }
            Self::IpPool | Self::AddressList | Self::Ipv6AddressList | Self::Dns | Self::ProxyCache | Self::Queue => {
                self.policy_attributes(name, index)
            }
            Self::Filter
            | Self::Mangle
            | Self::Nat
            | Self::Raw
            | Self::Ipv6Filter
            | Self::Ipv6Mangle
            | Self::Ipv6Raw => vec![("chain", name), ("action", "accept".into())],
            Self::Vlan
            | Self::Gre
            | Self::IpIp
            | Self::EoIp
            | Self::Vxlan
            | Self::WireGuard
            | Self::Macvlan
            | Self::Mesh => self.interface_attributes(name, index),
            family if family.settings_values().is_some() => Vec::new(),
            _ => unreachable!("every non-singleton family declares an owned-row fixture"),
        };
        if self.settings_values().is_none() && self.supports_disabled() {
            attributes.push(("disabled", if self == Self::Ethernet { "no" } else { "yes" }.into()));
        }
        attributes
    }

    /// Restrict interception rules to documentation source addresses on disposable guests.
    fn access_attributes(self, name: String, index: usize) -> Vec<(&'static str, String)> {
        match self {
            Self::BridgeNat | Self::BridgeFilter => vec![
                ("chain", name),
                ("action", "accept".into()),
                ("mac-protocol", "ip".into()),
            ],
            Self::BridgeCalea => vec![
                ("comment", name),
                ("chain", "forward".into()),
                ("action", "sniff".into()),
                ("sniff-target", "192.0.2.200".into()),
                ("sniff-target-port", "20000".into()),
                ("mac-protocol", "ip".into()),
                ("src-address", format!("198.51.100.{}/32", 200 + index)),
            ],
            Self::FirewallCalea => vec![
                ("comment", name),
                ("chain", "forward".into()),
                ("action", "sniff".into()),
                ("sniff-target", "192.0.2.200".into()),
                ("sniff-target-port", "20000".into()),
                ("src-address", format!("198.51.100.{}/32", 200 + index)),
            ],
            Self::HotspotWalledGarden => vec![("dst-host", format!("{name}.invalid")), ("action", "deny".into())],
            Self::HotspotWalledGardenIp => vec![
                ("dst-host", format!("{name}.invalid")),
                ("action", "accept".into()),
                ("protocol", "tcp".into()),
            ],
            Self::ProxyAccess | Self::ProxyDirect => {
                vec![("dst-host", format!("{name}.invalid")), ("action", "deny".into())]
            }
            Self::SocksAccess => vec![
                ("src-address", format!("192.0.2.{}/32", 70 + index)),
                ("action", "deny".into()),
            ],
            _ => unreachable!("attributes dispatch restricts this function to private access policy families"),
        }
    }

    /// Isolate policy selectors and documentation-range addresses from interface fixtures.
    fn policy_attributes(self, name: String, index: usize) -> Vec<(&'static str, String)> {
        match self {
            Self::IpPool => vec![
                ("name", name),
                (
                    "ranges",
                    format!("192.0.2.{}-192.0.2.{}", 20 + index * 2, 21 + index * 2),
                ),
            ],
            Self::AddressList => vec![("list", name), ("address", format!("192.0.2.{}", 30 + index))],
            Self::Ipv6AddressList => vec![("list", name), ("address", format!("2001:db8::{}", 30 + index))],
            Self::Dns => vec![
                ("name", format!("{name}.invalid")),
                ("address", format!("192.0.2.{}", 40 + index)),
            ],
            Self::ProxyCache => vec![("dst-host", format!("{name}.invalid")), ("action", "deny".into())],
            Self::Queue => vec![
                ("name", name),
                ("target", format!("192.0.2.{}/32", 50 + index)),
                ("max-limit", "1000000/1000000".into()),
            ],
            _ => unreachable!("attributes dispatch passes only independent policy families"),
        }
    }

    /// Keep configured accounts and profiles independent from active peer fixtures.
    fn ppp_service_attributes(self, name: String, index: usize) -> Vec<(&'static str, String)> {
        let offset = if self == Self::PppSecret { 10 } else { 20 };
        let mut attributes = vec![
            ("name", name),
            ("local-address", "198.51.100.1".into()),
            ("remote-address", format!("198.51.100.{}", offset + index)),
        ];
        if self == Self::PppSecret {
            attributes.push(("service", "pppoe".into()));
        }
        attributes
    }

    /// Server bindings own their name and account reference independently.
    fn static_ppp_attributes(name: String, index: usize) -> Vec<(&'static str, String)> {
        vec![("name", name), ("user", format!("audit-batch-user-{index}"))]
    }

    /// Authentication names and explicit MTU ceilings are stable before negotiation.
    fn ppp_client_attributes(self, name: String, index: usize) -> Vec<(&'static str, String)> {
        let mut values = vec![
            ("name", name),
            ("user", format!("audit-batch-user-{index}")),
            ("max-mtu", "1480".into()),
            ("add-default-route", "no".into()),
        ];
        if self == Self::PppoeClient {
            values.push(("interface", "ether1".into()));
        } else {
            values.push(("connect-to", format!("192.0.2.{}", 200 + index)));
        }
        values
    }
}
