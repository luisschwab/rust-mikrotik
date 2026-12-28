// SPDX-License-Identifier: MIT OR Apache-2.0

//! Focused software resource and dependent-profile contract recipes.
pub(in crate::schema_audit::menu_batch) mod community_lists;
pub(in crate::schema_audit::menu_batch) mod dude;
mod mpls;
pub(in crate::schema_audit::menu_batch) mod ospf;
pub(in crate::schema_audit::menu_batch) mod routing;
mod serial;
use super::MenuFamily;
impl MenuFamily {
    /// Resource contracts whose recipes live in this focused module.
    pub(super) const fn is_software_resource(self) -> bool {
        matches!(
            self,
            Self::DudeDevice
                | Self::DudeService
                | Self::DudeDeviceType
                | Self::DudeNotification
                | Self::DudeProbe
                | Self::NtpKey
                | Self::CommunityList
                | Self::LargeCommunityList
                | Self::ExtendedCommunityList
                | Self::OspfInterfaceTemplate
                | Self::OspfRange
                | Self::OspfStaticNeighbor
                | Self::LegacyOspfNetwork
                | Self::LegacyOspfNbmaNeighbor
                | Self::LegacyRipNetwork
                | Self::BgpVpn
                | Self::BgpEvpn
                | Self::KidControlDevice
                | Self::BgpVpls
                | Self::TmpfsDisk
                | Self::Dot1xServer
                | Self::CertificateTemplate
                | Self::RipInstance
                | Self::PimInstance
                | Self::RipInterfaceTemplate
                | Self::PimInterfaceTemplate
                | Self::PimStaticRp
                | Self::Rpki
                | Self::RipStaticNeighbor
                | Self::PimBsrCandidate
                | Self::PimRpCandidate
                | Self::OspfInstance
                | Self::OspfArea
                | Self::ScriptEnvironment
                | Self::ScepRa
                | Self::SpecialLogin
                | Self::SystemConsole
                | Self::SerialRemoteAccess
                | Self::MplsTeInterface
                | Self::MplsTeTunnel
                | Self::LegacyTeInterface
                | Self::RomonPort
                | Self::MplsInterface
                | Self::MplsLdpInterface
                | Self::MplsAcceptFilter
                | Self::MplsAdvertiseFilter
                | Self::MplsMangle
                | Self::MplsTePath
                | Self::LegacyTePath
                | Self::MplsLdpNeighbor
                | Self::MplsLocalMapping
                | Self::MplsRemoteMapping
                | Self::LegacyMplsLocalBinding
                | Self::LegacyMplsRemoteBinding
        )
    }

    /// Required operands for disposable, isolated software resources.
    pub(super) fn software_attributes(self, name: String, index: usize) -> Vec<(&'static str, String)> {
        match self {
            family if community_lists::matches(family) => community_lists::attributes(family, name, index),
            family if ospf::matches(family) => ospf::attributes(family, index),
            family if routing::matches(family) => routing::attributes(family, name, index),
            family if dude::matches(family) => vec![("name", name)],
            Self::NtpKey => ntp_key_attributes(index),
            Self::ScriptEnvironment => environment_attributes(index),
            Self::ScepRa => scep_ra_attributes(name),
            Self::SpecialLogin | Self::SystemConsole => serial::attributes(self, name, index),
            family if mpls::matches(family) => mpls::attributes(family, name, index),
            Self::MplsInterface | Self::MplsLdpInterface => mpls::interface_attributes(self, index),
            Self::MplsAcceptFilter | Self::MplsAdvertiseFilter => vec![
                ("comment", name),
                (
                    "prefix",
                    if index == 0 { "192.0.2.0/24" } else { "198.51.100.0/24" }.into(),
                ),
                ("neighbor", "192.0.2.200".into()),
                (
                    if self == Self::MplsAcceptFilter {
                        "accept"
                    } else {
                        "advertise"
                    },
                    "no".into(),
                ),
            ],
            Self::MplsMangle => vec![
                ("comment", name),
                ("chain", "forward".into()),
                ("exp", index.to_string()),
                ("set-exp", (index + 1).to_string()),
            ],
            Self::MplsTePath | Self::LegacyTePath => vec![
                ("name", name),
                ("use-cspf", "yes".into()),
                ("hops", format!("192.0.2.{}:strict", 200 + index)),
            ],
            Self::MplsTeInterface => vec![
                ("interface", if index == 0 { "ether2" } else { "ether1" }.into()),
                ("bandwidth", "1000000".into()),
            ],
            Self::RomonPort => vec![
                ("interface", if index == 0 { "ether2" } else { "ether1" }.into()),
                ("cost", "100".into()),
                ("forbid", "yes".into()),
            ],
            Self::MplsTeTunnel => vec![("name", name), ("to-address", format!("192.0.2.{}", 200 + index))],
            Self::LegacyTeInterface => vec![
                ("name", name),
                ("from-address", "192.0.2.1".into()),
                ("to-address", format!("192.0.2.{}", 200 + index)),
            ],
            Self::SerialRemoteAccess => vec![
                ("ip-port", (35000 + index).to_string()),
                (
                    "remote-addresses",
                    format!("192.0.2.{}-192.0.2.{}", 10 + index * 10, 12 + index * 10),
                ),
            ],
            Self::BgpVpn => vec![
                ("name", name),
                ("route-distinguisher", format!("64512:{}", 40 + index)),
                ("label-allocation-policy", "per-vrf".into()),
                ("vrf", "main".into()),
                ("instance", "audit-batch-bgp-vpn-parent".into()),
            ],
            Self::BgpEvpn => vec![
                ("name", name),
                ("rd", format!("64512:{}", 60 + index)),
                ("vni", (4100 + index).to_string()),
                ("instance", "audit-batch-bgp-evpn-parent".into()),
            ],
            Self::KidControlDevice => vec![
                ("name", name),
                ("user", "audit-batch-kid-device-parent".into()),
                ("mac-address", format!("02:00:00:54:20:{:02X}", index + 1)),
            ],
            Self::BgpVpls => vec![
                ("name", name),
                ("rd", format!("64512:{}", 20 + index)),
                ("site-id", (index + 1).to_string()),
            ],
            Self::TmpfsDisk => vec![
                ("slot", name),
                ("type", "tmpfs".into()),
                ("tmpfs-max-size", "16000000".into()),
            ],
            Self::Dot1xServer => vec![
                ("interface", if index == 0 { "ether2" } else { "ether1" }.into()),
                ("auth-timeout", "1m".into()),
            ],
            Self::CertificateTemplate => vec![
                ("name", name),
                ("common-name", format!("audit-{index}.invalid")),
                ("days-valid", "365".into()),
            ],
            _ => unreachable!("parent recipe dispatches only software resource contracts"),
        }
    }
}

/// Loopback enrollment endpoints cannot contact an external certificate authority.
fn scep_ra_attributes(name: String) -> Vec<(&'static str, String)> {
    vec![
        ("name", name.clone()),
        ("template", "audit-batch-scep-ra-template".into()),
        ("server-url", "http://127.0.0.1/audit-scep-unavailable".into()),
        ("ra-path", name),
    ]
}

/// Private numeric keys remain unreferenced by NTP clients and servers.
fn ntp_key_attributes(index: usize) -> Vec<(&'static str, String)> {
    vec![
        ("key-id", (4300 + index).to_string()),
        ("key-val", format!("audit-public-fixture-key-{index}")),
    ]
}

/// Distinct private variables are seeded by the scripting constructor.
fn environment_attributes(index: usize) -> Vec<(&'static str, String)> {
    vec![
        ("name", format!("auditBatchEnvironment{index}")),
        ("value", format!("audit-value-{index}")),
    ]
}
