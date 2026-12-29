// SPDX-License-Identifier: MIT OR Apache-2.0

//! `RouterOS` service and package-family print command paths.

/// `RouterOS` print command `/caps-man/aaa/print`.
const SERVICE_CAPS_MAN_AAA_PRINT: &str = "/caps-man/aaa/print";

/// `RouterOS` print command `/caps-man/access-list/print`.
const SERVICE_CAPS_MAN_ACCESS_LIST_PRINT: &str = "/caps-man/access-list/print";

/// `RouterOS` print command `/caps-man/channel/print`.
const SERVICE_CAPS_MAN_CHANNEL_PRINT: &str = "/caps-man/channel/print";

/// `RouterOS` print command `/caps-man/configuration/print`.
const SERVICE_CAPS_MAN_CONFIGURATION_PRINT: &str = "/caps-man/configuration/print";

/// `RouterOS` print command `/caps-man/datapath/print`.
const SERVICE_CAPS_MAN_DATAPATH_PRINT: &str = "/caps-man/datapath/print";

/// `RouterOS` print command `/caps-man/provisioning/print`.
const SERVICE_CAPS_MAN_PROVISIONING_PRINT: &str = "/caps-man/provisioning/print";

/// `RouterOS` print command `/caps-man/rates/print`.
const SERVICE_CAPS_MAN_RATES_PRINT: &str = "/caps-man/rates/print";

/// `RouterOS` print command `/caps-man/security/print`.
const SERVICE_CAPS_MAN_SECURITY_PRINT: &str = "/caps-man/security/print";

/// `RouterOS` print command `/caps-man/manager/print`.
const SERVICE_CAPS_MAN_MANAGER_PRINT: &str = "/caps-man/manager/print";

/// `RouterOS` print command `/caps-man/manager/interface/print`.
const SERVICE_CAPS_MAN_MANAGER_INTERFACE_PRINT: &str = "/caps-man/manager/interface/print";

/// `RouterOS` print command `/certificate/print`.
const SERVICE_CERTIFICATE_PRINT: &str = "/certificate/print";

/// `RouterOS` print command `/certificate/settings/print`.
const SERVICE_CERTIFICATE_SETTINGS_PRINT: &str = "/certificate/settings/print";

/// `RouterOS` print command `/console/settings/print`.
const SERVICE_CONSOLE_SETTINGS_PRINT: &str = "/console/settings/print";

/// `RouterOS` print command `/disk/settings/print`.
const SERVICE_DISK_SETTINGS_PRINT: &str = "/disk/settings/print";

/// `RouterOS` print command `/disk/print`.
const SERVICE_DISK_PRINT: &str = "/disk/print";

/// `RouterOS` print command `/file/print`.
const SERVICE_FILE_PRINT: &str = "/file/print";

/// `RouterOS` print command `/mpls/settings/print`.
const SERVICE_MPLS_SETTINGS_PRINT: &str = "/mpls/settings/print";

/// `RouterOS` print command `/partitions/print`.
const SERVICE_PARTITION_PRINT: &str = "/partitions/print";

/// `RouterOS` print command `/ppp/aaa/print`.
const SERVICE_PPP_AAA_PRINT: &str = "/ppp/aaa/print";

/// `RouterOS` print command `/ppp/profile/print`.
const SERVICE_PPP_PROFILE_PRINT: &str = "/ppp/profile/print";

/// `RouterOS` print command `/radius/incoming/print`.
const SERVICE_RADIUS_INCOMING_PRINT: &str = "/radius/incoming/print";

/// `RouterOS` print commands in this command family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Service {
    /// `/dude/print`.
    Dude,
    /// `/dude/device/print`.
    DudeDevice,
    /// `/dude/service/print`.
    DudeService,
    /// `/dude/device-type/print`.
    DudeDeviceType,
    /// `/dude/notification/print`.
    DudeNotification,
    /// `/dude/probe/print`.
    DudeProbe,
    /// `/dude/settings/print`.
    DudeSettings,
    /// `/mpls/print`.
    Mpls,
    /// `/port/firmware/print`.
    PortFirmware,
    /// `/port/remote-access/print`.
    SerialRemoteAccess,
    /// `/special-login/print` serial login routes.
    SpecialLogin,
    /// `/ppp/l2tp-secret/print`.
    PppL2tpSecret,
    /// `/radius/print`.
    RadiusServer,
    /// `/ppp/secret/print`.
    PppSecret,
    /// `/ppp/active/print`.
    PppActive,
    /// `/certificate/builtin/print`.
    CertificateBuiltin,
    /// `/mpls/interface/print`.
    MplsInterface,
    /// `/mpls/ldp/print`.
    MplsLdp,
    /// `/mpls/ldp/interface/print`.
    MplsLdpInterface,
    /// `/mpls/ldp/neighbor/print`.
    MplsLdpNeighbor,
    /// `/mpls/ldp/local-mapping/print`.
    MplsLdpLocalMapping,
    /// `/mpls/ldp/remote-mapping/print`.
    MplsLdpRemoteMapping,
    /// `/mpls/local-bindings/print`.
    LegacyMplsLocalBindings,
    /// `/mpls/remote-bindings/print`.
    LegacyMplsRemoteBindings,

    /// `/mpls/ldp/accept-filter/print`.
    MplsLdpAcceptFilter,
    /// `/mpls/ldp/advertise-filter/print`.
    MplsLdpAdvertiseFilter,
    /// `/mpls/mangle/print`.
    MplsMangleRule,
    /// `/mpls/traffic-eng/path/print`.
    MplsTrafficEngPath,
    /// `/mpls/traffic-eng/tunnel-path/print` on v6.
    LegacyTrafficEngPath,
    /// `/mpls/traffic-eng/interface/print`.
    MplsTrafficEngInterface,
    /// `/mpls/traffic-eng/tunnel/print` on v7.
    MplsTrafficEngTunnel,
    /// `/interface/traffic-eng/print` on v6.
    LegacyTrafficEngInterface,
    /// `/port/print`.
    Port,
    /// `RouterOS` print command.
    CapsManAaa,
    /// `/caps-man/access-list/print`.
    CapsManAccessList,
    /// `/caps-man/channel/print`.
    CapsManChannel,
    /// `/caps-man/configuration/print`.
    CapsManConfiguration,
    /// `/caps-man/datapath/print`.
    CapsManDatapath,
    /// `/caps-man/provisioning/print`.
    CapsManProvisioning,
    /// `/caps-man/rates/print`.
    CapsManRates,
    /// `/caps-man/security/print`.
    CapsManSecurity,
    /// `RouterOS` print command.
    CapsManManager,
    /// `/caps-man/interface/print` controller interfaces.
    CapsManInterface,
    /// `RouterOS` print command.
    CapsManManagerInterface,
    /// `RouterOS` print command.
    Certificate,
    /// `RouterOS` print command.
    CertificateSettings,
    /// `/certificate/crl/print`.
    CertificateCrl,
    /// `/certificate/scep-server/print`.
    CertificateScepServer,
    /// `/certificate/scep-server/requests/print`.
    CertificateScepRequest,
    /// `/certificate/scep-server/ra/print`.
    CertificateScepRa,
    /// `/certificate/scep-server/otp/print`.
    CertificateScepOtp,
    /// `RouterOS` print command.
    ConsoleSettings,
    /// `RouterOS` print command.
    Disk,
    /// `RouterOS` print command.
    DiskSettings,
    /// `RouterOS` print command.
    File,
    /// `RouterOS` print command.
    MplsSettings,
    /// `RouterOS` print command.
    Partition,
    /// `RouterOS` print command.
    PppAaa,
    /// `RouterOS` print command.
    PppProfile,
    /// `RouterOS` print command.
    RadiusIncoming,
}

impl Service {
    /// All command variants in generated order.
    pub const ALL: &[Self] = &[
        Self::Dude,
        Self::DudeDevice,
        Self::DudeService,
        Self::DudeDeviceType,
        Self::DudeNotification,
        Self::DudeProbe,
        Self::DudeSettings,
        Self::Mpls,
        Self::PortFirmware,
        Self::SerialRemoteAccess,
        Self::SpecialLogin,
        Self::PppL2tpSecret,
        Self::RadiusServer,
        Self::PppSecret,
        Self::PppActive,
        Self::CertificateBuiltin,
        Self::MplsInterface,
        Self::MplsLdp,
        Self::MplsLdpInterface,
        Self::MplsLdpNeighbor,
        Self::MplsLdpLocalMapping,
        Self::MplsLdpRemoteMapping,
        Self::LegacyMplsLocalBindings,
        Self::LegacyMplsRemoteBindings,
        Self::MplsLdpAcceptFilter,
        Self::MplsLdpAdvertiseFilter,
        Self::MplsMangleRule,
        Self::MplsTrafficEngPath,
        Self::LegacyTrafficEngPath,
        Self::MplsTrafficEngInterface,
        Self::MplsTrafficEngTunnel,
        Self::LegacyTrafficEngInterface,
        Self::Port,
        Self::CapsManAaa,
        Self::CapsManAccessList,
        Self::CapsManChannel,
        Self::CapsManConfiguration,
        Self::CapsManDatapath,
        Self::CapsManProvisioning,
        Self::CapsManRates,
        Self::CapsManSecurity,
        Self::CapsManManager,
        Self::CapsManInterface,
        Self::CapsManManagerInterface,
        Self::Certificate,
        Self::CertificateSettings,
        Self::CertificateCrl,
        Self::CertificateScepServer,
        Self::CertificateScepRequest,
        Self::CertificateScepRa,
        Self::CertificateScepOtp,
        Self::ConsoleSettings,
        Self::Disk,
        Self::DiskSettings,
        Self::File,
        Self::MplsSettings,
        Self::Partition,
        Self::PppAaa,
        Self::PppProfile,
        Self::RadiusIncoming,
    ];

    /// Return the `RouterOS` API command path.
    pub const fn as_path(self) -> &'static str {
        match self {
            Self::Dude => "/dude/print",
            Self::DudeDevice => "/dude/device/print",
            Self::DudeService => "/dude/service/print",
            Self::DudeDeviceType => "/dude/device-type/print",
            Self::DudeNotification => "/dude/notification/print",
            Self::DudeProbe => "/dude/probe/print",
            Self::DudeSettings => "/dude/settings/print",
            Self::Mpls => "/mpls/print",
            Self::SerialRemoteAccess => "/port/remote-access/print",
            Self::SpecialLogin => "/special-login/print",
            Self::PortFirmware => "/port/firmware/print",
            Self::PppL2tpSecret => "/ppp/l2tp-secret/print",
            Self::RadiusServer => "/radius/print",
            Self::PppSecret => "/ppp/secret/print",
            Self::PppActive => "/ppp/active/print",
            Self::CertificateBuiltin => "/certificate/builtin/print",
            Self::MplsInterface => "/mpls/interface/print",
            Self::MplsLdp => "/mpls/ldp/print",
            Self::MplsLdpInterface => "/mpls/ldp/interface/print",
            Self::MplsLdpNeighbor => "/mpls/ldp/neighbor/print",
            Self::MplsLdpLocalMapping => "/mpls/ldp/local-mapping/print",
            Self::MplsLdpRemoteMapping => "/mpls/ldp/remote-mapping/print",
            Self::LegacyMplsLocalBindings => "/mpls/local-bindings/print",
            Self::LegacyMplsRemoteBindings => "/mpls/remote-bindings/print",

            Self::MplsLdpAcceptFilter => "/mpls/ldp/accept-filter/print",
            Self::MplsLdpAdvertiseFilter => "/mpls/ldp/advertise-filter/print",
            Self::MplsMangleRule => "/mpls/mangle/print",
            Self::MplsTrafficEngPath => "/mpls/traffic-eng/path/print",
            Self::LegacyTrafficEngPath => "/mpls/traffic-eng/tunnel-path/print",
            Self::MplsTrafficEngInterface => "/mpls/traffic-eng/interface/print",
            Self::MplsTrafficEngTunnel => "/mpls/traffic-eng/tunnel/print",
            Self::LegacyTrafficEngInterface => "/interface/traffic-eng/print",
            Self::Port => "/port/print",
            Self::CapsManAaa => SERVICE_CAPS_MAN_AAA_PRINT,
            Self::CapsManAccessList => SERVICE_CAPS_MAN_ACCESS_LIST_PRINT,
            Self::CapsManChannel => SERVICE_CAPS_MAN_CHANNEL_PRINT,
            Self::CapsManConfiguration => SERVICE_CAPS_MAN_CONFIGURATION_PRINT,
            Self::CapsManDatapath => SERVICE_CAPS_MAN_DATAPATH_PRINT,
            Self::CapsManProvisioning => SERVICE_CAPS_MAN_PROVISIONING_PRINT,
            Self::CapsManRates => SERVICE_CAPS_MAN_RATES_PRINT,
            Self::CapsManSecurity => SERVICE_CAPS_MAN_SECURITY_PRINT,
            Self::CapsManManager => SERVICE_CAPS_MAN_MANAGER_PRINT,
            Self::CapsManInterface => "/caps-man/interface/print",
            Self::CapsManManagerInterface => SERVICE_CAPS_MAN_MANAGER_INTERFACE_PRINT,
            Self::Certificate => SERVICE_CERTIFICATE_PRINT,
            Self::CertificateSettings => SERVICE_CERTIFICATE_SETTINGS_PRINT,
            Self::CertificateCrl => "/certificate/crl/print",
            Self::CertificateScepServer => "/certificate/scep-server/print",
            Self::CertificateScepRequest => "/certificate/scep-server/requests/print",
            Self::CertificateScepRa => "/certificate/scep-server/ra/print",
            Self::CertificateScepOtp => "/certificate/scep-server/otp/print",
            Self::ConsoleSettings => SERVICE_CONSOLE_SETTINGS_PRINT,
            Self::Disk => SERVICE_DISK_PRINT,
            Self::DiskSettings => SERVICE_DISK_SETTINGS_PRINT,
            Self::File => SERVICE_FILE_PRINT,
            Self::MplsSettings => SERVICE_MPLS_SETTINGS_PRINT,
            Self::Partition => SERVICE_PARTITION_PRINT,
            Self::PppAaa => SERVICE_PPP_AAA_PRINT,
            Self::PppProfile => SERVICE_PPP_PROFILE_PRINT,
            Self::RadiusIncoming => SERVICE_RADIUS_INCOMING_PRINT,
        }
    }
}

mikrotik_common::impl_command_display!(Service);
