// SPDX-License-Identifier: MIT OR Apache-2.0

//! Concrete service response models for offline native replay.

use mikrotik_types::api::service::CapsManAaa;
use mikrotik_types::api::service::CapsManAccessList;
use mikrotik_types::api::service::CapsManChannel;
use mikrotik_types::api::service::CapsManConfiguration;
use mikrotik_types::api::service::CapsManDatapath;
use mikrotik_types::api::service::CapsManInterface;
use mikrotik_types::api::service::CapsManManager;
use mikrotik_types::api::service::CapsManManagerInterface;
use mikrotik_types::api::service::CapsManProvisioning;
use mikrotik_types::api::service::CapsManRates;
use mikrotik_types::api::service::CapsManSecurity;
use mikrotik_types::api::service::Certificate;
use mikrotik_types::api::service::CertificateBuiltin;
use mikrotik_types::api::service::CertificateCrl;
use mikrotik_types::api::service::CertificateScepOtp;
use mikrotik_types::api::service::CertificateScepRa;
use mikrotik_types::api::service::CertificateScepRequest;
use mikrotik_types::api::service::CertificateScepServer;
use mikrotik_types::api::service::CertificateSettings;
use mikrotik_types::api::service::ConsoleSettings;
use mikrotik_types::api::service::Disk;
use mikrotik_types::api::service::DiskFormatProgress;
use mikrotik_types::api::service::DiskScanResponse;
use mikrotik_types::api::service::DiskSettings;
use mikrotik_types::api::service::DiskTestProgress;
use mikrotik_types::api::service::DiskTraffic;
use mikrotik_types::api::service::Dude;
use mikrotik_types::api::service::DudeDevice;
use mikrotik_types::api::service::DudeDeviceType;
use mikrotik_types::api::service::DudeNotification;
use mikrotik_types::api::service::DudeProbe;
use mikrotik_types::api::service::DudeService;
use mikrotik_types::api::service::DudeSettings;
use mikrotik_types::api::service::File;
use mikrotik_types::api::service::Mpls;
use mikrotik_types::api::service::MplsInterface;
use mikrotik_types::api::service::MplsLdp;
use mikrotik_types::api::service::MplsLdpAcceptFilter;
use mikrotik_types::api::service::MplsLdpAdvertiseFilter;
use mikrotik_types::api::service::MplsLdpInterface;
use mikrotik_types::api::service::MplsLdpNeighbor;
use mikrotik_types::api::service::MplsLocalMapping;
use mikrotik_types::api::service::MplsMangleRule;
use mikrotik_types::api::service::MplsRemoteMapping;
use mikrotik_types::api::service::MplsSettings;
use mikrotik_types::api::service::MplsTrafficEngInterface;
use mikrotik_types::api::service::MplsTrafficEngPath;
use mikrotik_types::api::service::Partition;
use mikrotik_types::api::service::Port;
use mikrotik_types::api::service::PortFirmware;
use mikrotik_types::api::service::PppAaa;
use mikrotik_types::api::service::PppActive;
use mikrotik_types::api::service::PppL2tpSecret;
use mikrotik_types::api::service::PppProfile;
use mikrotik_types::api::service::PppSecret;
use mikrotik_types::api::service::RadiusIncoming;
use mikrotik_types::api::service::RadiusServer;
use mikrotik_types::api::service::SerialRemoteAccess;
use mikrotik_types::api::service::SpecialLogin;
use mikrotik_types::api::service::TrafficEngineeringTunnel;

use super::Entry;
use super::entry;

/// Return the concrete endpoint/model decoder registrations for this section.
pub(super) fn entries() -> Vec<Entry> {
    vec![
        entry::<CapsManInterface>(
            "/caps-man/actual-interface-configuration/print",
            "service.caps-man-interface",
        ),
        entry::<CapsManInterface>("/caps-man/interface/print", "service.caps-man-interface"),
        entry::<CertificateBuiltin>("/certificate/builtin/print", "service.certificate-builtin"),
        entry::<MplsInterface>("/mpls/interface/print", "service.mpls-interface"),
        entry::<MplsLdp>("/mpls/ldp/print", "service.mpls-ldp"),
        entry::<Port>("/port/print", "service.port"),
        entry::<PppSecret>("/ppp/secret/print", "service.ppp-secret"),
        entry::<CapsManChannel>("/caps-man/channel/print", "service.caps-man-channel"),
        entry::<CapsManDatapath>("/caps-man/datapath/print", "service.caps-man-datapath"),
        entry::<CapsManSecurity>("/caps-man/security/print", "service.caps-man-security"),
        entry::<CapsManRates>("/caps-man/rates/print", "service.caps-man-rates"),
        entry::<CapsManConfiguration>("/caps-man/configuration/print", "service.caps-man-configuration"),
        entry::<CapsManAccessList>("/caps-man/access-list/print", "service.caps-man-access-list"),
        entry::<CapsManProvisioning>("/caps-man/provisioning/print", "service.caps-man-provisioning"),
        entry::<CertificateScepServer>("/certificate/scep-server/print", "service.certificate-scep-server"),
        entry::<CertificateScepRequest>(
            "/certificate/scep-server/requests/print",
            "service.certificate-scep-request",
        ),
        entry::<CertificateScepRa>("/certificate/scep-server/ra/print", "service.certificate-scep-ra"),
        entry::<CertificateScepOtp>("/certificate/scep-server/otp/print", "service.certificate-scep-otp"),
        entry::<CertificateCrl>("/certificate/crl/print", "service.certificate-crl"),
        entry::<Dude>("/dude/print", "service.dude"),
        entry::<DudeDeviceType>("/dude/device-type/print", "service.dude-device-type"),
        entry::<DudeNotification>("/dude/notification/print", "service.dude-notification"),
        entry::<DudeProbe>("/dude/probe/print", "service.dude-probe"),
        entry::<DudeDevice>("/dude/device/print", "service.dude-device"),
        entry::<DudeService>("/dude/service/print", "service.dude-service"),
        entry::<DudeSettings>("/dude/settings/print", "service.dude-settings"),
        entry::<Mpls>("/mpls/print", "service.mpls"),
        entry::<PortFirmware>("/port/firmware/print", "service.port-firmware"),
        entry::<MplsLdpNeighbor>("/mpls/ldp/neighbor/print", "service.mpls-ldp-neighbor"),
        entry::<MplsLocalMapping>("/mpls/ldp/local-mapping/print", "service.mpls-local-mapping"),
        entry::<MplsRemoteMapping>("/mpls/ldp/remote-mapping/print", "service.mpls-remote-mapping"),
        entry::<MplsLdpInterface>("/mpls/ldp/interface/print", "service.mpls-ldp-interface"),
        entry::<MplsLdpAcceptFilter>("/mpls/ldp/accept-filter/print", "service.mpls-ldp-accept-filter"),
        entry::<MplsLdpAdvertiseFilter>("/mpls/ldp/advertise-filter/print", "service.mpls-ldp-advertise-filter"),
        entry::<MplsMangleRule>("/mpls/mangle/print", "service.mpls-mangle-rule"),
        entry::<PppActive>("/ppp/active/print", "service.ppp-active"),
        entry::<SerialRemoteAccess>("/port/remote-access/print", "service.serial-remote-access"),
        entry::<SpecialLogin>("/special-login/print", "service.special-login"),
        entry::<MplsTrafficEngInterface>(
            "/mpls/traffic-eng/interface/print",
            "service.mpls-traffic-eng-interface",
        ),
        entry::<TrafficEngineeringTunnel>("/mpls/traffic-eng/tunnel/print", "service.traffic-engineering-tunnel"),
        entry::<TrafficEngineeringTunnel>("/interface/traffic-eng/print", "service.traffic-engineering-tunnel"),
        entry::<MplsTrafficEngPath>("/mpls/traffic-eng/path/print", "service.mpls-traffic-eng-path"),
        entry::<CapsManAaa>("/caps-man/aaa/print", "service.caps-man-aaa"),
        entry::<CapsManManager>("/caps-man/manager/print", "service.caps-man-manager"),
        entry::<CapsManManagerInterface>(
            "/caps-man/manager/interface/print",
            "service.caps-man-manager-interface",
        ),
        entry::<Certificate>("/certificate/print", "service.certificate"),
        entry::<CertificateSettings>("/certificate/settings/print", "service.certificate-settings"),
        entry::<ConsoleSettings>("/console/settings/print", "service.console-settings"),
        entry::<DiskSettings>("/disk/settings/print", "service.disk-settings"),
        entry::<DiskTraffic>("/disk/monitor-traffic", "service.disk-traffic"),
        entry::<DiskScanResponse>("/disk/scan", "service.disk-scan-response"),
        entry::<DiskTestProgress>("/disk/test", "service.disk-test-progress"),
        entry::<Disk>("/disk/print", "service.disk"),
        entry::<DiskFormatProgress>("/disk/format", "service.disk-format-progress"),
        entry::<DiskFormatProgress>("/disk/format-drive", "service.disk-format-progress"),
        entry::<File>("/file/print", "service.file"),
        entry::<MplsSettings>("/mpls/settings/print", "service.mpls-settings"),
        entry::<Partition>("/partitions/print", "service.partition"),
        entry::<PppAaa>("/ppp/aaa/print", "service.ppp-aaa"),
        entry::<PppProfile>("/ppp/profile/print", "service.ppp-profile"),
        entry::<PppL2tpSecret>("/ppp/l2tp-secret/print", "service.ppp-l2tp-secret"),
        entry::<RadiusIncoming>("/radius/incoming/print", "service.radius-incoming"),
        entry::<RadiusServer>("/radius/print", "service.radius-server"),
    ]
}

#[cfg(test)]
mod tests {
    use core::any::type_name;

    use super::*;

    #[test]
    fn ldp_bindings_use_the_concrete_replay_models() {
        for (command, model) in [
            ("/mpls/ldp/neighbor/print", type_name::<MplsLdpNeighbor>()),
            ("/mpls/ldp/local-mapping/print", type_name::<MplsLocalMapping>()),
            ("/mpls/ldp/remote-mapping/print", type_name::<MplsRemoteMapping>()),
        ] {
            assert!(super::super::known(command, model));
        }
    }
}
