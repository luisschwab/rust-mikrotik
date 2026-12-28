// SPDX-License-Identifier: MIT OR Apache-2.0

//! Typed dispatch for unbound radio and modem configuration profiles.

use mikrotik_types::api::interface::BridgeCaleaRule;
use mikrotik_types::api::interface::BridgeFilter;
use mikrotik_types::api::interface::BridgeNat;
use mikrotik_types::api::interface::Dot1xServer;
use mikrotik_types::api::interface::LteApn;
use mikrotik_types::api::interface::SerialPppClientInterface;
use mikrotik_types::api::interface::SerialPppServerInterface;
use mikrotik_types::api::interface::WifiAaaProfile;
use mikrotik_types::api::interface::WifiChannelProfile;
use mikrotik_types::api::interface::WifiConfigurationProfile;
use mikrotik_types::api::interface::WifiDatapathProfile;
use mikrotik_types::api::interface::WifiInterface;
use mikrotik_types::api::interface::WifiInterworkingProfile;
use mikrotik_types::api::interface::WifiSecurityProfile;
use mikrotik_types::api::interface::WifiSteeringProfile;
use mikrotik_types::api::interface::WirelessAccessList;
use mikrotik_types::api::interface::WirelessChannel;
use mikrotik_types::api::interface::WirelessConnectList;
use mikrotik_types::api::ip::FirewallCaleaRule;
use mikrotik_types::api::ip::HotspotWalledGarden;
use mikrotik_types::api::ip::HotspotWalledGardenIpRule;
use mikrotik_types::api::ip::IpsecPskKey;
use mikrotik_types::api::ip::IpsecRsaKey;
use mikrotik_types::api::ip::Ipv6NdPrefix;
use mikrotik_types::api::ip::KidControlDevice;
use mikrotik_types::api::ip::ProxyAccess;
use mikrotik_types::api::ip::ProxyDirectRule;
use mikrotik_types::api::ip::SocksAccess;
use mikrotik_types::api::routing::BgpEvpn;
use mikrotik_types::api::routing::BgpVpls;
use mikrotik_types::api::routing::BgpVpn;
use mikrotik_types::api::routing::PimsmBsrCandidate;
use mikrotik_types::api::routing::PimsmBsrRpCandidate;
use mikrotik_types::api::routing::PimsmInstance;
use mikrotik_types::api::routing::PimsmInterfaceTemplate;
use mikrotik_types::api::routing::RoutingCommunityList;
use mikrotik_types::api::routing::RoutingExtendedCommunityList;
use mikrotik_types::api::routing::RoutingId;
use mikrotik_types::api::routing::RoutingLargeCommunityList;
use mikrotik_types::api::routing::RoutingOspfArea;
use mikrotik_types::api::routing::RoutingOspfAreaRange;
use mikrotik_types::api::routing::RoutingOspfInstance;
use mikrotik_types::api::routing::RoutingOspfInterfaceTemplate;
use mikrotik_types::api::routing::RoutingOspfNbmaNeighborV6;
use mikrotik_types::api::routing::RoutingOspfNetworkV6;
use mikrotik_types::api::routing::RoutingOspfStaticNeighbor;
use mikrotik_types::api::routing::RoutingPimsmStaticRp;
use mikrotik_types::api::routing::RoutingRipInstance;
use mikrotik_types::api::routing::RoutingRipInterfaceTemplate;
use mikrotik_types::api::routing::RoutingRipKey;
use mikrotik_types::api::routing::RoutingRipNetworkV6;
use mikrotik_types::api::routing::RoutingRipStaticNeighbor;
use mikrotik_types::api::routing::RoutingRpki;
use mikrotik_types::api::service::CapsManChannel;
use mikrotik_types::api::service::CapsManConfiguration;
use mikrotik_types::api::service::CapsManDatapath;
use mikrotik_types::api::service::CapsManRates;
use mikrotik_types::api::service::CapsManSecurity;
use mikrotik_types::api::service::Certificate;
use mikrotik_types::api::service::CertificateScepRa;
use mikrotik_types::api::service::Disk;
use mikrotik_types::api::service::DudeDevice;
use mikrotik_types::api::service::DudeDeviceType;
use mikrotik_types::api::service::DudeNotification;
use mikrotik_types::api::service::DudeProbe;
use mikrotik_types::api::service::DudeService;
use mikrotik_types::api::service::MplsInterface;
use mikrotik_types::api::service::MplsLdpAcceptFilter;
use mikrotik_types::api::service::MplsLdpAdvertiseFilter;
use mikrotik_types::api::service::MplsLdpInterface;
use mikrotik_types::api::service::MplsLdpNeighbor;
use mikrotik_types::api::service::MplsLocalMapping;
use mikrotik_types::api::service::MplsMangleRule;
use mikrotik_types::api::service::MplsRemoteMapping;
use mikrotik_types::api::service::MplsTrafficEngInterface;
use mikrotik_types::api::service::MplsTrafficEngPath;
use mikrotik_types::api::service::SerialRemoteAccess;
use mikrotik_types::api::service::SpecialLogin;
use mikrotik_types::api::service::TrafficEngineeringTunnel;
use mikrotik_types::api::system::NtpKey;
use mikrotik_types::api::system::ScriptEnvironment;
use mikrotik_types::api::system::SystemConsole;
use mikrotik_types::api::tool::RomonPort;

use super::FamilyRequest;
use super::FamilyResult;
use super::execute;
use crate::schema_audit::menu_batch::MenuFamily;

/// The parent dispatch passes only the profile variants matched below.
pub(super) async fn run(request: &FamilyRequest<'_>) -> FamilyResult {
    match request.family {
        MenuFamily::IpsecRsaKey | MenuFamily::LegacyIpsecRsaKey => Box::pin(execute::<IpsecRsaKey>(request)).await,
        MenuFamily::IpsecPskKey => Box::pin(execute::<IpsecPskKey>(request)).await,
        MenuFamily::DudeDevice => Box::pin(execute::<DudeDevice>(request)).await,
        MenuFamily::DudeService => Box::pin(execute::<DudeService>(request)).await,
        MenuFamily::DudeDeviceType => Box::pin(execute::<DudeDeviceType>(request)).await,
        MenuFamily::DudeNotification => Box::pin(execute::<DudeNotification>(request)).await,
        MenuFamily::DudeProbe => Box::pin(execute::<DudeProbe>(request)).await,

        MenuFamily::NtpKey => Box::pin(execute::<NtpKey>(request)).await,
        MenuFamily::OspfInterfaceTemplate => Box::pin(execute::<RoutingOspfInterfaceTemplate>(request)).await,
        MenuFamily::OspfRange => Box::pin(execute::<RoutingOspfAreaRange>(request)).await,
        MenuFamily::OspfStaticNeighbor => Box::pin(execute::<RoutingOspfStaticNeighbor>(request)).await,
        MenuFamily::LegacyOspfNetwork => Box::pin(execute::<RoutingOspfNetworkV6>(request)).await,
        MenuFamily::LegacyOspfNbmaNeighbor => Box::pin(execute::<RoutingOspfNbmaNeighborV6>(request)).await,
        MenuFamily::LegacyRipNetwork => Box::pin(execute::<RoutingRipNetworkV6>(request)).await,
        MenuFamily::RipInstance => Box::pin(execute::<RoutingRipInstance>(request)).await,
        MenuFamily::PimInstance => Box::pin(execute::<PimsmInstance>(request)).await,
        MenuFamily::RipInterfaceTemplate => Box::pin(execute::<RoutingRipInterfaceTemplate>(request)).await,
        MenuFamily::PimInterfaceTemplate => Box::pin(execute::<PimsmInterfaceTemplate>(request)).await,
        MenuFamily::PimStaticRp => Box::pin(execute::<RoutingPimsmStaticRp>(request)).await,
        MenuFamily::Rpki => Box::pin(execute::<RoutingRpki>(request)).await,
        MenuFamily::RipStaticNeighbor => Box::pin(execute::<RoutingRipStaticNeighbor>(request)).await,
        MenuFamily::PimBsrCandidate => Box::pin(execute::<PimsmBsrCandidate>(request)).await,
        MenuFamily::PimRpCandidate => Box::pin(execute::<PimsmBsrRpCandidate>(request)).await,
        MenuFamily::OspfInstance => Box::pin(execute::<RoutingOspfInstance>(request)).await,
        MenuFamily::OspfArea => Box::pin(execute::<RoutingOspfArea>(request)).await,
        MenuFamily::ScepRa => Box::pin(execute::<CertificateScepRa>(request)).await,
        MenuFamily::SpecialLogin => Box::pin(execute::<SpecialLogin>(request)).await,
        MenuFamily::ScriptEnvironment => Box::pin(execute::<ScriptEnvironment>(request)).await,
        MenuFamily::SystemConsole => Box::pin(execute::<SystemConsole>(request)).await,
        MenuFamily::MplsLdpNeighbor => Box::pin(execute::<MplsLdpNeighbor>(request)).await,
        MenuFamily::MplsLocalMapping => Box::pin(execute::<MplsLocalMapping>(request)).await,
        MenuFamily::MplsRemoteMapping => Box::pin(execute::<MplsRemoteMapping>(request)).await,
        MenuFamily::LegacyMplsLocalBinding => Box::pin(execute::<MplsLocalMapping>(request)).await,
        MenuFamily::LegacyMplsRemoteBinding => Box::pin(execute::<MplsRemoteMapping>(request)).await,

        MenuFamily::MplsInterface => Box::pin(execute::<MplsInterface>(request)).await,
        MenuFamily::MplsLdpInterface => Box::pin(execute::<MplsLdpInterface>(request)).await,
        MenuFamily::MplsAcceptFilter => Box::pin(execute::<MplsLdpAcceptFilter>(request)).await,
        MenuFamily::MplsAdvertiseFilter => Box::pin(execute::<MplsLdpAdvertiseFilter>(request)).await,
        MenuFamily::MplsMangle => Box::pin(execute::<MplsMangleRule>(request)).await,
        MenuFamily::MplsTePath => Box::pin(execute::<MplsTrafficEngPath>(request)).await,
        MenuFamily::LegacyTePath => Box::pin(execute::<MplsTrafficEngPath>(request)).await,

        MenuFamily::MplsTeInterface => Box::pin(execute::<MplsTrafficEngInterface>(request)).await,
        MenuFamily::MplsTeTunnel | MenuFamily::LegacyTeInterface => {
            Box::pin(execute::<TrafficEngineeringTunnel>(request)).await
        }
        MenuFamily::RomonPort => Box::pin(execute::<RomonPort>(request)).await,
        MenuFamily::SerialRemoteAccess => Box::pin(execute::<SerialRemoteAccess>(request)).await,
        MenuFamily::CommunityList => Box::pin(execute::<RoutingCommunityList>(request)).await,
        MenuFamily::LargeCommunityList => Box::pin(execute::<RoutingLargeCommunityList>(request)).await,
        MenuFamily::ExtendedCommunityList => Box::pin(execute::<RoutingExtendedCommunityList>(request)).await,
        MenuFamily::BgpVpn => Box::pin(execute::<BgpVpn>(request)).await,
        MenuFamily::BgpEvpn => Box::pin(execute::<BgpEvpn>(request)).await,
        MenuFamily::KidControlDevice => Box::pin(execute::<KidControlDevice>(request)).await,
        MenuFamily::BgpVpls => Box::pin(execute::<BgpVpls>(request)).await,
        MenuFamily::TmpfsDisk => Box::pin(execute::<Disk>(request)).await,
        MenuFamily::Dot1xServer => Box::pin(execute::<Dot1xServer>(request)).await,
        MenuFamily::CertificateTemplate => Box::pin(execute::<Certificate>(request)).await,
        MenuFamily::RoutingId => Box::pin(execute::<RoutingId>(request)).await,
        MenuFamily::RipKey => Box::pin(execute::<RoutingRipKey>(request)).await,
        MenuFamily::NdPrefix => Box::pin(execute::<Ipv6NdPrefix>(request)).await,
        MenuFamily::SerialPppClient => Box::pin(execute::<SerialPppClientInterface>(request)).await,
        MenuFamily::SerialPppServer => Box::pin(execute::<SerialPppServerInterface>(request)).await,
        MenuFamily::WifiInterface => Box::pin(execute::<WifiInterface>(request)).await,
        MenuFamily::WirelessAccessList => Box::pin(execute::<WirelessAccessList>(request)).await,
        MenuFamily::WirelessConnectList => Box::pin(execute::<WirelessConnectList>(request)).await,
        MenuFamily::WirelessChannel => Box::pin(execute::<WirelessChannel>(request)).await,
        MenuFamily::WifiChannel => Box::pin(execute::<WifiChannelProfile>(request)).await,
        MenuFamily::WifiDatapath => Box::pin(execute::<WifiDatapathProfile>(request)).await,
        MenuFamily::WifiConfiguration => Box::pin(execute::<WifiConfigurationProfile>(request)).await,
        MenuFamily::WifiSecurity => Box::pin(execute::<WifiSecurityProfile>(request)).await,
        MenuFamily::WifiAaa => Box::pin(execute::<WifiAaaProfile>(request)).await,
        MenuFamily::WifiSteering => Box::pin(execute::<WifiSteeringProfile>(request)).await,
        MenuFamily::WifiInterworking => Box::pin(execute::<WifiInterworkingProfile>(request)).await,
        MenuFamily::CapsManChannel => Box::pin(execute::<CapsManChannel>(request)).await,
        MenuFamily::CapsManDatapath => Box::pin(execute::<CapsManDatapath>(request)).await,
        MenuFamily::CapsManSecurity => Box::pin(execute::<CapsManSecurity>(request)).await,
        MenuFamily::CapsManRates => Box::pin(execute::<CapsManRates>(request)).await,
        MenuFamily::CapsManConfiguration => Box::pin(execute::<CapsManConfiguration>(request)).await,
        MenuFamily::LteApn => Box::pin(execute::<LteApn>(request)).await,
        MenuFamily::BridgeNat => Box::pin(execute::<BridgeNat>(request)).await,
        MenuFamily::BridgeFilter => Box::pin(execute::<BridgeFilter>(request)).await,
        MenuFamily::BridgeCalea => Box::pin(execute::<BridgeCaleaRule>(request)).await,
        MenuFamily::FirewallCalea => Box::pin(execute::<FirewallCaleaRule>(request)).await,
        MenuFamily::HotspotWalledGarden => Box::pin(execute::<HotspotWalledGarden>(request)).await,
        MenuFamily::HotspotWalledGardenIp => Box::pin(execute::<HotspotWalledGardenIpRule>(request)).await,
        MenuFamily::ProxyAccess => Box::pin(execute::<ProxyAccess>(request)).await,
        MenuFamily::ProxyDirect => Box::pin(execute::<ProxyDirectRule>(request)).await,
        MenuFamily::SocksAccess => Box::pin(execute::<SocksAccess>(request)).await,
        _ => unreachable!("parent dispatch restricts this function to unbound profile families"),
    }
}
