// SPDX-License-Identifier: MIT OR Apache-2.0

//! Strict model dispatch for independent owned software row contracts.

use mikrotik_types::api::interface::BondingInterface;
use mikrotik_types::api::interface::BridgeHost;
use mikrotik_types::api::interface::BridgePort;
use mikrotik_types::api::interface::BridgePortMstOverride;
use mikrotik_types::api::interface::Dot1xClient;
use mikrotik_types::api::interface::InterfaceBridgeMsti;
use mikrotik_types::api::interface::InterfaceOvpnServerServer;
use mikrotik_types::api::interface::LegacyBgpVpls;
use mikrotik_types::api::interface::LegacyCiscoBgpVpls;
use mikrotik_types::api::interface::MacsecInterface;
use mikrotik_types::api::interface::SixToFourInterface;
use mikrotik_types::api::interface::VplsInterface;
use mikrotik_types::api::interface::WifiAccessListRule;
use mikrotik_types::api::interface::WifiMultiPassphrase;
use mikrotik_types::api::interface::WifiNetworkProfile;
use mikrotik_types::api::interface::WifiProvisioningRule;
use mikrotik_types::api::interface::WireGuardPeer;
use mikrotik_types::api::ip::Address;
use mikrotik_types::api::ip::DhcpClient;
use mikrotik_types::api::ip::DhcpClientOption;
use mikrotik_types::api::ip::DhcpLease;
use mikrotik_types::api::ip::DhcpRelay;
use mikrotik_types::api::ip::DhcpServerOption;
use mikrotik_types::api::ip::DhcpServerOptionSet;
use mikrotik_types::api::ip::DnsForwarder;
use mikrotik_types::api::ip::HotspotIpBinding;
use mikrotik_types::api::ip::HotspotUserProfile;
use mikrotik_types::api::ip::IpIpsecPolicyGroup;
use mikrotik_types::api::ip::IpPacking;
use mikrotik_types::api::ip::IpRouteVrfV6;
use mikrotik_types::api::ip::IpsecIdentity;
use mikrotik_types::api::ip::IpsecModeConfig;
use mikrotik_types::api::ip::IpsecPolicy;
use mikrotik_types::api::ip::IpsecProfile;
use mikrotik_types::api::ip::Ipv6Address;
use mikrotik_types::api::ip::Ipv6DhcpClient;
use mikrotik_types::api::ip::Ipv6DhcpClientOption;
use mikrotik_types::api::ip::Ipv6DhcpRelayOption;
use mikrotik_types::api::ip::Ipv6DhcpServerOption;
use mikrotik_types::api::ip::Ipv6DhcpServerOptionSet;
use mikrotik_types::api::ip::Ipv6NdProxy;
use mikrotik_types::api::ip::Ipv6NeighborDiscovery;
use mikrotik_types::api::ip::Ipv6Pool;
use mikrotik_types::api::ip::Ipv6Route;
use mikrotik_types::api::ip::KidControl;
use mikrotik_types::api::ip::ReverseProxy;
use mikrotik_types::api::ip::SmbShare;
use mikrotik_types::api::ip::Socksify;
use mikrotik_types::api::ip::TftpRule;
use mikrotik_types::api::ip::UpnpInterface;
use mikrotik_types::api::ip::Vrf;
use mikrotik_types::api::routing::BgpConnection;
use mikrotik_types::api::routing::BgpInstance;
use mikrotik_types::api::routing::BgpPeer;
use mikrotik_types::api::routing::BgpTemplate;
use mikrotik_types::api::routing::RoutingBfdConfiguration;
use mikrotik_types::api::routing::RoutingBfdInterface;
use mikrotik_types::api::routing::RoutingFantasy;
use mikrotik_types::api::routing::RoutingFilterNumList;
use mikrotik_types::api::routing::RoutingFilterRule;
use mikrotik_types::api::routing::RoutingFilterSelectRule;
use mikrotik_types::api::routing::RoutingFilterV6;
use mikrotik_types::api::routing::RoutingGmp;
use mikrotik_types::api::routing::RoutingIsisInstance;
use mikrotik_types::api::routing::RoutingIsisInterfaceTemplate;
use mikrotik_types::api::routing::RoutingOspfVirtualLinkV6;
use mikrotik_types::api::routing::RoutingPrefixListV6;
use mikrotik_types::api::routing::RoutingRule;
use mikrotik_types::api::routing::RoutingTable;
use mikrotik_types::api::service::CapsManAccessList;
use mikrotik_types::api::service::CapsManInterface;
use mikrotik_types::api::service::RadiusServer;
use mikrotik_types::api::system::LoggingAction;
use mikrotik_types::api::system::Script;
use mikrotik_types::api::system::SystemKeymatProvider;
use mikrotik_types::api::system::SystemNtpClientServers;
use mikrotik_types::api::tool::ToolGraphingInterface;
use mikrotik_types::api::tool::ToolGraphingQueue;
use mikrotik_types::api::tool::ToolGraphingResource;
use mikrotik_types::api::tool::TrafficGeneratorPort;
use mikrotik_types::api::tool::TrafficGeneratorStream;
use mikrotik_types::api::tool::TrafficMonitor;
use mikrotik_types::api::tool::TrafficPacketTemplate;
use mikrotik_types::api::tool::TrafficRawPacketTemplate;
use mikrotik_types::api::user::User;
use mikrotik_types::api::user::UserGroup;

use super::FamilyRequest;
use super::FamilyResult;
use super::execute;
use crate::schema_audit::menu_batch::MenuFamily;

/// Keep independent constructors separate from interfaces and dependency-bearing profiles.
pub(super) const fn matches(family: MenuFamily) -> bool {
    matches!(
        family,
        MenuFamily::KeymatProvider
            | MenuFamily::LegacyBgpPeerClearing
            | MenuFamily::LegacyRouteVrfClearing
            | MenuFamily::LegacyBgpVplsClearing
            | MenuFamily::LegacyCiscoBgpVplsClearing
            | MenuFamily::LegacyRoutingFilterClearing
            | MenuFamily::LegacyPrefixListClearing
            | MenuFamily::UpnpInterfaceClearing
            | MenuFamily::CapsManAccessListClearing
            | MenuFamily::CapsManInterfaceClearing
            | MenuFamily::BridgeHostClearing
            | MenuFamily::Ipv6DhcpClientClearing
            | MenuFamily::WifiNetworkClearing
            | MenuFamily::DhcpClient
            | MenuFamily::WifiAccessListClearing
            | MenuFamily::WifiProvisioningClearing
            | MenuFamily::WifiMultiPassphraseClearing
            | MenuFamily::Ipv6RouteControls
            | MenuFamily::BgpConnectionClearing
            | MenuFamily::BgpInstanceClearing
            | MenuFamily::BgpTemplateClearing
            | MenuFamily::BfdConfigurationOrdering
            | MenuFamily::IpsecPolicyOrdering
            | MenuFamily::HotspotUserProfile
            | MenuFamily::Bonding
            | MenuFamily::SixToFour
            | MenuFamily::Vpls
            | MenuFamily::BridgePort
            | MenuFamily::LegacyBfdInterface
            | MenuFamily::LegacyOspfVirtualLink
            | MenuFamily::IpsecModeConfig
            | MenuFamily::IpsecPolicyGroup
            | MenuFamily::Tftp
            | MenuFamily::Radius
            | MenuFamily::Ipv4Address
            | MenuFamily::BridgeMstOverride
            | MenuFamily::OvpnServerConfiguration
            | MenuFamily::RoutingFantasy
            | MenuFamily::Gmp
            | MenuFamily::ReverseProxy
            | MenuFamily::RoutingRule
            | MenuFamily::Ipv6Address
            | MenuFamily::DhcpClientOption
            | MenuFamily::DhcpServerOption
            | MenuFamily::DhcpServerOptionSet
            | MenuFamily::RoutingTable
            | MenuFamily::Script
            | MenuFamily::LoggingAction
            | MenuFamily::DhcpRelay
            | MenuFamily::Ipv6Pool
            | MenuFamily::IpsecProfile
            | MenuFamily::KidControl
            | MenuFamily::Vrf
            | MenuFamily::TrafficMonitor
            | MenuFamily::Ipv6Nd
            | MenuFamily::DhcpLease
            | MenuFamily::TrafficGeneratorPort
            | MenuFamily::TrafficPacketTemplate
            | MenuFamily::TrafficRawPacketTemplate
            | MenuFamily::TrafficGeneratorStream
            | MenuFamily::WireGuardPeer
            | MenuFamily::BridgeMsti
            | MenuFamily::Dot1xClient
            | MenuFamily::Macsec
            | MenuFamily::DnsForwarder
            | MenuFamily::Packing
            | MenuFamily::Socksify
            | MenuFamily::NtpClientServer
            | MenuFamily::GraphingInterface
            | MenuFamily::GraphingResource
            | MenuFamily::Ipv6DhcpClientOption
            | MenuFamily::Ipv6DhcpServerOption
            | MenuFamily::Ipv6DhcpRelayOption
            | MenuFamily::Ipv6DhcpServerOptionSet
            | MenuFamily::Ipv6NdProxy
            | MenuFamily::IpsecIdentity
            | MenuFamily::HotspotIpBinding
            | MenuFamily::SmbShare
            | MenuFamily::RoutingFilterNumList
            | MenuFamily::RoutingFilterRule
            | MenuFamily::RoutingFilterSelectRule
            | MenuFamily::IsisInstance
            | MenuFamily::IsisInterfaceTemplate
            | MenuFamily::GraphingQueue
            | MenuFamily::UserGroup
            | MenuFamily::User
    )
}

/// Decode every reply using the menu's concrete domain model.
pub(super) async fn run(request: &FamilyRequest<'_>) -> FamilyResult {
    match request.family {
        MenuFamily::KeymatProvider => Box::pin(execute::<SystemKeymatProvider>(request)).await,
        MenuFamily::IpsecPolicyOrdering => Box::pin(execute::<IpsecPolicy>(request)).await,
        MenuFamily::DhcpClient => Box::pin(execute::<DhcpClient>(request)).await,
        MenuFamily::HotspotUserProfile => Box::pin(execute::<HotspotUserProfile>(request)).await,
        MenuFamily::LegacyRouteVrfClearing => Box::pin(execute::<IpRouteVrfV6>(request)).await,
        MenuFamily::LegacyBgpVplsClearing => Box::pin(execute::<LegacyBgpVpls>(request)).await,
        MenuFamily::LegacyCiscoBgpVplsClearing => Box::pin(execute::<LegacyCiscoBgpVpls>(request)).await,
        MenuFamily::LegacyBgpPeerClearing => Box::pin(execute::<BgpPeer>(request)).await,
        MenuFamily::LegacyRoutingFilterClearing => Box::pin(execute::<RoutingFilterV6>(request)).await,
        MenuFamily::LegacyPrefixListClearing => Box::pin(execute::<RoutingPrefixListV6>(request)).await,
        MenuFamily::UpnpInterfaceClearing => Box::pin(execute::<UpnpInterface>(request)).await,
        MenuFamily::BridgeHostClearing => Box::pin(execute::<BridgeHost>(request)).await,
        MenuFamily::CapsManInterfaceClearing => Box::pin(execute::<CapsManInterface>(request)).await,
        MenuFamily::CapsManAccessListClearing => Box::pin(execute::<CapsManAccessList>(request)).await,
        MenuFamily::WifiNetworkClearing => Box::pin(execute::<WifiNetworkProfile>(request)).await,
        MenuFamily::Ipv6DhcpClientClearing => Box::pin(execute::<Ipv6DhcpClient>(request)).await,
        MenuFamily::WifiAccessListClearing => Box::pin(execute::<WifiAccessListRule>(request)).await,
        MenuFamily::WifiProvisioningClearing => Box::pin(execute::<WifiProvisioningRule>(request)).await,
        MenuFamily::WifiMultiPassphraseClearing => Box::pin(execute::<WifiMultiPassphrase>(request)).await,
        MenuFamily::Ipv6RouteControls => Box::pin(execute::<Ipv6Route>(request)).await,
        MenuFamily::BgpConnectionClearing => Box::pin(execute::<BgpConnection>(request)).await,
        MenuFamily::BgpInstanceClearing => Box::pin(execute::<BgpInstance>(request)).await,
        MenuFamily::BgpTemplateClearing => Box::pin(execute::<BgpTemplate>(request)).await,
        MenuFamily::BfdConfigurationOrdering => Box::pin(execute::<RoutingBfdConfiguration>(request)).await,
        MenuFamily::LegacyBfdInterface => Box::pin(execute::<RoutingBfdInterface>(request)).await,
        MenuFamily::LegacyOspfVirtualLink => Box::pin(execute::<RoutingOspfVirtualLinkV6>(request)).await,
        MenuFamily::IpsecModeConfig => Box::pin(execute::<IpsecModeConfig>(request)).await,
        MenuFamily::IpsecPolicyGroup => Box::pin(execute::<IpIpsecPolicyGroup>(request)).await,
        MenuFamily::Tftp => Box::pin(execute::<TftpRule>(request)).await,
        MenuFamily::Radius => Box::pin(execute::<RadiusServer>(request)).await,
        MenuFamily::Ipv4Address => Box::pin(execute::<Address>(request)).await,
        MenuFamily::Ipv6Address => Box::pin(execute::<Ipv6Address>(request)).await,
        MenuFamily::DhcpClientOption => Box::pin(execute::<DhcpClientOption>(request)).await,
        MenuFamily::DhcpServerOption => Box::pin(execute::<DhcpServerOption>(request)).await,
        MenuFamily::DhcpServerOptionSet => Box::pin(execute::<DhcpServerOptionSet>(request)).await,
        MenuFamily::RoutingTable => Box::pin(execute::<RoutingTable>(request)).await,
        MenuFamily::Script => Box::pin(execute::<Script>(request)).await,
        MenuFamily::LoggingAction => Box::pin(execute::<LoggingAction>(request)).await,
        MenuFamily::DhcpRelay => Box::pin(execute::<DhcpRelay>(request)).await,
        MenuFamily::Ipv6Pool => Box::pin(execute::<Ipv6Pool>(request)).await,
        MenuFamily::IpsecProfile => Box::pin(execute::<IpsecProfile>(request)).await,
        MenuFamily::KidControl => Box::pin(execute::<KidControl>(request)).await,
        MenuFamily::Vrf => Box::pin(execute::<Vrf>(request)).await,
        MenuFamily::TrafficMonitor => Box::pin(execute::<TrafficMonitor>(request)).await,
        MenuFamily::Ipv6Nd => Box::pin(execute::<Ipv6NeighborDiscovery>(request)).await,
        MenuFamily::DhcpLease => Box::pin(execute::<DhcpLease>(request)).await,
        MenuFamily::Ipv6DhcpClientOption => Box::pin(execute::<Ipv6DhcpClientOption>(request)).await,
        MenuFamily::Ipv6DhcpServerOption => Box::pin(execute::<Ipv6DhcpServerOption>(request)).await,
        MenuFamily::Ipv6DhcpRelayOption => Box::pin(execute::<Ipv6DhcpRelayOption>(request)).await,
        MenuFamily::Ipv6DhcpServerOptionSet => Box::pin(execute::<Ipv6DhcpServerOptionSet>(request)).await,
        MenuFamily::Ipv6NdProxy => Box::pin(execute::<Ipv6NdProxy>(request)).await,
        MenuFamily::IpsecIdentity => Box::pin(execute::<IpsecIdentity>(request)).await,
        MenuFamily::HotspotIpBinding => Box::pin(execute::<HotspotIpBinding>(request)).await,
        MenuFamily::SmbShare => Box::pin(execute::<SmbShare>(request)).await,
        MenuFamily::RoutingFilterNumList => Box::pin(execute::<RoutingFilterNumList>(request)).await,
        MenuFamily::RoutingFilterRule => Box::pin(execute::<RoutingFilterRule>(request)).await,
        MenuFamily::RoutingFilterSelectRule => Box::pin(execute::<RoutingFilterSelectRule>(request)).await,
        MenuFamily::IsisInstance => Box::pin(execute::<RoutingIsisInstance>(request)).await,
        MenuFamily::IsisInterfaceTemplate => Box::pin(execute::<RoutingIsisInterfaceTemplate>(request)).await,
        MenuFamily::GraphingQueue => Box::pin(execute::<ToolGraphingQueue>(request)).await,
        MenuFamily::UserGroup => Box::pin(execute::<UserGroup>(request)).await,
        MenuFamily::User => Box::pin(execute::<User>(request)).await,
        MenuFamily::BridgeMsti => Box::pin(execute::<InterfaceBridgeMsti>(request)).await,
        MenuFamily::Dot1xClient => Box::pin(execute::<Dot1xClient>(request)).await,
        MenuFamily::Macsec => Box::pin(execute::<MacsecInterface>(request)).await,
        MenuFamily::DnsForwarder => Box::pin(execute::<DnsForwarder>(request)).await,
        MenuFamily::Packing => Box::pin(execute::<IpPacking>(request)).await,
        MenuFamily::Socksify => Box::pin(execute::<Socksify>(request)).await,
        MenuFamily::NtpClientServer => Box::pin(execute::<SystemNtpClientServers>(request)).await,
        MenuFamily::GraphingInterface => Box::pin(execute::<ToolGraphingInterface>(request)).await,
        MenuFamily::GraphingResource => Box::pin(execute::<ToolGraphingResource>(request)).await,
        MenuFamily::TrafficGeneratorPort => Box::pin(execute::<TrafficGeneratorPort>(request)).await,
        MenuFamily::TrafficPacketTemplate => Box::pin(execute::<TrafficPacketTemplate>(request)).await,
        MenuFamily::TrafficRawPacketTemplate => Box::pin(execute::<TrafficRawPacketTemplate>(request)).await,
        MenuFamily::TrafficGeneratorStream => Box::pin(execute::<TrafficGeneratorStream>(request)).await,
        MenuFamily::WireGuardPeer => Box::pin(execute::<WireGuardPeer>(request)).await,
        MenuFamily::Bonding => Box::pin(execute::<BondingInterface>(request)).await,
        MenuFamily::SixToFour => Box::pin(execute::<SixToFourInterface>(request)).await,
        MenuFamily::Vpls => Box::pin(execute::<VplsInterface>(request)).await,
        MenuFamily::BridgePort => Box::pin(execute::<BridgePort>(request)).await,
        MenuFamily::BridgeMstOverride => Box::pin(execute::<BridgePortMstOverride>(request)).await,
        MenuFamily::OvpnServerConfiguration => Box::pin(execute::<InterfaceOvpnServerServer>(request)).await,
        MenuFamily::RoutingFantasy => Box::pin(execute::<RoutingFantasy>(request)).await,
        MenuFamily::Gmp => Box::pin(execute::<RoutingGmp>(request)).await,
        MenuFamily::ReverseProxy => Box::pin(execute::<ReverseProxy>(request)).await,
        MenuFamily::RoutingRule => Box::pin(execute::<RoutingRule>(request)).await,
        _ => unreachable!("owned row dispatch requires a matched family"),
    }
}
