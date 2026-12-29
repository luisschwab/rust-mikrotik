// SPDX-License-Identifier: MIT OR Apache-2.0

//! Unbound software settings share the checked singleton engine.

use mikrotik_types::api::interface::DetectInternet;
use mikrotik_types::api::interface::InterfaceLteSettings;
use mikrotik_types::api::interface::InterfaceWifiCap;
use mikrotik_types::api::interface::InterfaceWifiCapsman;
use mikrotik_types::api::ip::IpCloudAdvanced;
use mikrotik_types::api::ip::IpDhcpServerConfig;
use mikrotik_types::api::ip::IpIpsecKeyQkd;
use mikrotik_types::api::ip::IpServiceWebserver;
use mikrotik_types::api::ip::IpTftpSettings;
use mikrotik_types::api::ip::IpTrafficFlowIpfix;
use mikrotik_types::api::ip::Ipv6NdPrefixDefault;
use mikrotik_types::api::ip::Ipv6NdSettings;
use mikrotik_types::api::ip::NatPmp;
use mikrotik_types::api::ip::Socks;
use mikrotik_types::api::routing::RoutingSettings;
use mikrotik_types::api::service::RadiusIncoming;
use mikrotik_types::api::snmp::Snmp;
use mikrotik_types::api::system::Clock;
use mikrotik_types::api::system::PackageUpdate;
use mikrotik_types::api::system::SystemClockManual;
use mikrotik_types::api::tool::Email;
use mikrotik_types::api::tool::Graphing;
use mikrotik_types::api::tool::Sniffer;
use mikrotik_types::api::tool::TrafficGenerator;
use mikrotik_types::api::user::UserSettings;

use super::FamilyRequest;
use super::FamilyResult;
use super::execute;
use crate::schema_audit::menu_batch::MenuFamily;

/// Keep the additional singleton model dispatch out of the existing profile dispatcher.
pub(super) const fn matches(family: MenuFamily) -> bool {
    matches!(
        family,
        MenuFamily::RoutingSettings
            | MenuFamily::TrafficGeneratorSettings
            | MenuFamily::UserSettings
            | MenuFamily::ClockSettings
            | MenuFamily::ManualClockSettings
            | MenuFamily::PackageUpdateSettings
            | MenuFamily::QkdSettings
            | MenuFamily::SnifferSettings
            | MenuFamily::CloudAdvancedSettings
            | MenuFamily::NdSettings
            | MenuFamily::NdPrefixDefaults
            | MenuFamily::WebserverSettings
            | MenuFamily::SocksSettings
            | MenuFamily::NatPmpSettings
            | MenuFamily::TftpSettings
            | MenuFamily::SnmpSettings
            | MenuFamily::RadiusIncomingSettings
            | MenuFamily::GraphingSettings
            | MenuFamily::EmailSettings
            | MenuFamily::IpfixSettings
            | MenuFamily::DhcpServerConfig
            | MenuFamily::LteSettings
            | MenuFamily::DetectInternetSettings
            | MenuFamily::WifiCapSettings
            | MenuFamily::WifiCapsmanSettings
    )
}

/// Dispatch only the matched software settings to their actual row models.
pub(super) async fn run(request: &FamilyRequest<'_>) -> FamilyResult {
    match request.family {
        MenuFamily::TrafficGeneratorSettings => Box::pin(execute::<TrafficGenerator>(request)).await,
        MenuFamily::RoutingSettings => Box::pin(execute::<RoutingSettings>(request)).await,
        MenuFamily::UserSettings => Box::pin(execute::<UserSettings>(request)).await,
        MenuFamily::ClockSettings => Box::pin(execute::<Clock>(request)).await,
        MenuFamily::ManualClockSettings => Box::pin(execute::<SystemClockManual>(request)).await,
        MenuFamily::PackageUpdateSettings => Box::pin(execute::<PackageUpdate>(request)).await,
        MenuFamily::QkdSettings => Box::pin(execute::<IpIpsecKeyQkd>(request)).await,
        MenuFamily::SnifferSettings => Box::pin(execute::<Sniffer>(request)).await,
        MenuFamily::CloudAdvancedSettings => Box::pin(execute::<IpCloudAdvanced>(request)).await,
        MenuFamily::NdSettings => Box::pin(execute::<Ipv6NdSettings>(request)).await,
        MenuFamily::NdPrefixDefaults => Box::pin(execute::<Ipv6NdPrefixDefault>(request)).await,
        MenuFamily::WebserverSettings => Box::pin(execute::<IpServiceWebserver>(request)).await,
        MenuFamily::SocksSettings => Box::pin(execute::<Socks>(request)).await,
        MenuFamily::NatPmpSettings => Box::pin(execute::<NatPmp>(request)).await,
        MenuFamily::TftpSettings => Box::pin(execute::<IpTftpSettings>(request)).await,
        MenuFamily::SnmpSettings => Box::pin(execute::<Snmp>(request)).await,
        MenuFamily::RadiusIncomingSettings => Box::pin(execute::<RadiusIncoming>(request)).await,
        MenuFamily::GraphingSettings => Box::pin(execute::<Graphing>(request)).await,
        MenuFamily::EmailSettings => Box::pin(execute::<Email>(request)).await,
        MenuFamily::IpfixSettings => Box::pin(execute::<IpTrafficFlowIpfix>(request)).await,
        MenuFamily::DhcpServerConfig => Box::pin(execute::<IpDhcpServerConfig>(request)).await,
        MenuFamily::LteSettings => Box::pin(execute::<InterfaceLteSettings>(request)).await,
        MenuFamily::DetectInternetSettings => Box::pin(execute::<DetectInternet>(request)).await,
        MenuFamily::WifiCapSettings => Box::pin(execute::<InterfaceWifiCap>(request)).await,
        MenuFamily::WifiCapsmanSettings => Box::pin(execute::<InterfaceWifiCapsman>(request)).await,
        _ => unreachable!("additional settings dispatch requires a matched family"),
    }
}
