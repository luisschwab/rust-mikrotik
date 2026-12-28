// SPDX-License-Identifier: MIT OR Apache-2.0

//! Address, neighbor discovery, DHCP and firewall scalar types.

mod arp;
mod dhcp;
mod discovery;
mod endpoint;
mod firewall;
mod mac;
mod prefix;
mod scope;
#[cfg(test)]
mod tests;

pub use arp::ArpStatus;
pub use dhcp::DhcpClientStatus;
pub use dhcp::DhcpLeaseStatus;
pub use dhcp::DhcpReconfigureStatus;
pub use discovery::DiscoveryProtocol;
pub use discovery::SystemCapability;
pub use endpoint::IpEndpointAddress;
pub use firewall::PortScanDetection;
pub use mac::InterfaceMacAddress;
pub use mac::MacAddress;
pub use prefix::IpHostOrPrefix;
pub use prefix::IpPrefix;
pub use scope::ScopedIpAddress;
