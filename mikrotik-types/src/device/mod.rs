// SPDX-License-Identifier: MIT OR Apache-2.0

//! Device identity and raw/typed `RouterOS` endpoint snapshots.

mod caps_man;
mod certificate;
mod classification;
mod console;
mod endpoint;
mod identity;
mod interface;
mod ip;
mod ipv6;
mod mpls;
mod ppp;
mod queue;
mod radius;
mod routing;
mod snapshot;
mod snmp;
mod storage;
mod system;
#[cfg(test)]
mod tests;
mod tool;
mod user;

pub use caps_man::CapsManSnapshot;
pub use certificate::CertificateSnapshot;
pub use classification::DeviceKind;
pub use classification::DeviceRole;
pub use classification::DeviceStatus;
pub use console::ConsoleSnapshot;
pub use console::SerialSnapshot;
pub use endpoint::EndpointError;
pub use endpoint::EndpointErrorKind;
pub use endpoint::EndpointSnapshot;
pub use identity::DeviceSerial;
pub use identity::TopologyNodeKey;
pub use interface::InterfaceSnapshot;
pub use ip::IpSnapshot;
pub use ipv6::Ipv6Snapshot;
pub use mpls::MplsSnapshot;
pub use ppp::PppSnapshot;
pub use queue::QueueSnapshot;
pub use radius::RadiusSnapshot;
pub use routing::RoutingSnapshot;
pub use snapshot::RouterOsSnapshot;
pub use snmp::SnmpSnapshot;
pub use storage::DiskSnapshot;
pub use storage::FileSnapshot;
pub use storage::PartitionsSnapshot;
pub use system::SystemSnapshot;
pub use tool::ToolSnapshot;
pub use user::UserSnapshot;
