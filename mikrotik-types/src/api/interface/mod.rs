// SPDX-License-Identifier: MIT OR Apache-2.0

//! Interface and layer-2 API response rows.

mod bonding;
mod bridge;
mod detect_internet;
mod device;
mod dot1x;
mod ethernet;
mod ip_ppp;
mod l2tp;
mod list;
mod lte;
mod macsec;
mod macvlan;
mod mesh;
mod ovpn;
mod pppoe;
mod pptp;
mod serial_ppp;
mod sstp;
#[cfg(test)]
mod tests;
mod tunnel;
mod vlan;
mod vpls;
mod vrrp;
mod vxlan;
mod wifi;
mod wireguard;
mod wireless;

pub use bonding::*;
pub use bridge::*;
pub use detect_internet::*;
pub use device::*;
pub use dot1x::*;
pub use ethernet::*;
pub use ip_ppp::*;
pub use l2tp::*;
pub use list::*;
pub use lte::*;
pub use macsec::*;
pub use macvlan::*;
pub use mesh::*;
pub use ovpn::*;
pub use pppoe::*;
pub use pptp::*;
pub use serial_ppp::*;
pub use sstp::*;
pub use tunnel::*;
pub use vlan::*;
pub use vpls::*;
pub use vrrp::*;
pub use vxlan::*;
pub use wifi::*;
pub use wireguard::*;
pub use wireless::*;
