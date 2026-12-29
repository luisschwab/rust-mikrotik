// SPDX-License-Identifier: MIT OR Apache-2.0

//! Miscellaneous service and platform endpoint rows.
//!
//! This module holds small `RouterOS` menu families that do not naturally fit
//! the interface, IP, routing, system, tool, queue, SNMP, or user modules.

mod caps_man;
mod certificate;
mod console;
mod disk;
mod disk_scan;
mod dude;
mod file;
mod file_read;
mod mpls;
mod partition;
mod port;
mod ppp;
mod radius;
mod special_login;
#[cfg(test)]
mod tests;

pub use caps_man::*;
pub use certificate::*;
pub use console::*;
pub use disk::*;
pub use disk_scan::*;
pub use dude::*;
pub use file::*;
pub use file_read::*;
pub use mpls::*;
pub use partition::*;
pub use port::*;
pub use ppp::*;
pub use radius::*;
pub use special_login::*;
