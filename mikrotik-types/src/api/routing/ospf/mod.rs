// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for the `/routing/ospf` menu family.

mod area;
mod instance;
mod interface;
mod lsa;
mod neighbor;
mod network;
mod sham_link;
mod virtual_link;

pub use area::*;
pub use instance::*;
pub use interface::*;
pub use lsa::*;
pub use neighbor::*;
pub use network::*;
pub use sham_link::*;
pub use virtual_link::*;
