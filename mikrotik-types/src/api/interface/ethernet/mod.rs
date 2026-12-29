// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for the `/interface/ethernet` menu family.

mod device;
mod switch;
mod wire;

pub use device::*;
pub use switch::*;
pub use wire::EthernetCounters;
