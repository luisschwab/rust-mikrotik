// SPDX-License-Identifier: MIT OR Apache-2.0

//! Scalar domains for legacy wireless policy and channel configuration.
mod encryption;
mod grace;
mod interface;
mod mhz;
mod signal_range;
mod time;

pub use encryption::WirelessPrivateAlgorithm;
pub use grace::WirelessSignalGrace;
pub use interface::WirelessInterfaceSelector;
pub use mhz::WirelessMhz;
pub use signal_range::WirelessSignalRange;
pub use time::WirelessTimeWindow;
pub use time::WirelessWeekday;
