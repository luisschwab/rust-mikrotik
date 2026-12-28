// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for the `/routing/bgp` menu family.

mod advertisement;
mod connection;
mod instance;
mod network;
mod peer;
mod session;
mod template;
mod vpn;

pub use advertisement::*;
pub use connection::*;
pub use instance::*;
pub use network::*;
pub use peer::*;
pub use session::*;
pub use template::*;
pub use vpn::*;
