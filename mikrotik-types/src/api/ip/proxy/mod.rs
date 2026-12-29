// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for the `/ip/proxy` menu family.

mod access;
mod cache;
mod connections;
mod settings;
mod statistics;

pub use access::*;
pub use cache::*;
pub use connections::*;
pub use settings::*;
pub use statistics::*;
