// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for the `/ip/dns` menu family.

mod adlist;
mod cache;
mod forwarder;
mod settings;
mod static_entry;

pub use adlist::*;
pub use cache::*;
pub use forwarder::*;
pub use settings::*;
pub use static_entry::*;
