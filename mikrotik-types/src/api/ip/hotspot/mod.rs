// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for the `/ip/hotspot` menu family.

mod profile;
mod server;
mod user;
mod walled_garden;

pub use profile::*;
pub use server::*;
pub use user::*;
pub use walled_garden::*;
