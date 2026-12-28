// SPDX-License-Identifier: MIT OR Apache-2.0

//! Per-guest, mutually authenticated test KME. Only request metadata leaves this module.
mod keys;
mod protocol;
mod server;
#[cfg(test)]
mod tests;

pub(super) use protocol::Event;
pub(super) use protocol::Operation;
pub(super) use server::Server;
