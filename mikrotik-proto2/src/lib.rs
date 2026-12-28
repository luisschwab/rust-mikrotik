// SPDX-License-Identifier: AGPL-3.0-only

#![no_std]

//! # mikrotik-proto2
//!
//! Sans-IO protocol implementation for the `MikroTik` `RouterOS` API.
//!
//! This crate provides a runtime-agnostic, `no_std`-compatible implementation
//! of the `MikroTik` `RouterOS` API wire protocol. It handles:
//!
//! - **Wire-format encoding/decoding**: variable-length prefix codec for words and sentences.
//! - **Command building**: typestate builder pattern with compile-time validation.
//! - **Response parsing**: zero-copy sentence parsing into typed responses.
//! - **Connection state machine**: multiplexed command/response correlation.
//! - **Login handshake**: typestate-enforced authentication flow.
//!
//! This crate performs **no I/O**. It accepts byte slices as input and produces
//! byte buffers and events as output. A runtime adapter, such as `mikrotik-tokio`,
//! is responsible for actual network communication.
//!
//! # Feature flags
//!
//! | Feature | Default | Description |
//! |---------|---------|-------------|
//! | `std`   | no      | Uses `std::collections::HashMap` in public types. When disabled (default), falls back to `hashbrown::HashMap` for `no_std` compatibility. |
//!
//! # Architecture
//!
//! ```text
//! +-----------------------------------------------------+
//! |  mikrotik-proto2                                    |
//! |                                                     |
//! |  codec (RawSentence) ---> response                  |
//! |                             ▲                       |
//! |  command -------------------┘                       |
//! |                                                     |
//! |  connection (state machine, multiplexing)           |
//! |  handshake  (typestate login flow)                  |
//! +-----------------------------------------------------+
//!          ^ receive(&[u8])   | poll_transmit()
//!          |                  | poll_event()
//!          |                  v
//! +-----------------------------------------------------+
//! |  Runtime adapter, such as mikrotik-tokio            |
//! |  Thin async glue: TcpStream <-> Connection          |
//! +-----------------------------------------------------+
//! ```

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

// Cargo's unused-dependency lint only considers the active feature set.
// Keep the `no_std`-only dependency visible when linting with `--all-features`.
// Re-export the appropriate `HashMap` type based on feature flags.
//
// When the `std` feature is enabled, public types use
// `std::collections::HashMap`. When disabled (for `no_std` environments),
// they fall back to `hashbrown::HashMap`.
#[cfg(feature = "std")]
pub use std::collections::HashMap;

#[cfg(feature = "std")]
use hashbrown as _;
#[cfg(not(feature = "std"))]
pub use hashbrown::HashMap;

/// Wire-format codec for MikroTik API length-prefixed words and sentences.
pub mod codec;
/// Command builder with typestate pattern and compile-time validation.
pub mod command;
/// Sans-IO connection state machine with multiplexed command/response correlation.
pub mod connection;
/// Error types for the protocol implementation.
pub mod error;
/// Typestate-enforced login handshake.
pub mod handshake;
/// Compile-time command path validation and `command!` macro.
pub mod macros;
/// Response types for parsed command responses.
pub mod response;
/// Command tag, a unique identifier for correlating commands with responses.
pub mod tag;
/// Word types: the fundamental unit of the MikroTik API protocol.
pub mod word;

// Re-export key types at crate root for convenience
pub use command::Command;
pub use command::CommandBuilder;
pub use connection::Connection;
pub use connection::Event;
pub use connection::State;
pub use connection::Transmit;
pub use handshake::Authenticated;
pub use handshake::Handshaking;
pub use handshake::LoginProgress;
pub use response::CommandResponse;
pub use tag::Tag;
