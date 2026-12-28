// SPDX-License-Identifier: MIT OR Apache-2.0

//! # `MikroTik` Client
//!
//! `RouterOS` API client for interfacing with `MikroTik` devices.
//!
//! ## Protocol Support
//!
//! API-SSL verifies the server name and certificate chain by default. Select
//! [`Protocol::Api`] only for explicitly trusted plaintext connections.
//!
//! This crate uses the sans-IO `mikrotik-proto2` protocol implementation with a
//! Tokio transport, then exposes raw command execution and typed print commands
//! that deserialize into `mikrotik-types` endpoint rows.
//!
//! ## Usage
//!
//! ```rust,no_run
//! use mikrotik_client::Client;
//! use mikrotik_client::ClientBuilder;
//! use mikrotik_client::Protocol;
//! use mikrotik_client::commands;
//! use mikrotik_client::types::target::Credentials;
//!
//! # async fn example() -> mikrotik_client::Result<()> {
//! let client = Client::connect(ClientBuilder::new(
//!     "router.example.com",
//!     Protocol::ApiSsl,
//!     Credentials {
//!         username: "admin".to_owned(),
//!         password: Some("password".to_owned()),
//!     },
//! ))
//! .await?;
//!
//! let identity = client.call("/system/identity/print", &[]).await?;
//! println!("identity rows: {identity:?}");
//!
//! let interfaces = client
//!     .print::<mikrotik_client::types::api::interface::Interface>(
//!         commands::PrintCommand::Interface(commands::interface::Interface::Interface),
//!     )
//!     .await?;
//! println!("interfaces: {}", interfaces.len());
//! # Ok(())
//! # }
//! ```

mod builder;
mod client;
pub mod commands;
mod error;
pub mod print;
mod tls;
mod transport;

pub use builder::API_PORT;
pub use builder::API_SSL_PORT;
pub use builder::ClientBuilder;
pub use builder::Protocol;
pub use client::AuditedRows;
pub use client::BinaryCallResult;
pub use client::Client;
pub use client::RawCallResult;
pub use client::RawStreamSample;
pub use client::RowFieldAudit;
pub use client::StreamTermination;
pub use error::DecodeError;
pub use error::Error;
pub use error::Result;
pub use mikrotik_types as types;
pub use tls::TlsPolicy;
pub use tls::TrustedCas;
