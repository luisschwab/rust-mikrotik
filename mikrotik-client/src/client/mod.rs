// SPDX-License-Identifier: MIT OR Apache-2.0

//! Connected client and raw command execution.

mod binary;
mod changes;
mod stream;

use core::fmt;
use std::collections::BTreeSet;
use std::sync::Arc;

use mikrotik_common::row::Row;
use tokio::sync::Mutex;

pub use self::binary::BinaryCallResult;
pub use self::stream::RawStreamSample;
pub use self::stream::StreamTermination;
use crate::builder::ClientBuilder;
use crate::transport::Session;

/// Connected `RouterOS` binary API client.
#[derive(Debug, Clone)]
pub struct Client {
    /// Connection configuration used to create the session.
    config: ClientBuilder,
    /// Shared serialized access to the underlying protocol session.
    session: Arc<Mutex<Session>>,
}

/// Raw API records and any scalar data attached to the terminal `!done` sentence.
///
/// Values may contain secrets; `Debug` reports counts without exposing them.
pub struct RawCallResult {
    /// Zero or more `!re` records.
    pub rows: Vec<Row>,
    /// Attributes returned on `!done`, such as `ret` from `get` or `add`.
    pub completion: Row,
}

impl fmt::Debug for RawCallResult {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RawCallResult")
            .field("row_count", &self.rows.len())
            .field("completion_field_count", &self.completion.len())
            .finish()
    }
}

/// Field-level decoding evidence for one raw `RouterOS` reply row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RowFieldAudit {
    /// Zero-based row index within the command reply.
    row_index: usize,
    /// Every field present in the raw reply row.
    observed_fields: BTreeSet<String>,
    /// Fields not consumed by the selected response model.
    ignored_fields: BTreeSet<String>,
}

impl RowFieldAudit {
    /// Return the zero-based row index within the command reply.
    #[must_use]
    pub const fn row_index(&self) -> usize {
        self.row_index
    }

    /// Return every field present in the raw reply row.
    #[must_use]
    pub const fn observed_fields(&self) -> &BTreeSet<String> {
        &self.observed_fields
    }

    /// Return fields not consumed by the selected response model.
    #[must_use]
    pub const fn ignored_fields(&self) -> &BTreeSet<String> {
        &self.ignored_fields
    }
}

/// Typed print rows plus field-level schema evidence from their raw replies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditedRows<T> {
    /// Fully qualified Rust response-model name.
    model: &'static str,
    /// Typed response rows.
    rows: Vec<T>,
    /// Field evidence corresponding to each typed row.
    row_fields: Vec<RowFieldAudit>,
}

impl<T> AuditedRows<T> {
    /// Return the fully qualified Rust response-model name.
    #[must_use]
    pub const fn model(&self) -> &'static str {
        self.model
    }

    /// Return the typed response rows.
    #[must_use]
    pub fn rows(&self) -> &[T] {
        &self.rows
    }

    /// Return field evidence corresponding to each typed row.
    #[must_use]
    pub fn row_fields(&self) -> &[RowFieldAudit] {
        &self.row_fields
    }

    /// Consume the audit result and return the typed response rows.
    #[must_use]
    pub fn into_rows(self) -> Vec<T> {
        self.rows
    }
}

mod calls;
mod connection;
mod decode;
mod session;
#[cfg(test)]
mod tests;
