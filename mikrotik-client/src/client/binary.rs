// SPDX-License-Identifier: MIT OR Apache-2.0

//! Byte-preserving commands and explicit conversion to text-only endpoint rows.

use core::any::type_name;
use core::fmt;
use core::str;
use std::collections::BTreeSet;

use mikrotik_common::row::BinaryRow;
use mikrotik_common::row::Row;
use mikrotik_common::serde::deserialize_binary_with_ignored;
use mikrotik_proto2::CommandBuilder;
use serde::de::DeserializeOwned;

use super::AuditedRows;
use super::Client;
use super::RawCallResult;
use super::RowFieldAudit;
use crate::error::DecodeError;
use crate::error::Error;
use crate::error::Result;

/// Byte-preserving reply records and scalar completion attributes.
///
/// `Debug` reports only counts; raw file contents and credentials are not serialized.
pub struct BinaryCallResult {
    /// Zero or more byte-preserving `!re` records.
    pub rows: Vec<BinaryRow>,
    /// Byte-preserving `!done` attributes, including binary getter scalars.
    pub completion: BinaryRow,
}

impl fmt::Debug for BinaryCallResult {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BinaryCallResult")
            .field("row_count", &self.rows.len())
            .field("completion_field_count", &self.completion.len())
            .finish()
    }
}

impl BinaryCallResult {
    /// Interpret only valid UTF-8 values; never silently drop a binary field.
    pub(super) fn into_text(self, command: &str) -> Result<RawCallResult> {
        let completion = text_row(&self.completion, command, self.rows.len())?;
        let rows = self
            .rows
            .iter()
            .enumerate()
            .map(|(index, row)| text_row(row, command, index))
            .collect::<Result<Vec<_>>>()?;
        Ok(RawCallResult { rows, completion })
    }
}

impl Client {
    /// Strictly decode byte-preserving reply rows from an already executed command.
    ///
    /// # Errors
    /// Returns a contextual decoding error for malformed values or unmodeled fields.
    pub fn decode_binary_rows<T: DeserializeOwned>(command: &str, rows: &[BinaryRow]) -> Result<Vec<T>> {
        Self::decode_binary_raw_rows(command, rows, true).map(AuditedRows::into_rows)
    }

    /// Decode bytes while retaining the same field audit as text-only calls.
    pub(super) fn decode_binary_raw_rows<T: DeserializeOwned>(
        command: &str,
        raw_rows: &[BinaryRow],
        reject_unknown: bool,
    ) -> Result<AuditedRows<T>> {
        let model = type_name::<T>();
        let mut rows = Vec::with_capacity(raw_rows.len());
        let mut row_fields = Vec::with_capacity(raw_rows.len());
        for (row_index, row) in raw_rows.iter().enumerate() {
            let mut ignored_fields = BTreeSet::new();
            let typed = deserialize_binary_with_ignored(row, |field| {
                ignored_fields.insert(field.to_owned());
            })
            .map_err(|_| {
                // Serde errors can embed the rejected value, including arbitrary credentials.
                Error::Decode(DecodeError::new(
                    command,
                    row_index,
                    model,
                    "binary response attributes do not match the selected model".to_owned(),
                    &Row::new(),
                ))
            })?;
            if reject_unknown && !ignored_fields.is_empty() {
                return Err(Error::Decode(DecodeError::unknown_fields(
                    command,
                    row_index,
                    model,
                    &ignored_fields,
                    &Row::new(),
                )));
            }
            rows.push(typed);
            row_fields.push(RowFieldAudit {
                row_index,
                observed_fields: row.attributes().map(|(field, _)| field.to_owned()).collect(),
                ignored_fields,
            });
        }
        Ok(AuditedRows {
            model,
            rows,
            row_fields,
        })
    }

    /// Execute a finite API command without interpreting attribute values as UTF-8.
    ///
    /// Use this for binary file contents, file-read chunks, and binary completion scalars.
    /// Explicit empty values and bare response attributes remain distinct.
    ///
    /// # Errors
    /// Returns transport, authentication, permission, protocol, or command errors.
    ///
    /// # Panics
    /// Panics if an encoded attribute exceeds the protocol's `u32` word-length limit.
    pub async fn call_binary(&self, command: &str, attributes: &[(&str, Option<&[u8]>)]) -> Result<BinaryCallResult> {
        let mut builder = CommandBuilder::new().command(command);
        for (key, value) in attributes {
            builder = builder.attribute_raw(key, *value);
        }
        self.session
            .lock()
            .await
            .call_binary(command, builder.build())
            .await
            .map_err(|error| error.with_command(command))
    }
}

/// Bare flags are not text data; explicit empties are kept, and invalid UTF-8 is a decode error.
pub(super) fn text_row(row: &BinaryRow, command: &str, index: usize) -> Result<Row> {
    let mut text = Row::new();
    for (field, value) in row.attributes() {
        let Some(value) = value else {
            continue;
        };
        let value = str::from_utf8(value).map_err(|_| {
            Error::Decode(DecodeError::new(
                command,
                index,
                type_name::<Row>(),
                format!("field `{field}` contains non-UTF-8 bytes; use Client::call_binary"),
                &Row::new(),
            ))
        })?;
        text.insert(field.into(), value.into());
    }
    Ok(text)
}
