// SPDX-License-Identifier: MIT OR Apache-2.0

//! Typed calls and strict or audited row decoding.

use std::collections::BTreeSet;

use mikrotik_common::row::Row;
use mikrotik_common::serde::deserialize_with_ignored;
use serde::de::DeserializeOwned;

use super::AuditedRows;
use super::Client;
use super::RowFieldAudit;
use super::binary;
use crate::commands::PrintCommand;
use crate::error::DecodeError;
use crate::error::Error;
use crate::error::Result;

impl Client {
    /// Execute a typed print command and deserialize every row into `T`.
    ///
    /// # Errors
    ///
    /// Returns an error if the command cannot be sent, if `RouterOS` returns a
    /// trap or fatal response, if the connection closes before completion, or
    /// if any row cannot be decoded into `T`.
    pub async fn print<T>(&self, command: PrintCommand) -> Result<Vec<T>>
    where
        T: DeserializeOwned,
    {
        self.call_typed(command.as_path(), &[]).await
    }

    /// Execute a typed print command while retaining fields ignored by `T`.
    ///
    /// Unlike [`Self::print`], this method intentionally permits unmodelled
    /// fields so schema-audit tooling can report every omission in one run.
    ///
    /// # Errors
    ///
    /// Returns an error if the command cannot be sent, if `RouterOS` returns a
    /// trap or fatal response, if the connection closes before completion, or
    /// if a row otherwise cannot be decoded into `T`.
    pub async fn print_audited<T>(&self, command: PrintCommand) -> Result<AuditedRows<T>>
    where
        T: DeserializeOwned,
    {
        self.call_audited(command.as_path(), &[]).await
    }

    /// Execute a finite command and decode its `!re` rows, rejecting unknown fields.
    ///
    /// Scalar `!done` values remain available through [`Self::call_with_completion`].
    ///
    /// # Errors
    ///
    /// Returns transport, authentication, permission, or `RouterOS` command errors,
    /// or a decoding error when a returned field does not match `T`.
    pub async fn call_typed<T>(&self, command: &str, attributes: &[(&str, Option<&str>)]) -> Result<Vec<T>>
    where
        T: DeserializeOwned,
    {
        self.decode_call(command, attributes, true)
            .await
            .map(AuditedRows::into_rows)
    }

    /// Decode a finite command's `!re` rows while reporting unknown fields.
    ///
    /// This permits schema auditing of commands such as `/file/read` that return
    /// typed records outside the print-command catalog.
    ///
    /// # Errors
    ///
    /// Returns transport, authentication, permission, or `RouterOS` command errors,
    /// or a decoding error when a known field's value does not match `T`.
    pub async fn call_audited<T>(&self, command: &str, attributes: &[(&str, Option<&str>)]) -> Result<AuditedRows<T>>
    where
        T: DeserializeOwned,
    {
        self.decode_call(command, attributes, false).await
    }

    /// Decode finite response rows and optionally reject fields not consumed by `T`.
    async fn decode_call<T>(
        &self,
        command: &str,
        attributes: &[(&str, Option<&str>)],
        reject_unknown: bool,
    ) -> Result<AuditedRows<T>>
    where
        T: DeserializeOwned,
    {
        let attributes = attributes
            .iter()
            .map(|(field, value)| (*field, value.map(str::as_bytes)))
            .collect::<Vec<_>>();
        let result = self.call_binary(command, &attributes).await?;
        if let Ok(rows) = result
            .rows
            .iter()
            .enumerate()
            .map(|(index, row)| binary::text_row(row, command, index))
            .collect::<Result<Vec<_>>>()
        {
            return Self::decode_raw_rows(command, &rows, reject_unknown);
        }
        Self::decode_binary_raw_rows(command, &result.rows, reject_unknown)
    }

    /// Decode already executed text rows while retaining every ignored field.
    ///
    /// Used by explicit response-capture audits to avoid issuing a command twice.
    ///
    /// # Errors
    /// Returns a contextual decoding error for malformed known values.
    pub fn decode_rows_audited<T: DeserializeOwned>(command: &str, rows: &[Row]) -> Result<AuditedRows<T>> {
        Self::decode_raw_rows(command, rows, false)
    }

    /// Strictly decode rows from an already executed command without sending it again.
    ///
    /// Useful for stateful commands whose raw result was also needed for assertions.
    /// Include completion attributes as a row only when they belong to the selected
    /// response model; ordinary protocol completion metadata is not response data.
    ///
    /// # Errors
    ///
    /// Returns a decoding error with command, model, and row context when a known
    /// value is malformed or the response contains a field not consumed by `T`.
    pub fn decode_rows<T>(command: &str, raw_rows: &[Row]) -> Result<Vec<T>>
    where
        T: DeserializeOwned,
    {
        Self::decode_raw_rows(command, raw_rows, true).map(AuditedRows::into_rows)
    }

    /// Decode one indexed row so typed change events retain the original error context.
    pub(super) fn decode_raw_row<T: DeserializeOwned>(
        command: &str,
        row_index: usize,
        row: &Row,
        reject_unknown: bool,
    ) -> Result<(T, RowFieldAudit)> {
        let model = core::any::type_name::<T>();
        let mut ignored_fields = BTreeSet::new();
        let typed_row = deserialize_with_ignored(row, |path| {
            ignored_fields.insert(path.to_owned());
        })
        .map_err(|error| Error::Decode(DecodeError::deserialization(command, row_index, model, &error, row)))?;
        if reject_unknown && !ignored_fields.is_empty() {
            return Err(Error::Decode(DecodeError::unknown_fields(
                command,
                row_index,
                model,
                &ignored_fields,
                row,
            )));
        }
        Ok((
            typed_row,
            RowFieldAudit {
                row_index,
                observed_fields: row.keys().cloned().collect(),
                ignored_fields,
            },
        ))
    }

    /// Share strict decoding between live calls and already executed responses.
    pub(super) fn decode_raw_rows<T>(command: &str, raw_rows: &[Row], reject_unknown: bool) -> Result<AuditedRows<T>>
    where
        T: DeserializeOwned,
    {
        let model = core::any::type_name::<T>();
        let mut rows = Vec::with_capacity(raw_rows.len());
        let mut row_fields = Vec::with_capacity(raw_rows.len());

        for (row_index, row) in raw_rows.iter().enumerate() {
            let (typed_row, audit) = Self::decode_raw_row(command, row_index, row, reject_unknown)?;
            rows.push(typed_row);
            row_fields.push(audit);
        }

        Ok(AuditedRows {
            model,
            rows,
            row_fields,
        })
    }
}
