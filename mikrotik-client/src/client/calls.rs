// SPDX-License-Identifier: MIT OR Apache-2.0

//! Raw commands, filters and bounded stream sampling.

use core::num::NonZeroUsize;
use core::time::Duration;

use mikrotik_common::row::Row;
use mikrotik_proto2::CommandBuilder;

use super::Client;
use super::RawCallResult;
use super::RawStreamSample;
use crate::error::Result;

impl Client {
    /// Execute a raw `RouterOS` command and collect its `!re` reply rows.
    ///
    /// Attribute entries with `None` values are sent as flag attributes.
    ///
    /// # Errors
    ///
    /// Returns an error if the command cannot be sent, if `RouterOS` returns a
    /// trap or fatal response, or if the connection closes before completion.
    pub async fn call(&self, command: &str, attributes: &[(&str, Option<&str>)]) -> Result<Vec<Row>> {
        Ok(self.call_with_completion(command, attributes).await?.rows)
    }

    /// Execute a raw command, retaining both `!re` records and `!done` scalar data.
    ///
    /// Attribute entries with `None` values are sent as flag attributes.
    ///
    /// # Errors
    ///
    /// Returns an error if the command cannot be sent, if `RouterOS` returns a
    /// trap or fatal response, or if the connection closes before completion.
    pub async fn call_with_completion(
        &self,
        command: &str,
        attributes: &[(&str, Option<&str>)],
    ) -> Result<RawCallResult> {
        self.call_with_equal_filters(command, attributes, &[]).await
    }

    /// Execute a command with native API equality queries, retaining its completion.
    ///
    /// All filters must match. These encode `?property=value` query words;
    /// a CLI `where` attribute does not reliably filter binary API rows.
    /// Properties used by queries need not appear in the returned records.
    ///
    /// # Errors
    /// Returns transport, trap, fatal response, or connection closure errors
    /// with the exact command context.
    pub async fn call_with_equal_filters(
        &self,
        command: &str,
        attributes: &[(&str, Option<&str>)],
        filters: &[(&str, &str)],
    ) -> Result<RawCallResult> {
        let mut command_builder = CommandBuilder::new().command(command);
        for (key, value) in attributes {
            command_builder = command_builder.attribute(key, *value);
        }
        for (key, value) in filters {
            command_builder = command_builder.query_equal(key, value);
        }

        let mut session = self.session.lock().await;
        session
            .call(command, command_builder.build())
            .await
            .map_err(|error| error.with_command(command))
    }

    /// Collect a bounded sample from a potentially unending API command.
    ///
    /// The command is cancelled by tag when the row limit or deadline is reached.
    /// A finite command that completes first returns all its rows. The same
    /// connection remains usable after cancellation, so callers can verify the
    /// resulting state with a normal print request.
    ///
    /// # Errors
    ///
    /// Returns transport, protocol, trap, or fatal errors with command context.
    pub async fn sample_stream(
        &self,
        command: &str,
        attributes: &[(&str, Option<&str>)],
        duration: Duration,
        max_rows: NonZeroUsize,
    ) -> Result<Vec<Row>> {
        self.sample_stream_with_outcome(command, attributes, duration, max_rows)
            .await?
            .into_rows()
    }

    /// Collect bounded native progress while retaining an endpoint-local trap alongside its rows.
    ///
    /// Completion and caller cancellation are distinct outcomes. A native trap
    /// remains in the returned envelope so previously received progress can be
    /// strictly decoded rather than silently discarded.
    ///
    /// # Errors
    /// Returns transport, protocol, fatal or text-decoding errors with command
    /// context. Native traps are preserved in [`super::StreamTermination::Trap`].
    pub async fn sample_stream_with_outcome(
        &self,
        command: &str,
        attributes: &[(&str, Option<&str>)],
        duration: Duration,
        max_rows: NonZeroUsize,
    ) -> Result<RawStreamSample> {
        let mut command_builder = CommandBuilder::new().command(command);
        for (key, value) in attributes {
            command_builder = command_builder.attribute(key, *value);
        }
        let mut session = self.session.lock().await;
        session
            .sample_stream(command, command_builder.build(), duration, max_rows)
            .await
            .map_err(|error| error.with_command(command))
    }
}
