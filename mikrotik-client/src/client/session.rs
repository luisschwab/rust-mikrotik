// SPDX-License-Identifier: MIT OR Apache-2.0

//! Tagged command and streaming response handling.

use core::num::NonZeroUsize;
use core::time::Duration;

use mikrotik_common::row::BinaryRow;
use mikrotik_proto2::Command;
use mikrotik_proto2::Event;
use mikrotik_proto2::Tag;
use mikrotik_proto2::response::TrapCategory;
use mikrotik_proto2::response::TrapResponse;
use tokio::io::AsyncReadExt as _;
use tokio::io::AsyncWriteExt as _;
use tokio::time::Instant;
use tokio::time::timeout_at;

use super::BinaryCallResult;
use super::RawCallResult;
use super::RawStreamSample;
use super::StreamTermination;
use super::binary;
use crate::error::Error;
use crate::error::Result;
use crate::transport::Session;

/// One reply for the active tag, after filtering unrelated commands.
enum Reply {
    /// A raw row ready for the caller's chosen decoder.
    Row(BinaryRow),
    /// Terminal attributes, empty for an explicit empty response.
    Complete(BinaryRow),
    /// Streams retain earlier rows when a trap terminates a sample.
    Trap(Error),
    /// A bounded read expired and its cancellation was flushed.
    Deadline,
}

impl Session {
    /// Send one encoded command and collect reply rows for its tag.
    pub(super) async fn call(&mut self, command_path: &str, command: Command) -> Result<RawCallResult> {
        self.call_binary(command_path, command).await?.into_text(command_path)
    }

    /// Receive every field before the caller chooses a text-only or binary interpretation.
    pub(super) async fn call_binary(&mut self, command_path: &str, command: Command) -> Result<BinaryCallResult> {
        let tag = self.connection.send_command(command)?;
        let mut rows = Vec::new();

        self.flush_transmits().await?;

        loop {
            match self.next_reply(command_path, tag, None).await? {
                Reply::Row(row) => rows.push(row),
                Reply::Complete(completion) => return Ok(BinaryCallResult { rows, completion }),
                Reply::Trap(error) => return Err(error),
                Reply::Deadline => unreachable!("an unbounded read has no deadline"),
            }
        }
    }

    /// Drive a tagged stream until it completes or reaches a caller-supplied bound.
    pub(super) async fn sample_stream(
        &mut self,
        command_path: &str,
        command: Command,
        duration: Duration,
        max_rows: NonZeroUsize,
    ) -> Result<RawStreamSample> {
        let tag = self.connection.send_command(command)?;
        let deadline = Instant::now() + duration;
        let mut rows = Vec::new();
        self.flush_transmits().await?;
        let termination = loop {
            match self.next_reply(command_path, tag, Some(deadline)).await? {
                Reply::Row(row) => {
                    match binary::text_row(&row, command_path, rows.len()) {
                        Ok(row) => rows.push(row),
                        Err(error) => {
                            self.cancel(tag).await?;
                            return Err(error);
                        }
                    }
                    if rows.len() >= max_rows.get() {
                        self.cancel(tag).await?;
                        break StreamTermination::RowLimit;
                    }
                }
                Reply::Complete(_) => break StreamTermination::Complete,
                Reply::Trap(error) => break StreamTermination::Trap(error),
                Reply::Deadline => break StreamTermination::Deadline,
            }
        };
        Ok(RawStreamSample::new(rows, termination))
    }

    /// Drain queued events before waiting on the socket. Only reads are deadline-bound.
    async fn next_reply(&mut self, command_path: &str, tag: Tag, deadline: Option<Instant>) -> Result<Reply> {
        loop {
            while let Some(event) = self.connection.poll_event() {
                match event {
                    Event::Reply { tag: active, response } if active == tag => {
                        return Ok(Reply::Row(BinaryRow::from_attributes(response.attributes_raw)));
                    }
                    Event::Done { tag: active, response } if active == tag => {
                        return Ok(Reply::Complete(BinaryRow::from_attributes(response.attributes_raw)));
                    }
                    Event::Empty { tag: active } if active == tag => return Ok(Reply::Complete(BinaryRow::default())),
                    Event::Trap { tag: active, response } if active == tag => {
                        return Ok(Reply::Trap(classify_trap(command_path, response)));
                    }
                    Event::Fatal { reason } => {
                        return Err(Error::Fatal {
                            command: command_path.to_owned(),
                            reason,
                        });
                    }
                    Event::Reply { .. } | Event::Done { .. } | Event::Empty { .. } | Event::Trap { .. } => {}
                }
            }
            let read = self.stream.read(&mut self.buffer);
            let count = match deadline {
                None => read.await?,
                Some(end) => {
                    let Ok(count) = timeout_at(end, read).await else {
                        self.cancel(tag).await?;
                        return Ok(Reply::Deadline);
                    };
                    count?
                }
            };
            if count == 0 {
                return Err(Error::ConnectionClosed {
                    command: Some(command_path.to_owned()),
                });
            }
            self.connection.receive(&self.buffer[..count])?;
            self.flush_transmits().await?;
        }
    }

    /// Send cancellation before releasing the serialized session.
    async fn cancel(&mut self, tag: Tag) -> Result<()> {
        self.connection.cancel_command(tag)?;
        self.flush_transmits().await
    }

    /// Write all pending protocol transmissions to the transport stream.
    pub(super) async fn flush_transmits(&mut self) -> Result<()> {
        while let Some(transmit) = self.connection.poll_transmit() {
            self.stream.write_all(&transmit.data).await?;
        }
        Ok(())
    }
}

/// Convert a `RouterOS` trap into the most specific public client error.
pub(super) fn classify_trap(command: &str, response: TrapResponse) -> Error {
    let message = response
        .message
        .unwrap_or_else(|| "RouterOS returned a trap without a message".to_owned());
    // Scripting categories and known uncategorized literal endpoints can carry
    // program-controlled text. It cannot establish permissions or command
    // availability; preserve the original scripting trap and category.
    if response.category == Some(TrapCategory::ScriptingFailure)
        || matches!(command, "/error" | "/return" | "/system/script/run") && response.category.is_none()
    {
        return Error::Trap {
            command: command.to_owned(),
            category: response.category,
            message,
        };
    }
    let message_lower = message.to_ascii_lowercase();
    if message_lower.contains("not enough permissions")
        || message_lower.contains("permission denied")
        || message_lower.contains("not permitted")
    {
        return Error::PermissionDenied {
            command: command.to_owned(),
            message,
        };
    }
    if message_lower.contains("no such command") || message_lower.contains("unknown command") {
        return Error::UnsupportedCommand {
            command: command.to_owned(),
            message,
        };
    }

    Error::Trap {
        command: command.to_owned(),
        category: response.category,
        message,
    }
}
