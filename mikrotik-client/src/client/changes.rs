// SPDX-License-Identifier: MIT OR Apache-2.0

//! Decode listener metadata without flattening away unknown endpoint fields.

use core::any::type_name;
use core::num::NonZeroUsize;
use core::time::Duration;

use mikrotik_common::row::Row;
use mikrotik_types::api::events::RemovedRow;
use mikrotik_types::api::events::RowChange;
use serde::Deserialize;
use serde::de::DeserializeOwned;

use super::Client;
use crate::error::DecodeError;
use crate::error::Error;
use crate::error::Result;

/// Decode only the control flag, then strictly decode all endpoint fields.
#[derive(Deserialize)]
struct ChangeMarker {
    /// Optional listener metadata; absence denotes an ordinary update.
    #[serde(rename = ".dead", deserialize_with = "mikrotik_common::serde::optional_bool")]
    dead: Option<bool>,
}

impl Client {
    /// Decode already collected listener rows, retaining changed and removed states.
    ///
    /// Known `.dead=false` metadata is consumed separately; every other update
    /// field must belong to `T`. Removals require a valid row ID and true marker,
    /// and reject additional unmodeled fields. Errors keep the original row index.
    ///
    /// # Errors
    ///
    /// Returns a structured decoding error for malformed flags/IDs, invalid
    /// endpoint values, or unknown fields in changed or removed records.
    pub fn decode_change_rows<T: DeserializeOwned>(command: &str, raw: &[Row]) -> Result<Vec<RowChange<T>>> {
        raw.iter()
            .enumerate()
            .map(|(row_index, row)| {
                Self::decode_change_row(command, row_index, row).map_err(|error| match error {
                    Error::Decode(error) => Error::Decode(DecodeError::new(
                        command,
                        row_index,
                        error.model(),
                        error.message().to_owned(),
                        row,
                    )),
                    error => error,
                })
            })
            .collect()
    }

    /// Consume control metadata before strict endpoint decoding.
    fn decode_change_row<T: DeserializeOwned>(command: &str, row_index: usize, row: &Row) -> Result<RowChange<T>> {
        let mut payload = row.clone();
        let dead = if let Some(value) = payload.remove(".dead") {
            let marker = Row::from([(".dead".to_owned(), value)]);
            let (marker, _) = Self::decode_raw_row::<ChangeMarker>(command, row_index, &marker, true)?;
            marker.dead.ok_or_else(|| {
                Error::Decode(DecodeError::new(
                    command,
                    row_index,
                    type_name::<ChangeMarker>(),
                    "listener .dead marker must be a boolean".to_owned(),
                    row,
                ))
            })?
        } else {
            false
        };
        if dead {
            let (removed, _) = Self::decode_raw_row::<RemovedRow>(command, row_index, row, true)?;
            Ok(RowChange::Removed(removed))
        } else {
            let (changed, _) = Self::decode_raw_row(command, row_index, &payload, true)?;
            Ok(RowChange::Changed(changed))
        }
    }

    /// Collect a finite typed listener sample and cancel it before returning.
    ///
    /// Uses the same row/deadline bounds and tagged cancellation as
    /// [`Self::sample_stream`]. The connection remains reusable after cancellation.
    ///
    /// # Errors
    ///
    /// Returns transport, protocol, command, or strict notification decoding
    /// errors with command and row context.
    pub async fn sample_changes<T: DeserializeOwned>(
        &self,
        command: &str,
        attributes: &[(&str, Option<&str>)],
        duration: Duration,
        max_rows: NonZeroUsize,
    ) -> Result<Vec<RowChange<T>>> {
        let raw = self.sample_stream(command, attributes, duration, max_rows).await?;
        Self::decode_change_rows(command, &raw)
    }
}
