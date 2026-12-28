// SPDX-License-Identifier: MIT OR Apache-2.0

//! Native stream progress and its terminal outcome remain distinct.

use core::fmt;

use mikrotik_common::row::Row;

use crate::error::Error;
use crate::error::Result;

/// Why bounded native progress collection stopped.
pub enum StreamTermination {
    /// The command returned its native completion sentence.
    Complete,
    /// The caller's deadline was reached and tagged cancellation was sent.
    Deadline,
    /// The caller's row limit was reached and tagged cancellation was sent.
    RowLimit,
    /// A native trap terminated the command after zero or more progress rows.
    Trap(Error),
}
impl fmt::Debug for StreamTermination {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Native trap messages can contain supplied credentials; report only the outcome class.
        formatter.write_str(match self {
            Self::Complete => "Complete",
            Self::Deadline => "Deadline",
            Self::RowLimit => "RowLimit",
            Self::Trap(_) => "Trap",
        })
    }
}

/// Actual native progress rows with completion, cancellation or endpoint-local trap metadata.
///
/// Progress values and trap messages are excluded from `Debug`. This transport
/// envelope is intentionally not serializable; decode rows into their domain model.
pub struct RawStreamSample {
    /// Native records received before termination.
    rows: Vec<Row>,
    /// Native completion, caller bound or structured endpoint failure.
    termination: StreamTermination,
}
impl RawStreamSample {
    /// Construct an outcome only inside the active transport session.
    pub(super) fn new(rows: Vec<Row>, termination: StreamTermination) -> Self {
        Self { rows, termination }
    }

    /// Native rows, including progress received before a trap.
    #[must_use]
    pub fn rows(&self) -> &[Row] {
        &self.rows
    }

    /// Completion, caller cancellation or native endpoint-local failure.
    #[must_use]
    pub const fn termination(&self) -> &StreamTermination {
        &self.termination
    }

    /// Preserve native rows and the terminal outcome for independent typed decoding.
    #[must_use]
    pub fn into_parts(self) -> (Vec<Row>, StreamTermination) {
        (self.rows, self.termination)
    }

    /// Require a trap-free outcome before returning its native rows.
    ///
    /// # Errors
    /// Returns the structured native trap when the command failed. Call
    /// [`Self::into_parts`] instead to retain progress alongside that failure.
    pub fn into_rows(self) -> Result<Vec<Row>> {
        match self.termination {
            StreamTermination::Trap(error) => Err(error),
            StreamTermination::Complete | StreamTermination::Deadline | StreamTermination::RowLimit => Ok(self.rows),
        }
    }
}
impl fmt::Debug for RawStreamSample {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RawStreamSample")
            .field("row_count", &self.rows.len())
            .field("termination", &self.termination)
            .finish()
    }
}
