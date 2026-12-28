// SPDX-License-Identifier: MIT OR Apache-2.0

//! Native scan acknowledgment; actual discovery is proved through disk inventory readback.
#![allow(
    clippy::empty_enums,
    reason = "Serde generates an empty field enum for this strictly empty acknowledgment."
)]

use serde::Deserialize;
use serde::Serialize;

/// Empty data row emitted by `/disk/scan` on observed v7 releases.
///
/// This acknowledgment carries no inventory or completion fields. Callers must
/// verify the resulting disk state separately. Unknown fields are rejected so
/// future native response shapes cannot silently escape modeling.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiskScanResponse {}
