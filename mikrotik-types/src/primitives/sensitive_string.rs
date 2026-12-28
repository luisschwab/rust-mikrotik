// SPDX-License-Identifier: MIT OR Apache-2.0

//! Text values with redacted debug output.

use alloc::string::String;
use core::fmt;

use serde::Deserialize;

/// Sensitive text returned by `RouterOS`.
///
/// Its debug representation is always redacted. Owning response fields should
/// also use `serde(skip_serializing)` so snapshots cannot persist the value.
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(transparent)]
pub struct SensitiveString(String);

impl SensitiveString {
    /// Wrap sensitive text without exposing it through formatting.
    #[must_use]
    pub fn new(value: String) -> Self {
        Self(value)
    }

    /// Expose the sensitive value deliberately.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SensitiveString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}
