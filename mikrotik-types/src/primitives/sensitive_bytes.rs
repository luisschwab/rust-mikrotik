// SPDX-License-Identifier: MIT OR Apache-2.0

//! Arbitrary file bytes with explicit access and redacted formatting.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use serde::Deserialize;
use serde::Deserializer;

/// Potentially sensitive file contents, including non-UTF-8 bytes.
///
/// Deliberately does not implement serialization or display.
#[derive(Clone, PartialEq, Eq)]
pub struct SensitiveBytes(Vec<u8>);

impl SensitiveBytes {
    /// Explicitly access the contents; callers must avoid logging credentials.
    #[must_use]
    pub fn expose_secret(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for SensitiveBytes {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("<redacted>")
    }
}

impl<'de> Deserialize<'de> for SensitiveBytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum WireBytes {
            /// Text API value, preserving its UTF-8 bytes.
            Text(String),
            /// Byte array supplied by binary fixtures.
            Bytes(Vec<u8>),
        }
        WireBytes::deserialize(deserializer).map(|value| {
            Self(match value {
                WireBytes::Text(text) => text.into_bytes(),
                WireBytes::Bytes(bytes) => bytes,
            })
        })
    }
}
