// SPDX-License-Identifier: MIT OR Apache-2.0

//! Validation shared by nonempty scalar values.

use alloc::borrow::ToOwned;
use alloc::string::String;

use super::ParseError;

/// Parse a string that must not be empty.
pub(crate) fn parse_non_empty(value: &str) -> Result<String, ParseError> {
    if value.is_empty() {
        Err(ParseError::NonEmptyString)
    } else {
        Ok(value.to_owned())
    }
}
