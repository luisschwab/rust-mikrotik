// SPDX-License-Identifier: MIT OR Apache-2.0

//! Typed decoding that retains arbitrary binary attribute values.

use alloc::string::ToString;
use core::str;

use serde::de::DeserializeOwned;
use serde_json::Error;
use serde_json::Value;

use crate::row::BinaryRow;

/// Decode binary attributes and report every field ignored by the response model.
///
/// UTF-8 attributes retain normal string decoding. Other values are byte arrays,
/// suitable for sensitive byte models. Explicit empty values remain empty strings.
///
/// # Errors
/// Returns a deserialization error when a field does not match the response model.
pub fn deserialize_binary_with_ignored<T, F>(row: &BinaryRow, mut on_ignored: F) -> Result<T, Error>
where
    T: DeserializeOwned,
    F: FnMut(&str),
{
    let object = row.attributes().map(|(key, bytes)| {
        let value = match bytes {
            None => Value::Null,
            Some(bytes) => match str::from_utf8(bytes) {
                Ok(text) => Value::String(text.into()),
                Err(_) => Value::Array(bytes.iter().copied().map(Value::from).collect()),
            },
        };
        (key.into(), value)
    });
    serde_ignored::deserialize(Value::Object(object.collect()), |path| on_ignored(&path.to_string()))
}
