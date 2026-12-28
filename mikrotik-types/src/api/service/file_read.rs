// SPDX-License-Identifier: MIT OR Apache-2.0

//! File-content responses from the binary API.

use serde::Deserialize;
use serde::Serialize;

use crate::primitives::SensitiveBytes;

/// One chunk returned by `/file/read`.
///
/// File contents can include exported configuration and credentials, so the
/// data is redacted from debugging and omitted from serialized snapshots.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FileReadChunk {
    /// Bytes returned for the requested byte offset and chunk size.
    #[serde(skip_serializing)]
    pub data: Option<SensitiveBytes>,
}

#[cfg(test)]
mod tests {
    use alloc::borrow::ToOwned;
    use alloc::format;

    use mikrotik_common::row::Row;

    use super::FileReadChunk;

    #[test]
    fn file_read_chunk_decodes_wire_data_without_exposing_it() {
        let row = Row::from([("data".to_owned(), "audit".to_owned())]);
        let chunk = crate::deserialize::<FileReadChunk>(&row).unwrap();
        assert_eq!(chunk.data.as_ref().unwrap().expose_secret(), b"audit");
        assert!(!format!("{chunk:?}").contains("audit"));
        assert_eq!(serde_json::to_string(&chunk).unwrap(), "{}");
    }
}
