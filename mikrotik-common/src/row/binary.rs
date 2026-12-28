// SPDX-License-Identifier: MIT OR Apache-2.0

//! Byte-preserving API attributes with redacted default formatting.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

/// One reply row retaining binary values, explicit empty values, and bare attributes.
///
/// Contents may contain credentials. Values require explicit access and are omitted from `Debug`.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct BinaryRow {
    /// Ordered attributes; `None` is a bare attribute, `Some([])` an explicit empty value.
    attributes: BTreeMap<String, Option<Vec<u8>>>,
}

impl BinaryRow {
    /// Collect wire attributes without interpreting their byte values as text.
    #[must_use]
    pub fn from_attributes(attributes: impl IntoIterator<Item = (String, Option<Vec<u8>>)>) -> Self {
        Self {
            attributes: attributes.into_iter().collect(),
        }
    }

    /// Return the attribute value's bytes, including explicit empty values.
    /// Bare and missing attributes return `None`; use `contains_key` to distinguish them.
    #[must_use]
    pub fn get(&self, field: &str) -> Option<&[u8]> {
        self.attributes.get(field).and_then(|value| value.as_deref())
    }

    /// Whether the row contains the field, even when it is a bare attribute.
    #[must_use]
    pub fn contains_key(&self, field: &str) -> bool {
        self.attributes.contains_key(field)
    }

    /// Number of wire attributes, including bare attributes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.attributes.len()
    }

    /// Whether no wire attributes were returned.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.attributes.is_empty()
    }

    /// Explicitly access every field and its optional bytes; values may contain secrets.
    pub fn attributes(&self) -> impl Iterator<Item = (&str, Option<&[u8]>)> {
        self.attributes
            .iter()
            .map(|(key, value)| (key.as_str(), value.as_deref()))
    }
}

impl fmt::Debug for BinaryRow {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BinaryRow")
            .field("attribute_count", &self.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;
    use alloc::vec;

    use super::BinaryRow;

    #[test]
    fn bytes_empty_and_bare_attributes_remain_distinct_and_debug_is_redacted() {
        let row = BinaryRow::from_attributes([
            ("data".into(), Some(b"private\xff".to_vec())),
            ("empty".into(), Some(vec![])),
            ("bare".into(), None),
        ]);
        assert_eq!(row.get("data"), Some(b"private\xff".as_slice()));
        assert_eq!(row.get("empty"), Some(b"".as_slice()));
        assert!(row.contains_key("bare"));
        assert_eq!(row.get("bare"), None);
        assert!(!row.contains_key("missing"));
        assert_eq!(row.get("missing"), None);
        assert!(!format!("{row:?}").contains("private"));
        assert_eq!(row.len(), 3);
    }
}
