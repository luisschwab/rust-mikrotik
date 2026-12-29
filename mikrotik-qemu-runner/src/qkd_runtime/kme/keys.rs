// SPDX-License-Identifier: MIT OR Apache-2.0

//! Deterministic regression data, scoped to one disposable guest.

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::Serialize;

/// Private KME wire representation. Never log or include in public evidence.
#[derive(Clone, Serialize)]
pub(super) struct Key {
    /// Synthetic fixture identifier.
    #[serde(rename = "key_ID")]
    id: String,
    /// Base64-encoded fixture bytes.
    key: String,
}

/// Issued keys, including the two independent lookup controls.
pub(super) struct Bank(BTreeMap<String, Key>);

impl Default for Bank {
    fn default() -> Self {
        let mut bank = Self(BTreeMap::new());
        bank.issue(256);
        bank.issue(256);
        bank
    }
}

impl Bank {
    /// Issue a repeatable byte pattern after checking wire limits in the protocol layer.
    pub(super) fn issue(&mut self, bits: usize) -> Key {
        let index = self.0.len() + 1;
        let key = Key {
            id: format!("00000000-0000-4000-8000-{index:012x}"),
            key: STANDARD.encode(vec![index.to_le_bytes()[0]; bits / 8]),
        };
        self.0.insert(key.id.clone(), key.clone());
        key
    }

    /// Preserve request ordering and reject the entire batch if any ID is missing.
    pub(super) fn lookup(&self, ids: &[String]) -> Option<Vec<Key>> {
        if ids.is_empty() {
            return None;
        }
        ids.iter().map(|id| self.0.get(id).cloned()).collect()
    }
}
