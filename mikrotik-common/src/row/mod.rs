// SPDX-License-Identifier: MIT OR Apache-2.0

//! Raw `RouterOS` row types.

mod binary;

use alloc::collections::BTreeMap;
use alloc::string::String;

pub use self::binary::BinaryRow;

/// A raw `RouterOS` API row keyed by `RouterOS` property name.
pub type Row = BTreeMap<String, String>;
