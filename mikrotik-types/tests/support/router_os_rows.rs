// SPDX-License-Identifier: MIT OR Apache-2.0

//! Shared capture format for CHR fixtures.

use mikrotik_types::Row;
use serde::Deserialize;

#[derive(Deserialize)]
pub(super) struct Capture {
    pub(super) router_os_version: String,
    pub(super) command: String,
    pub(super) rows: Vec<Row>,
}
