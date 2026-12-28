// SPDX-License-Identifier: MIT OR Apache-2.0

//! Select stopped traffic statistics properties for shared scalar verification.

use mikrotik_client::Client;
use mikrotik_common::row::Row;

use crate::schema_audit::inventory::CommandCoverage;

/// Only the measured counter and histogram properties need scalar comparisons.
pub(super) async fn probe(client: &Client, print: &str, rows: &[Row]) -> CommandCoverage {
    super::super::getters::probe(
        client,
        print,
        rows,
        &["tx-packet", "tx-byte", "lost-byte", "seq", "count", "latency", "share"],
    )
    .await
}
