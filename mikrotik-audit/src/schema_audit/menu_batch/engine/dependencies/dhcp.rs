// SPDX-License-Identifier: MIT OR Apache-2.0

//! A disabled owned queue makes legacy lease placement transitions meaningful.

use mikrotik_types::api::queue::SimpleQueue;

use super::create;
use crate::schema_audit::inventory::CommandFailure;
use crate::schema_audit::menu_batch::engine::Context;

/// Only legacy lease unset contracts require this uniquely named queue.
pub(super) async fn prepare(context: &mut Context<'_>) -> Result<(), CommandFailure> {
    create::<SimpleQueue>(
        context,
        "/queue/simple",
        &[
            ("name", "audit-batch-dhcp-lease-queue".into()),
            ("target", "192.0.2.210/32".into()),
            ("disabled", "yes".into()),
        ],
    )
    .await
}
