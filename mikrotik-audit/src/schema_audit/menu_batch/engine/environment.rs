// SPDX-License-Identifier: MIT OR Apache-2.0

//! Seed private scripting variables through `/execute`, then verify their owned IDs.

use core::time::Duration;
use std::collections::BTreeSet;

use mikrotik_types::RouterOsId;
use tokio::time::Instant;
use tokio::time::sleep;

use super::CALL_TIMEOUT;
use super::Context;
use super::matches_fields;
use crate::schema_audit::inventory::CommandExercise;
use crate::schema_audit::inventory::CommandFailure;
use crate::schema_audit::inventory::CommandOrigin;
use crate::schema_audit::inventory::empty_coverage;

/// `/execute` can finish before its background job; credit only the observed variables.
pub(super) async fn populate(context: &mut Context<'_>, owned: &mut Vec<String>) -> Result<(), CommandFailure> {
    let before = context.read().await?;
    let before_ids: BTreeSet<_> = before.iter().filter_map(|row| row.get(".id").cloned()).collect();
    for index in 0..2 {
        let attributes = context.attributes(index);
        let name = format!("auditBatchEnvironment{index}");
        if before.iter().any(|row| row.get("name") == Some(&name)) {
            return Err(context.mismatch("print", "private scripting variable already exists"));
        }
        // Only fixture constants enter source text; no user-provided values are interpolated.
        let script = format!(":global {name} \"audit-value-{index}\";");
        context.call_path("/execute", &[("script", script)]).await?;
        let deadline = Instant::now() + CALL_TIMEOUT;
        loop {
            let rows = context.read().await?;
            let matching: Vec<_> = rows.iter().filter(|row| row.get("name") == Some(&name)).collect();
            if let [row] = matching.as_slice() {
                let id = row
                    .get(".id")
                    .filter(|id| id.parse::<RouterOsId>().is_ok())
                    .ok_or_else(|| context.mismatch("print", "created scripting variable has no valid row ID"))?;
                if before_ids.contains(id) || owned.contains(id) {
                    return Err(context.mismatch("print", "created scripting variable reused a preexisting row ID"));
                }
                // Ownership permits cleanup even if the later value postcondition fails.
                owned.push(id.clone());
                if !matches_fields(context.family, &rows, id, &attributes) {
                    return Err(context.mismatch("print", "created scripting variable value did not match"));
                }
                let entry = context
                    .commands
                    .entry("/execute".into())
                    .or_insert_with(|| empty_coverage("/execute".into(), CommandOrigin::Fixture));
                entry.assertions += 3;
                entry.verified_arguments.insert("script".into());
                entry.exercise = CommandExercise::ProbedMutation {
                    assertions: entry.assertions,
                };
                break;
            }
            if !matching.is_empty() || Instant::now() >= deadline {
                return Err(context.mismatch("print", "scripting variable was duplicated or failed to appear"));
            }
            sleep(Duration::from_millis(25)).await;
        }
    }
    Ok(())
}
