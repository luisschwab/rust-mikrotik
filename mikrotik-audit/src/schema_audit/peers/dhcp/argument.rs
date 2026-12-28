// SPDX-License-Identifier: MIT OR Apache-2.0

//! Distinguish supported settings from checked version-specific unknown arguments.

use mikrotik_client::Client;
use mikrotik_client::Error as ClientError;
use mikrotik_common::row::Row;

use super::call;
use super::readback::missing;
use crate::Error;
use crate::Result;
use crate::schema_audit::inventory::CommandCoverage;
use crate::schema_audit::inventory::CommandExercise;
use crate::schema_audit::inventory::CommandOrigin;
use crate::schema_audit::inventory::empty_coverage;

/// Probe one writable argument, checking either its value or unchanged stable owned rows.
pub(super) async fn probe(
    client: &Client,
    command: &str,
    number: &str,
    argument: &str,
    value: &str,
) -> Result<(CommandCoverage, bool)> {
    let menu = command.strip_suffix("/set").ok_or_else(|| missing(command))?;
    let print = format!("{menu}/print");
    let projection = format!(".id,name,interface,address,mac-address,server,disabled,dynamic,{argument}");
    let before = call(client, &print, &[(".proplist", Some(&projection))]).await?;
    if !before.iter().any(|row| row.get(".id").is_some_and(|id| id == number)) {
        return Err(missing(command));
    }
    let result = call(client, command, &[("numbers", Some(number)), (argument, Some(value))]).await;
    let mut entry = empty_coverage(command.into(), CommandOrigin::Fixture);
    match result {
        Ok(_) => {
            let after = call(client, &print, &[(".proplist", Some(&projection))]).await?;
            if !after.iter().any(|row| {
                row.get(".id").is_some_and(|id| id == number)
                    && row
                        .get(argument)
                        .is_some_and(|actual| actual == value || value == "yes" && actual == "true")
            }) {
                return Err(missing(command));
            }
            entry.assertions = 1;
            entry.exercise = CommandExercise::ProbedMutation { assertions: 1 };
            entry.verified_arguments.extend(["numbers".into(), argument.into()]);
            Ok((entry, true))
        }
        Err(Error::Client(ClientError::Trap { message, .. })) if message.contains("unknown parameter") => {
            let after = call(client, &print, &[(".proplist", Some(&projection))]).await?;
            if !unchanged(&before, &after, number) {
                return Err(missing(command));
            }
            entry.assertions = 3;
            entry.exercise = CommandExercise::CheckedRejection { assertions: 3 };
            entry.rejected_arguments.insert(argument.into());
            Ok((entry, false))
        }
        Err(error) => Err(error),
    }
}

/// Require the original selector and every stable peer row, independent of ordering.
fn unchanged(before: &[Row], after: &[Row], number: &str) -> bool {
    let mut before: Vec<_> = before.iter().collect();
    let mut after: Vec<_> = after.iter().collect();
    before.sort();
    after.sort();
    before.iter().any(|row| row.get(".id").is_some_and(|id| id == number)) && before == after
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejected_settings_require_the_selected_row_and_unchanged_peers() {
        let row = |id: &str| Row::from([(".id".into(), id.into()), ("disabled".into(), "false".into())]);
        let before = vec![row("*1"), row("*2")];
        assert!(unchanged(&before, &[row("*2"), row("*1")], "*1"));
        assert!(!unchanged(&before, &before, "*3"));
        assert!(!unchanged(&before, &[row("*1")], "*1"));
        let mut changed = before.clone();
        changed[1].insert("disabled".into(), "true".into());
        assert!(!unchanged(&before, &changed, "*1"));
        changed = before.clone();
        changed[0].insert("allow-reconfigure".into(), "true".into());
        assert!(!unchanged(&before, &changed, "*1"));
    }
}
