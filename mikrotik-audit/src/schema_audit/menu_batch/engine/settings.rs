// SPDX-License-Identifier: MIT OR Apache-2.0

//! Checked singleton transitions on fresh disposable guests only.

use std::collections::BTreeSet;

use mikrotik_types::primitives::UtcOffset;

use super::Context;
use super::probe_absent_menu;
use crate::schema_audit::inventory::CommandExercise;
use crate::schema_audit::inventory::CommandFailure;
use crate::schema_audit::inventory::CommandFailureKind;
use crate::schema_audit::menu_batch::MenuFamily;

/// Singleton changes cannot use row ownership markers; the runner requires a
/// fresh single guest with no bootstrap or links before these contracts run.
pub(super) async fn exercise(context: &mut Context<'_>, operations: &BTreeSet<String>) {
    let Some((field, first, second)) = context.family.settings_values() else {
        return;
    };
    if context.family == MenuFamily::WatchdogSettings {
        // Native CHR may print the default timer as enabled even when the
        // emulated platform has no watchdog. Establish a software-only fixture
        // before changing independent settings; this guest is always disposable.
        if let Err(error) = set_value(context, "watchdog-timer", "no").await {
            context.failed(error);
            return;
        }
        context.mutation("set", 1, ["watchdog-timer"]);
    }
    let original = match read_value(context, field).await {
        Ok(value) => value,
        Err(error) => {
            let absent = error.kind == CommandFailureKind::Unsupported;
            context.failed(error);
            if absent {
                probe_absent_menu(context, operations).await;
            }
            return;
        }
    };
    let changed = alternative(field, &original, first, second);
    for operation in ["get", "set", "reset"] {
        if !operations.contains(operation) {
            continue;
        }
        let result = match operation {
            "get" => getter(context, field, &original).await,
            "set" => reversible_set(context, field, &original, changed).await,
            _ => reset(context, field, &original, changed).await,
        };
        if let Err(error) = result {
            context.failed(error);
            // Restore the original value even after a rejected reset or readback.
            if operation != "get"
                && let Err(error) = set_value(context, field, &original).await
            {
                context.failed(error);
            }
        }
    }
}

/// Read exactly one typed settings row, never substituting a missing value.
async fn read_value(context: &mut Context<'_>, field: &str) -> Result<String, CommandFailure> {
    let rows = context.read().await?;
    if rows.len() != 1 {
        return Err(context.mismatch("print", "singleton did not return exactly one typed settings row"));
    }
    rows[0]
        .get(field)
        .cloned()
        .ok_or_else(|| context.mismatch("print", "singleton fixture property is absent"))
}

/// Compare boolean wire spellings while preserving literal identity and note text.
fn equal(field: &str, left: &str, right: &str) -> bool {
    fn normalized(value: &str) -> &str {
        match value {
            "yes" => "true",
            "no" => "false",
            other => other,
        }
    }
    if matches!(field, "name" | "note") {
        return left == right;
    }
    normalized(left) == normalized(right)
}

/// Always choose an actual transition, even if the initial value varies by release.
fn alternative<'a>(field: &str, original: &str, first: &'a str, second: &'a str) -> &'a str {
    if equal(field, original, first) { second } else { first }
}

/// Verify a singleton scalar without inventing an item selector.
async fn getter(context: &mut Context<'_>, field: &str, original: &str) -> Result<(), CommandFailure> {
    let result = context.call("get", &[("value-name", field.into())]).await?;
    if !result.completion.get("ret").is_some_and(|value| {
        if context.family == MenuFamily::ManualClockSettings {
            offset_getter_matches(value, original)
        } else {
            equal(field, value, original)
        }
    }) {
        return Err(context.mismatch("get", "singleton scalar did not match its typed print value"));
    }
    let entry = context.entry("get");
    entry.returned_properties.insert(field.into());
    entry.verified_properties.insert(field.into());
    entry.assertions += 1;
    entry.exercise = CommandExercise::Read { rows: 1 };
    Ok(())
}

/// Manual clock getters return seconds; v6 exposes negative values as unsigned 32-bit words.
fn offset_getter_matches(actual: &str, printed: &str) -> bool {
    let Ok(offset) = printed.parse::<UtcOffset>() else {
        return false;
    };
    let seconds = actual.parse::<i32>().ok().or_else(|| {
        actual
            .parse::<u32>()
            .ok()
            .map(|word| i32::from_ne_bytes(word.to_ne_bytes()))
    });
    seconds == Some(offset.as_seconds())
}

/// Require both a changed value and successful restoration.
async fn reversible_set(
    context: &mut Context<'_>,
    field: &str,
    original: &str,
    changed: &str,
) -> Result<(), CommandFailure> {
    set_value(context, field, changed).await?;
    set_value(context, field, original).await?;
    context.mutation("set", 2, [field]);
    Ok(())
}

/// Each setting change has an immediate strict typed readback.
async fn set_value(context: &mut Context<'_>, field: &str, value: &str) -> Result<(), CommandFailure> {
    context.call("set", &[(field, value.into())]).await?;
    if !equal(field, &read_value(context, field).await?, value) {
        return Err(context.mismatch("set", "singleton changed value did not match its typed readback"));
    }
    Ok(())
}

/// Reset a nondefault value, preserving an explicitly required property on trap.
async fn reset(context: &mut Context<'_>, field: &str, original: &str, changed: &str) -> Result<(), CommandFailure> {
    if context.family == MenuFamily::WebserverSettings {
        return webserver_reset(context, field, original, changed).await;
    }
    // A bare watchdog reset enables the physical timer, which native v7 CHR
    // cannot provide. Preserve its actual initial state while resetting the
    // independent software property under test.
    let mut arguments = if context.family == MenuFamily::WatchdogSettings {
        vec![("watchdog-timer", read_value(context, "watchdog-timer").await?)]
    } else {
        Vec::new()
    };
    set_value(context, field, changed).await?;
    if let Err(error) = context.call("reset", &arguments).await {
        if error.kind != CommandFailureKind::Trap {
            return Err(error);
        }
        arguments.push((field, original.into()));
        context.call("reset", &arguments).await?;
    }
    if !equal(field, &read_value(context, field).await?, original) {
        return Err(context.mismatch("reset", "singleton nondefault value was not restored by reset"));
    }
    if let Some((_, timer)) = arguments.iter().find(|(name, _)| *name == "watchdog-timer")
        && !equal("watchdog-timer", &read_value(context, "watchdog-timer").await?, timer)
    {
        return Err(context.mismatch("reset", "watchdog reset changed the preserved timer setting"));
    }
    context.mutation("reset", 2, arguments.iter().map(|(field, _)| *field));
    Ok(())
}

/// Captured webserver resets accept the call but preserve nondefault settings.
async fn webserver_reset(
    context: &mut Context<'_>,
    field: &str,
    original: &str,
    changed: &str,
) -> Result<(), CommandFailure> {
    set_value(context, field, changed).await?;
    let before = context.read().await?;
    for _ in 0..2 {
        let response = context.call("reset", &[]).await?;
        if !response.rows.is_empty() || !response.completion.is_empty() || context.read().await? != before {
            return Err(context.mismatch("reset", "webserver reset changed the nondefault settings"));
        }
    }
    set_value(context, field, original).await?;
    let entry = context.entry("reset");
    entry.assertions += 6;
    entry.exercise = CommandExercise::CheckedNoOp { assertions: 6 };
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn changed_value_is_nondefault_for_each_boolean_wire_spelling() {
        for original in ["true", "false", "yes", "no"] {
            assert!(!equal(
                "enabled",
                original,
                alternative("enabled", original, "yes", "no")
            ));
        }
        assert_eq!(alternative("name", "MikroTik", "audit", "alternate"), "audit");
        assert_eq!(alternative("name", "audit", "audit", "alternate"), "alternate");
    }

    #[test]
    fn manual_offsets_match_signed_and_v6_unsigned_seconds_only() {
        for (wire, print) in [
            ("0", "+00:00"),
            ("3600", "+01:00"),
            ("-7200", "-02:00"),
            ("4294960096", "-02:00"),
        ] {
            assert!(offset_getter_matches(wire, print));
        }
        for (wire, print) in [
            ("-7200", "+02:00"),
            ("3601", "+01:00"),
            ("4294967296", "+00:00"),
            ("garbage", "+00:00"),
            ("0", "+00:60"),
        ] {
            assert!(!offset_getter_matches(wire, print));
        }
        assert!(!equal("time-zone", "3600", "+01:00"));
    }

    #[test]
    fn text_comparison_does_not_fold_case_or_ignore_whitespace() {
        assert!(!equal("note", "audit ", "audit"));
        assert!(!equal("name", "Audit", "audit"));
        assert!(!equal("enabled", "", "false"));
        assert!(!equal("name", "yes", "true"));
        assert!(!equal("note", "no", "false"));
    }
}
