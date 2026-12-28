// SPDX-License-Identifier: MIT OR Apache-2.0

//! Status-only unset grammars require observed behavior rather than clearing writable fields.

use mikrotik_types::api::console::ConsoleSyntax;

use super::Context;
use super::find;
use super::inspect_unset_syntax;
use crate::schema_audit::inventory::CommandExercise;
use crate::schema_audit::inventory::CommandFailure;
use crate::schema_audit::menu_batch::MenuFamily;

/// Try every advertised status choice twice, preserving both positively created rows.
pub(super) async fn exercise(context: &mut Context<'_>, owned: &[String]) -> Result<(), CommandFailure> {
    let choices: &[&str] = match context.family {
        MenuFamily::CertificateTemplate => &["active", "inactive"],
        MenuFamily::KidControlDevice => &["all", "dynamic", "static"],
        _ => unreachable!("status-only unset dispatch requires its matched family"),
    };
    let syntax = inspect_unset_syntax(context).await?;
    if !exact_status_choices(&syntax, choices) {
        return Err(context.mismatch(
            "unset",
            "unset metadata does not advertise the expected status-only choices",
        ));
    }
    let before = context.read().await?;
    if owned.len() < 2 || owned.iter().any(|id| find(&before, id).is_none()) {
        return Err(context.mismatch(
            "unset",
            "status unset lacks its positively created target and independent peer",
        ));
    }
    for _ in 0..2 {
        for choice in choices {
            let reply = context
                .call(
                    "unset",
                    &[("numbers", owned[0].clone()), ("value-name", (*choice).into())],
                )
                .await?;
            if !reply.rows.is_empty() || !reply.completion.is_empty() {
                return Err(context.mismatch("unset", "status unset returned an unexpected response"));
            }
            if context.read().await? != before {
                return Err(context.mismatch(
                    "unset",
                    "status unset changed the target, its peer, or the full inventory",
                ));
            }
        }
    }
    let entry = context.entry("unset");
    entry.assertions += 2 + choices.len() * 6;
    entry.exercise = CommandExercise::CheckedNoOp {
        assertions: entry.assertions,
    };
    // An unchanged configuration cannot establish writable-field or mutation argument coverage.
    Ok(())
}

/// Require the complete captured definition shape, not absence of field names in arbitrary help text.
fn exact_status_choices(syntax: &[ConsoleSyntax], choices: &[&str]) -> bool {
    let [root, alternatives] = syntax else { return false };
    [root, alternatives].iter().all(|entry| {
        entry.kind.as_deref() == Some("syntax")
            && entry.symbol_type.as_deref() == Some("definition")
            && entry.nonorm == Some(false)
    }) && root.nested == Some(0)
        && root.symbol.as_deref() == Some("ValueName")
        && root.text.as_deref() == Some("")
        && alternatives.nested == Some(1)
        && alternatives.symbol.as_deref() == Some("")
        && alternatives
            .text
            .as_deref()
            .is_some_and(|text| text.split('|').map(str::trim).eq(choices.iter().copied()))
}

#[cfg(test)]
mod tests {
    use mikrotik_common::row::Row;
    use mikrotik_types::deserialize;

    use super::*;

    #[test]
    fn captured_status_grammars_require_exact_choices_and_complete_definition_shape() {
        let captures: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../../tests/fixtures/chr-status-unset-grammar.json"
        ))
        .unwrap();
        for capture in captures.as_array().unwrap() {
            let rows: Vec<Row> = serde_json::from_value(capture["rows"].clone()).unwrap();
            let mut syntax = rows
                .iter()
                .map(|row| deserialize::<ConsoleSyntax>(row).unwrap())
                .collect::<Vec<_>>();
            let choices = if capture["path"] == "certificate,unset,value-name" {
                vec!["active", "inactive"]
            } else {
                vec!["all", "dynamic", "static"]
            };
            assert!(exact_status_choices(&syntax, &choices));
            assert!(!exact_status_choices(&syntax, &["comment"]));
            assert!(!exact_status_choices(&syntax[..1], &choices));
            syntax[1].text = Some(format!("{} | comment", syntax[1].text.as_deref().unwrap()));
            assert!(!exact_status_choices(&syntax, &choices));
        }
    }
}
