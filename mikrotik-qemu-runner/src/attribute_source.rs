// SPDX-License-Identifier: MIT OR Apache-2.0

//! Resolve runtime fixture values without interpolating them into command text.

use core::fmt;
use core::iter::once;
use std::collections::BTreeMap;
use std::collections::BTreeSet;

use mikrotik_client::Client;
use mikrotik_common::row::Row;
use serde::Deserialize;

use crate::Error;
use crate::Result;

/// One printed fixture field supplying a command attribute at execution time.
///
/// Useful for generated credentials and identifiers. Values are sent directly
/// as binary API attributes and are never retained in the scenario configuration.
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouterAttributeSource {
    /// Attribute name receiving the selected field's exact wire value.
    pub argument: String,
    /// Finite print command returning the source row.
    pub command: String,
    /// Exact matches that must select precisely one source row.
    pub select: BTreeMap<String, String>,
    /// Field read from the selected source row.
    pub field: String,
}

impl fmt::Debug for RouterAttributeSource {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RouterAttributeSource")
            .field("argument", &self.argument)
            .field("command", &self.command)
            .field("selector_fields", &self.select.keys().collect::<Vec<_>>())
            .field("field", &self.field)
            .finish()
    }
}

impl RouterAttributeSource {
    /// Require a finite print and explicit source selection before starting a guest.
    pub(crate) fn validate(&self) -> Result<()> {
        if self.argument.is_empty()
            || self.field.is_empty()
            || !self.command.starts_with('/')
            || !self.command.ends_with("/print")
            || self.select.is_empty()
            || self.select.keys().any(String::is_empty)
        {
            return Err(Error::Config(format!(
                "{}: attribute source requires an argument, field, finite print and nonempty selector",
                self.command
            )));
        }
        Ok(())
    }

    /// Read one unique source field without showing selected values in errors.
    pub(crate) async fn resolve(&self, client: &Client, router: &str) -> Result<String> {
        let properties = self.projection();
        let rows = client.call(&self.command, &[(".proplist", Some(&properties))]).await?;
        self.select_value(&rows, router)
    }

    /// Request only selector and source fields, excluding unrelated binary/private attributes.
    fn projection(&self) -> String {
        self.select
            .keys()
            .map(String::as_str)
            .chain(once(self.field.as_str()))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>()
            .join(",")
    }

    /// Keep missing and ambiguous source rows distinct from missing source fields.
    fn select_value(&self, rows: &[Row], router: &str) -> Result<String> {
        let selected = rows
            .iter()
            .filter(|row| self.select.iter().all(|(field, value)| row.get(field) == Some(value)))
            .collect::<Vec<_>>();
        if selected.len() != 1 {
            return Err(Error::Assertion {
                router: router.to_owned(),
                command: self.command.clone(),
                message: format!("attribute source selected {} rows; expected one", selected.len()),
            });
        }
        selected[0].get(&self.field).cloned().ok_or_else(|| Error::Assertion {
            router: router.to_owned(),
            command: self.command.clone(),
            message: format!("attribute source is missing field `{}`", self.field),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RouterCommand;

    #[test]
    fn projections_keep_only_selection_and_required_runtime_fields() {
        assert_eq!(source().projection(), "password,used");
        let file = RouterAttributeSource {
            argument: "numbers".into(),
            command: "/file/print".into(),
            select: BTreeMap::from([("name".into(), "owned.pcap".into())]),
            field: ".id".into(),
        };
        assert_eq!(file.projection(), ".id,name");
        assert!(!file.projection().contains("contents"));
    }

    fn source() -> RouterAttributeSource {
        RouterAttributeSource {
            argument: "challenge-password".to_owned(),
            command: "/certificate/scep-server/otp/print".to_owned(),
            select: BTreeMap::from([("used".to_owned(), "false".to_owned())]),
            field: "password".to_owned(),
        }
    }

    #[test]
    fn sources_require_unique_rows_and_preserve_values_without_exposing_them() {
        let source = source();
        let row = Row::from([
            ("used".to_owned(), "false".to_owned()),
            ("password".to_owned(), "generated-fixture-secret with spaces".to_owned()),
        ]);
        assert_eq!(
            source.select_value(core::slice::from_ref(&row), "fixture").unwrap(),
            "generated-fixture-secret with spaces"
        );
        for rows in [Vec::new(), vec![row.clone(), row]] {
            let error = source.select_value(&rows, "fixture").unwrap_err();
            assert!(!error.to_string().contains("generated-fixture-secret"));
            assert!(error.to_string().contains(&source.command));
        }
        let missing = Row::from([("used".to_owned(), "false".to_owned())]);
        assert!(
            source
                .select_value(&[missing], "fixture")
                .unwrap_err()
                .to_string()
                .contains("missing field `password`")
        );
        let mut secret_selector = source;
        secret_selector
            .select
            .insert("password".to_owned(), "selector-secret".to_owned());
        assert!(!format!("{secret_selector:?}").contains("selector-secret"));
    }

    #[test]
    fn source_validation_rejects_unbounded_commands_and_empty_selection() {
        source().validate().unwrap();
        for command in ["/certificate/scep-server/otp/listen", "print", "/file/read"] {
            let invalid = RouterAttributeSource {
                command: command.to_owned(),
                ..source()
            };
            assert!(invalid.validate().is_err());
        }
        let invalid = RouterAttributeSource {
            select: BTreeMap::new(),
            ..source()
        };
        assert!(invalid.validate().is_err());
    }
    #[test]
    fn sourced_argument_validation_rejects_duplicate_and_constant_values() {
        let command = RouterCommand::new("/certificate/add-scep").with_attribute_source(source());
        command.validate_attribute_sources().unwrap();
        assert!(
            command
                .clone()
                .with_attribute_source(source())
                .validate_attribute_sources()
                .is_err()
        );
        assert!(
            command
                .with_attribute("challenge-password", "fixed-secret")
                .validate_attribute_sources()
                .is_err()
        );
    }
}
