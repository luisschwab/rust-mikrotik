// SPDX-License-Identifier: MIT OR Apache-2.0

//! Declarative response assertions for reproducible scenario regressions.

use core::fmt;
use core::iter::once;
use core::str::from_utf8;
use core::time::Duration;
use std::collections::BTreeMap;

use mikrotik_client::Client;
use mikrotik_common::row::BinaryRow;
use mikrotik_common::row::Row;
use serde::Deserialize;
use tokio::time::Instant;
use tokio::time::sleep;
use tokio::time::timeout_at;

use crate::BootstrapResponseAudit;
use crate::Error;
use crate::Result;
use crate::bootstrap_response;

/// Interval between read-only polls for asynchronous `RouterOS` state.
const ASSERTION_POLL_INTERVAL: Duration = Duration::from_millis(100);

/// A unique printed row whose internal ID supplies a mutation command's `numbers` argument.
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouterTarget {
    /// Exact finite print command used to find the row.
    pub command: String,
    /// Exact wire field matches that must select one row.
    pub select: BTreeMap<String, String>,
}

impl fmt::Debug for RouterTarget {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RouterTarget")
            .field("command", &self.command)
            .field("selector_fields", &self.select.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl RouterTarget {
    /// Reject unsafe or ambiguous row selectors before a guest starts.
    pub(crate) fn validate(&self, mutation: &str) -> Result<()> {
        if !self.command.starts_with('/') || !self.command.ends_with("/print") || self.select.is_empty() {
            return Err(Error::Config(format!(
                "{}: target requires a print command and nonempty selector",
                self.command
            )));
        }
        if mutation.rsplit_once('/').map(|(menu, _)| menu) != self.command.strip_suffix("/print") {
            return Err(Error::Config(format!(
                "{mutation}: target command {} must print the same menu",
                self.command
            )));
        }
        if self.select.keys().any(String::is_empty) {
            return Err(Error::Config(format!(
                "{}: target field must not be empty",
                self.command
            )));
        }
        Ok(())
    }

    /// Resolve exactly one row ID without exposing selector or response values.
    pub(crate) async fn resolve(&self, client: &Client, router: &str) -> Result<String> {
        let rows = if self.command == "/file/print" {
            // V6 prints binary contents by default, even for an unrelated file.
            let properties = once(".id")
                .chain(self.select.keys().map(String::as_str))
                .collect::<Vec<_>>()
                .join(",");
            let filters = self
                .select
                .iter()
                .map(|(field, value)| (field.as_str(), value.as_str()))
                .collect::<Vec<_>>();
            client
                .call_with_equal_filters(&self.command, &[(".proplist", Some(&properties))], &filters)
                .await?
                .rows
        } else {
            client.call(&self.command, &[]).await?
        };
        let selected = rows
            .iter()
            .filter(|row| self.select.iter().all(|(field, value)| row.get(field) == Some(value)))
            .collect::<Vec<_>>();
        if selected.len() != 1 {
            return Err(Error::Assertion {
                router: router.to_owned(),
                command: self.command.clone(),
                message: format!("target selector matched {} rows; expected one", selected.len()),
            });
        }
        selected[0].get(".id").cloned().ok_or_else(|| Error::Assertion {
            router: router.to_owned(),
            command: self.command.clone(),
            message: "selected row has no `.id`".to_owned(),
        })
    }
}

/// Expected rows after a scenario command. Values are never included in diagnostics.
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResponseExpectation {
    /// Exact field matches selecting the rows under test; empty selects every row.
    #[serde(default)]
    pub select: BTreeMap<String, String>,
    /// Exact number of selected rows, including zero for removal assertions.
    pub count: usize,
    /// Treat `count` as a positive lower bound for repeated native progress samples.
    #[serde(default)]
    pub at_least: bool,
    /// Optional deadline for polling a read-only print command after asynchronous changes.
    #[serde(default)]
    pub within_seconds: u16,
    /// Fields that must be present on every selected row, even if their value is empty.
    #[serde(default)]
    pub fields: Vec<String>,
    /// Fields that must be absent, distinct from present empty or false values.
    #[serde(default)]
    pub absent_fields: Vec<String>,
    /// Field values that must match on every selected row.
    #[serde(default)]
    pub values: BTreeMap<String, String>,
    /// Fields that must exist and differ from the supplied value on every row.
    /// Useful for resets whose defaults vary across releases or architectures.
    #[serde(default)]
    pub different_values: BTreeMap<String, String>,
    /// Fields that must contain positive unsigned decimal integers.
    #[serde(default)]
    pub positive_fields: Vec<String>,
}

impl fmt::Debug for ResponseExpectation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResponseExpectation")
            .field("selector_fields", &self.select.keys().collect::<Vec<_>>())
            .field("count", &self.count)
            .field("at_least", &self.at_least)
            .field("within_seconds", &self.within_seconds)
            .field("fields", &self.fields)
            .field("absent_fields", &self.absent_fields)
            .field("positive_fields", &self.positive_fields)
            .field("value_fields", &self.values.keys().collect::<Vec<_>>())
            .field(
                "different_value_fields",
                &self.different_values.keys().collect::<Vec<_>>(),
            )
            .finish()
    }
}

impl ResponseExpectation {
    /// Validate assertion configuration before starting a guest.
    pub(crate) fn validate(&self, command: &str) -> Result<()> {
        if self.at_least && self.count == 0 {
            return Err(Error::Config(format!(
                "{command}: minimum-count assertions must require a row"
            )));
        }
        if self.within_seconds > 0 && !command.ends_with("/print") {
            return Err(Error::Config(format!("{command}: only print assertions may poll")));
        }
        if self.count == 0
            && (!self.fields.is_empty()
                || !self.absent_fields.is_empty()
                || !self.values.is_empty()
                || !self.different_values.is_empty()
                || !self.positive_fields.is_empty())
        {
            return Err(Error::Config(format!(
                "{command}: zero-row assertions cannot assert fields or values"
            )));
        }
        if self
            .select
            .keys()
            .chain(self.values.keys())
            .chain(self.different_values.keys())
            .chain(&self.fields)
            .chain(&self.absent_fields)
            .chain(&self.positive_fields)
            .any(String::is_empty)
        {
            return Err(Error::Config(format!("{command}: assertion field must not be empty")));
        }
        if self.absent_fields.iter().any(|field| {
            self.fields.contains(field)
                || self.values.contains_key(field)
                || self.select.contains_key(field)
                || self.different_values.contains_key(field)
                || self.positive_fields.contains(field)
        }) {
            return Err(Error::Config(format!(
                "{command}: a field cannot be both required and absent"
            )));
        }
        if self
            .different_values
            .iter()
            .any(|(field, value)| self.values.get(field) == Some(value) || self.select.get(field) == Some(value))
        {
            return Err(Error::Config(format!(
                "{command}: a field cannot equal and differ from the same value"
            )));
        }
        Ok(())
    }

    /// Wait for an asynchronous state transition, repeating only an explicitly opted-in read.
    pub(crate) async fn check_eventually(
        &self,
        client: &Client,
        router: &str,
        command: &str,
        attributes: &[(&str, Option<&str>)],
        mut rows: Vec<Row>,
    ) -> Result<Vec<BootstrapResponseAudit>> {
        let mut audits = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(u64::from(self.within_seconds));
        loop {
            let failure = match self.check(router, command, &rows) {
                Ok(()) => return Ok(audits),
                Err(failure) => failure,
            };
            if Instant::now() >= deadline {
                return Err(failure);
            }
            sleep(ASSERTION_POLL_INTERVAL.min(deadline.saturating_duration_since(Instant::now()))).await;
            rows = match timeout_at(deadline, client.call(command, attributes)).await {
                Ok(result) => result?,
                Err(_) => return Err(failure),
            };
            // Every native poll must pass the same strict decoder as the initial response.
            if let Some(audit) = bootstrap_response::validate(command, &rows)? {
                audits.push(audit);
            }
        }
    }

    /// Check text assertions without losing the existing string-only interface.
    pub(crate) fn check(&self, router: &str, command: &str, rows: &[Row]) -> Result<()> {
        self.check_rows(router, command, rows)
    }

    /// Compare selected binary fields against literal UTF-8 expectations without decoding unrelated bytes.
    pub(crate) fn check_binary(&self, router: &str, command: &str, rows: &[BinaryRow]) -> Result<()> {
        self.check_rows(router, command, rows)
    }

    /// Require exact row counts and field evidence without printing response values.
    fn check_rows<R: ResponseRow>(&self, router: &str, command: &str, rows: &[R]) -> Result<()> {
        let selected = rows
            .iter()
            .filter(|row| {
                self.select
                    .iter()
                    .all(|(field, value)| row.bytes(field) == Some(value.as_bytes()))
            })
            .collect::<Vec<_>>();
        let problem = if selected.len() == self.count || self.at_least && selected.len() >= self.count {
            selected.iter().find_map(|row| {
                self.fields
                    .iter()
                    .find(|field| !row.contains(field))
                    .map(|field| format!("missing required field `{field}`"))
                    .or_else(|| {
                        self.absent_fields
                            .iter()
                            .find(|field| row.contains(field))
                            .map(|field| format!("unexpected field `{field}`"))
                    })
                    .or_else(|| {
                        self.values
                            .iter()
                            .find(|(field, value)| row.bytes(field) != Some(value.as_bytes()))
                            .map(|(field, _)| format!("field `{field}` did not match its expected value"))
                    })
                    .or_else(|| {
                        self.positive_fields
                            .iter()
                            .find(|field| {
                                row.bytes(field)
                                    .and_then(|bytes| from_utf8(bytes).ok())
                                    .and_then(|value| value.parse::<u64>().ok())
                                    .is_none_or(|value| value == 0)
                            })
                            .map(|field| format!("field `{field}` is missing or is not a positive unsigned integer"))
                    })
                    .or_else(|| {
                        self.different_values
                            .iter()
                            .find(|(field, value)| row.bytes(field).is_none_or(|actual| actual == value.as_bytes()))
                            .map(|(field, _)| {
                                format!("field `{field}` was missing or did not change from the comparison value")
                            })
                    })
            })
        } else {
            Some(format!(
                "expected {}{} selected rows, received {}",
                if self.at_least { "at least " } else { "" },
                self.count,
                selected.len()
            ))
        };
        if let Some(message) = problem {
            return Err(Error::Assertion {
                router: router.to_owned(),
                command: command.to_owned(),
                message,
            });
        }
        Ok(())
    }
}

/// Shared comparisons preserve explicit empty values and bare attribute presence.
trait ResponseRow {
    /// Return value bytes without converting binary attributes to text.
    fn bytes(&self, field: &str) -> Option<&[u8]>;
    /// Distinguish a present bare attribute from a missing attribute.
    fn contains(&self, field: &str) -> bool;
}
impl ResponseRow for Row {
    fn bytes(&self, field: &str) -> Option<&[u8]> {
        self.get(field).map(String::as_bytes)
    }
    fn contains(&self, field: &str) -> bool {
        self.contains_key(field)
    }
}
impl ResponseRow for BinaryRow {
    fn bytes(&self, field: &str) -> Option<&[u8]> {
        self.get(field)
    }
    fn contains(&self, field: &str) -> bool {
        self.contains_key(field)
    }
}

#[cfg(test)]
#[path = "assertion_poll_tests.rs"]
mod poll_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn positive_assertions_reject_zero_spellings_missing_fields_and_invalid_integer_domains() {
        let mut expected: ResponseExpectation = toml::from_str("count = 1\npositive_fields = [\"bytes\"]").unwrap();
        assert!(expected.validate("/disk/test").is_ok());
        for value in ["0", "00", "-1", "18446744073709551616", "private-invalid-counter"] {
            let row = Row::from([("bytes".into(), value.into())]);
            let error = expected.check("owned", "/disk/test", &[row]).unwrap_err();
            assert!(!error.to_string().contains("private-invalid-counter"));
        }
        assert!(expected.check("owned", "/disk/test", &[Row::new()]).is_err());
        let positive = Row::from([("bytes".into(), "64".into())]);
        assert!(expected.check("owned", "/disk/test", &[positive]).is_ok());
        expected.absent_fields.push("bytes".into());
        assert!(expected.validate("/disk/test").is_err());
        expected.absent_fields.clear();
        expected.count = 0;
        assert!(expected.validate("/disk/test").is_err());
    }

    #[test]
    fn minimum_counts_require_real_matching_rows_and_validate_every_selected_sample() {
        let mut expected: ResponseExpectation = toml::from_str(
            "count = 1\nat_least = true\nselect = { seq = \"0\" }\ndifferent_values = { bytes = \"0\" }",
        )
        .unwrap();
        assert!(expected.validate("/disk/test").is_ok());
        let sample = Row::from([("seq".into(), "0".into()), ("bytes".into(), "64".into())]);
        assert!(expected.check("owned", "/disk/test", &[]).is_err());
        assert!(
            expected
                .check("owned", "/disk/test", &[sample.clone(), sample.clone()])
                .is_ok()
        );
        let zero = Row::from([("seq".into(), "0".into()), ("bytes".into(), "0".into())]);
        assert!(expected.check("owned", "/disk/test", &[sample.clone(), zero]).is_err());
        expected.at_least = false;
        assert!(
            expected
                .check("owned", "/disk/test", &[sample.clone(), sample])
                .is_err()
        );
        expected.at_least = true;
        expected.count = 0;
        assert!(expected.validate("/disk/test").is_err());
    }

    #[test]
    fn selected_file_assertions_keep_unrelated_binary_contents_and_exact_empty_values() {
        let expected = ResponseExpectation {
            select: BTreeMap::from([("name".into(), "owned.txt".into())]),
            count: 1,
            at_least: false,
            within_seconds: 0,
            fields: vec!["contents".into()],
            absent_fields: vec![],
            values: BTreeMap::from([("contents".into(), String::new())]),
            different_values: BTreeMap::new(),
            positive_fields: Vec::new(),
        };
        let binary = BinaryRow::from_attributes([
            ("name".into(), Some(b"unrelated.backup".to_vec())),
            ("contents".into(), Some(vec![0, 255, 254, 65])),
        ]);
        let empty = BinaryRow::from_attributes([
            ("name".into(), Some(b"owned.txt".to_vec())),
            ("contents".into(), Some(vec![])),
        ]);
        assert!(
            expected
                .check_binary("owned", "/file/print", &[binary.clone(), empty])
                .is_ok()
        );
        let wrong = BinaryRow::from_attributes([
            ("name".into(), Some(b"owned.txt".to_vec())),
            ("contents".into(), Some(vec![255])),
        ]);
        assert!(expected.check_binary("owned", "/file/print", &[binary, wrong]).is_err());
        let bare =
            BinaryRow::from_attributes([("name".into(), Some(b"owned.txt".to_vec())), ("contents".into(), None)]);
        assert!(expected.check_binary("owned", "/file/print", &[bare]).is_err());
    }

    #[test]
    fn reset_comparisons_require_a_present_changed_field_and_hide_values() {
        let mut expected = ResponseExpectation {
            select: BTreeMap::new(),
            count: 1,
            at_least: false,
            within_seconds: 0,
            fields: Vec::new(),
            absent_fields: Vec::new(),
            values: BTreeMap::new(),
            different_values: BTreeMap::from([("name".to_owned(), "private-reset-marker".to_owned())]),
            positive_fields: Vec::new(),
        };
        assert!(expected.validate("/system/identity/print").is_ok());
        for default_name in ["CHR", "MikroTik"] {
            assert!(
                expected
                    .check(
                        "owned",
                        "/system/identity/print",
                        &[Row::from([("name".to_owned(), default_name.to_owned())])]
                    )
                    .is_ok()
            );
        }
        for row in [
            Row::new(),
            Row::from([("name".to_owned(), "private-reset-marker".to_owned())]),
        ] {
            let error = expected.check("owned", "/system/identity/print", &[row]).unwrap_err();
            assert!(!error.to_string().contains("private-reset-marker"));
        }
        assert!(!format!("{expected:?}").contains("private-reset-marker"));
        expected.count = 0;
        assert!(expected.validate("/system/identity/print").is_err());
        expected.count = 1;
        expected.absent_fields.push("name".to_owned());
        assert!(expected.validate("/system/identity/print").is_err());
        expected.absent_fields.clear();
        expected
            .values
            .insert("name".to_owned(), "private-reset-marker".to_owned());
        assert!(expected.validate("/system/identity/print").is_err());
        expected.values.clear();
        expected
            .select
            .insert("name".to_owned(), "private-reset-marker".to_owned());
        assert!(expected.validate("/system/identity/print").is_err());
    }

    #[test]
    fn item_targets_require_a_print_and_hide_selector_values() {
        let target = RouterTarget {
            command: "/ip/vrf/print".to_owned(),
            select: BTreeMap::from([("name".to_owned(), "private-fixture-name".to_owned())]),
        };
        assert!(target.validate("/ip/vrf/set").is_ok());
        assert!(target.validate("/ip/address/remove").is_err());
        assert!(!format!("{target:?}").contains("private-fixture-name"));
        assert!(
            RouterTarget {
                command: "/ip/vrf/remove".to_owned(),
                ..target.clone()
            }
            .validate("/ip/vrf/set")
            .is_err()
        );
        assert!(
            RouterTarget {
                select: BTreeMap::new(),
                ..target
            }
            .validate("/ip/vrf/set")
            .is_err()
        );
    }

    #[test]
    fn checks_selected_rows_fields_values_and_removal_without_leaking_values() {
        let mut expected = ResponseExpectation {
            select: BTreeMap::from([("name".to_owned(), "fixture-secret".to_owned())]),
            count: 1,
            at_least: false,
            within_seconds: 0,
            absent_fields: Vec::new(),
            fields: vec![".id".to_owned()],
            values: BTreeMap::from([("disabled".to_owned(), "true".to_owned())]),
            different_values: BTreeMap::new(),
            positive_fields: Vec::new(),
        };
        let row = Row::from([
            ("name".to_owned(), "fixture-secret".to_owned()),
            (".id".to_owned(), "*1".to_owned()),
            ("disabled".to_owned(), "true".to_owned()),
        ]);
        assert!(expected.check("R1", "/user/print", &[row.clone(), Row::new()]).is_ok());
        assert!(expected.check("R1", "/user/print", &[]).is_err());
        let mut changed = row.clone();
        changed.insert("disabled".to_owned(), "wrong-secret".to_owned());
        let error = expected.check("R1", "/user/print", &[changed]).unwrap_err();
        assert!(error.to_string().contains("/user/print"));
        assert!(error.to_string().contains("disabled"));
        assert!(!format!("{error:?} {expected:?}").contains("secret"));
        let mut missing = row.clone();
        missing.remove(".id");
        assert!(expected.check("R1", "/user/print", &[missing]).is_err());
        expected.count = 0;
        assert!(expected.validate("/user/print").is_err());
        expected.fields.clear();
        expected.values.clear();
        assert!(expected.validate("/user/print").is_ok());
        assert!(expected.check("R1", "/user/print", &[]).is_ok());
        assert!(expected.check("R1", "/user/print", &[row]).is_err());
    }
    #[test]
    fn absent_fields_distinguish_omission_from_empty_and_false_without_exposing_values() {
        let mut expected: ResponseExpectation =
            serde_json::from_str(r#"{"count":1,"absent_fields":["private-key"]}"#).unwrap();
        expected.validate("/certificate/print").unwrap();
        expected.check("fixture", "/certificate/print", &[Row::new()]).unwrap();
        for value in ["", "false", "private-material"] {
            let error = expected
                .check(
                    "fixture",
                    "/certificate/print",
                    &[Row::from([("private-key".to_owned(), value.to_owned())])],
                )
                .unwrap_err();
            assert!(error.to_string().contains("unexpected field `private-key`"));
            assert!(!error.to_string().contains("private-material"));
        }
        expected.fields.push("private-key".to_owned());
        assert!(expected.validate("/certificate/print").is_err());
        expected.fields.clear();
        expected.values.insert("private-key".to_owned(), "false".to_owned());
        assert!(expected.validate("/certificate/print").is_err());
        expected.values.clear();
        expected.count = 0;
        assert!(expected.validate("/certificate/print").is_err());
    }
}
