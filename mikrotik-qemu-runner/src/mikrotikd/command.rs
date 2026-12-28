// SPDX-License-Identifier: MIT OR Apache-2.0

//! Ordered command attributes and redacted diagnostics.

use core::fmt;
use std::collections::BTreeSet;

use mikrotik_common::redaction::is_sensitive_key;

use crate::Error;
use crate::ResponseExpectation;
use crate::Result;
use crate::RouterAttributeSource;
use crate::RouterStreamSample;
use crate::RouterTarget;

/// Raw `RouterOS` command with optional attributes.
#[derive(Clone, PartialEq, Eq)]
pub struct RouterCommand {
    /// `RouterOS` API command path.
    pub command: String,
    /// Command attributes in call order.
    pub attributes: Vec<CommandAttribute>,
    /// Optional response postcondition checked immediately after execution.
    pub expectation: Option<ResponseExpectation>,
    /// Optional bounded progress collection with tagged cancellation.
    pub sample: Option<RouterStreamSample>,
    /// Optional row selector supplying the actual `numbers` ID at execution time.
    pub target: Option<RouterTarget>,
    /// Runtime fixture fields supplying command attributes without string interpolation.
    pub attribute_sources: Vec<RouterAttributeSource>,
}

impl fmt::Debug for RouterCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RouterCommand")
            .field("command", &self.command)
            .field("expectation", &self.expectation)
            .field("sample", &self.sample)
            .field("target", &self.target)
            .field("attribute_sources", &self.attribute_sources)
            .field(
                "attributes",
                &RedactedCommandAttributes {
                    command: &self.command,
                    attributes: &self.attributes,
                },
            )
            .finish()
    }
}

impl RouterCommand {
    /// Build a raw `RouterOS` command.
    #[must_use]
    pub fn new(command: impl Into<String>) -> Self {
        Self {
            command: command.into(),
            attributes: Vec::new(),
            expectation: None,
            sample: None,
            target: None,
            attribute_sources: Vec::new(),
        }
    }

    /// Require a response postcondition after executing this command.
    #[must_use]
    pub fn with_expectation(mut self, expectation: ResponseExpectation) -> Self {
        self.expectation = Some(expectation);
        self
    }

    /// Bound repeated progress replies and cancel by tag before the next bootstrap step.
    #[must_use]
    pub fn with_sample(mut self, sample: RouterStreamSample) -> Self {
        self.sample = Some(sample);
        self
    }

    /// Resolve an item ID from one printed row before running the command.
    #[must_use]
    pub fn with_target(mut self, target: RouterTarget) -> Self {
        self.target = Some(target);
        self
    }

    /// Supply one attribute from a unique printed fixture row at execution time.
    #[must_use]
    pub fn with_attribute_source(mut self, source: RouterAttributeSource) -> Self {
        self.attribute_sources.push(source);
        self
    }

    /// Reject duplicate or conflicting runtime attribute sources before guest startup.
    pub(crate) fn validate_attribute_sources(&self) -> Result<()> {
        let mut arguments = BTreeSet::new();
        for source in &self.attribute_sources {
            source.validate()?;
            if !arguments.insert(&source.argument)
                || self.attributes.iter().any(|attribute| attribute.key == source.argument)
                || (self.target.is_some() && source.argument == "numbers")
            {
                return Err(Error::Config(format!("{}: duplicate sourced attribute", self.command)));
            }
        }
        Ok(())
    }

    /// Add a key/value attribute.
    #[must_use]
    pub fn with_attribute(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.attributes.push(CommandAttribute {
            key: key.into(),
            value: Some(value.into()),
        });
        self
    }

    /// Add a flag attribute.
    #[must_use]
    pub fn with_flag(mut self, key: impl Into<String>) -> Self {
        self.attributes.push(CommandAttribute {
            key: key.into(),
            value: None,
        });
        self
    }
}

/// One `RouterOS` command attribute.
#[derive(Clone, PartialEq, Eq)]
pub struct CommandAttribute {
    /// Attribute key without leading `=`.
    pub key: String,
    /// Attribute value, or `None` for a flag attribute.
    pub value: Option<String>,
}

impl fmt::Debug for CommandAttribute {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        RedactedCommandAttribute {
            command: "",
            attribute: self,
        }
        .fmt(f)
    }
}

/// Debug wrapper that applies command-aware redaction to an attribute list.
struct RedactedCommandAttributes<'a> {
    /// `RouterOS` command path.
    command: &'a str,
    /// Command attributes in call order.
    attributes: &'a [CommandAttribute],
}

impl fmt::Debug for RedactedCommandAttributes<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut list = f.debug_list();
        for attribute in self.attributes {
            list.entry(&RedactedCommandAttribute {
                command: self.command,
                attribute,
            });
        }
        list.finish()
    }
}

/// Debug wrapper for one potentially sensitive command attribute.
struct RedactedCommandAttribute<'a> {
    /// `RouterOS` command path.
    command: &'a str,
    /// Attribute being formatted.
    attribute: &'a CommandAttribute,
}

impl fmt::Debug for RedactedCommandAttribute<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redact = is_sensitive_key(&self.attribute.key)
            || (self.command.starts_with("/snmp/community/") && self.attribute.key == "name");
        let value = if redact && self.attribute.value.is_some() {
            Some("<redacted>")
        } else {
            self.attribute.value.as_deref()
        };
        f.debug_struct("CommandAttribute")
            .field("key", &self.attribute.key)
            .field("value", &value)
            .finish()
    }
}
