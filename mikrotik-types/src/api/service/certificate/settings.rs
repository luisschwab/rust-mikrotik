// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/certificate/builtin/print`, `/certificate/settings/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::system::RouterOsDateTime;

/// Response row from `/certificate/builtin/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CertificateBuiltin {
    /// Alternative subject names in the certificate wire syntax.
    #[serde(rename = "subject-alt-name")]
    pub subject_alt_name: Option<String>,

    /// `RouterOS` `.id` field.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// `RouterOS` `akid` field.
    #[serde(rename = "akid")]
    pub akid: Option<String>,
    /// `RouterOS` `common-name` field.
    #[serde(rename = "common-name")]
    pub common_name: Option<String>,
    /// `RouterOS` `country` field.
    #[serde(rename = "country")]
    pub country: Option<String>,
    /// `RouterOS` `days-valid` field.
    #[serde(rename = "days-valid", deserialize_with = "crate::optional_from_str")]
    pub days_valid: Option<u32>,
    /// `RouterOS` `invalid-after` field.
    #[serde(rename = "invalid-after", deserialize_with = "crate::optional_from_str")]
    pub invalid_after: Option<RouterOsDateTime>,
    /// `RouterOS` `invalid-before` field.
    #[serde(rename = "invalid-before", deserialize_with = "crate::optional_from_str")]
    pub invalid_before: Option<RouterOsDateTime>,
    /// `RouterOS` `issuer` field.
    #[serde(rename = "issuer")]
    pub issuer: Option<String>,
    /// `RouterOS` `key-type` field.
    #[serde(rename = "key-type")]
    pub key_type: Option<String>,
    /// `RouterOS` `key-usage` field.
    #[serde(rename = "key-usage")]
    pub key_usage: Option<String>,
    /// `RouterOS` `locality` field.
    #[serde(rename = "locality")]
    pub locality: Option<String>,
    /// `RouterOS` `organization` field.
    #[serde(rename = "organization")]
    pub organization: Option<String>,
    /// `RouterOS` `serial-number` field.
    #[serde(rename = "serial-number")]
    pub serial_number: Option<String>,
    /// `RouterOS` `skid` field.
    #[serde(rename = "skid")]
    pub skid: Option<String>,
    /// `RouterOS` `state` field.
    #[serde(rename = "state")]
    pub state: Option<String>,
    /// `RouterOS` `unit` field.
    #[serde(rename = "unit")]
    pub unit: Option<String>,
}

/// Response row from `/certificate/settings/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct CertificateSettings {
    /// Certificate revocation list download policy.
    pub crl_download: Option<String>,
    /// Storage location for certificate revocation lists.
    pub crl_store: Option<String>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether certificate revocation lists are checked.
    pub crl_use: Option<bool>,
    /// Built-in certificate trust anchors enabled by `RouterOS`.
    pub builtin_trust_anchors: Option<String>,
    /// Built-in certificate trust-store policy.
    pub builtin_trust_store: Option<String>,
    /// Current default certificate settings reported by `RouterOS`.
    pub current_defaults: Option<String>,
}
