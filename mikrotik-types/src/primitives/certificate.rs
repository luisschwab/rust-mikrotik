// SPDX-License-Identifier: MIT OR Apache-2.0

//! Names and optional references used by certificate configuration rows.

use alloc::string::String;
use core::convert::Infallible;
use core::fmt;
use core::num::ParseIntError;
use core::str::FromStr;

use serde::Deserialize;
use serde::Serialize;
use serde::Serializer;

use crate::ParseError;
use crate::parse_non_empty;

/// A nonempty `RouterOS` certificate name, preserving its exact casing.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct CertificateName(String);

impl CertificateName {
    /// Return the name exactly as supplied by `RouterOS`.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for CertificateName {
    type Err = ParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        parse_non_empty(value).map(Self)
    }
}

impl fmt::Display for CertificateName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for CertificateName {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// A certificate name, explicit `none`, or native unassigned-ID selection.
///
/// In an optional row field, `Some(Self::None)` differs from an absent field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertificateReference {
    /// No certificate has been selected.
    None,
    /// No certificate is assigned, represented by the `*FFFFFFFF` ID sentinel.
    Unassigned,
    /// The selected certificate's name.
    Named(CertificateName),
}

impl CertificateReference {
    /// Return the original certificate name or the `none` wire sentinel.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::None => "none",
            Self::Unassigned => "*FFFFFFFF",
            Self::Named(name) => name.as_str(),
        }
    }
}

impl FromStr for CertificateReference {
    type Err = ParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "none" => Ok(Self::None),
            "*FFFFFFFF" => Ok(Self::Unassigned),
            other => other.parse().map(Self::Named),
        }
    }
}

impl fmt::Display for CertificateReference {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl Serialize for CertificateReference {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for CertificateReference {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// SCEP progress state or server diagnostic text, preserving unknown states.
///
/// Enrollment and request status vocabularies differ across releases. The
/// observed values do not establish a closed enum, so this type retains any
/// wire text instead of rejecting an unobserved legitimate state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct CertificateScepStatus(String);

impl CertificateScepStatus {
    /// Return the state or diagnostic text exactly as supplied.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for CertificateScepStatus {
    type Err = Infallible;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Ok(Self(value.into()))
    }
}

impl fmt::Display for CertificateScepStatus {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for CertificateScepStatus {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// Revocation count, or the explicit sentinel used before a CRL is downloaded.
///
/// `Unknown` is different from an observed count of zero and from an omitted field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertificateRevokedCount {
    /// The revocation list has not supplied a count.
    Unknown,
    /// Number of revoked certificates in the downloaded list.
    Count(u64),
}

impl FromStr for CertificateRevokedCount {
    type Err = ParseIntError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value == "unknown" {
            Ok(Self::Unknown)
        } else {
            value.parse().map(Self::Count)
        }
    }
}

impl fmt::Display for CertificateRevokedCount {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unknown => formatter.write_str("unknown"),
            Self::Count(count) => count.fmt(formatter),
        }
    }
}

impl Serialize for CertificateRevokedCount {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for CertificateRevokedCount {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}
