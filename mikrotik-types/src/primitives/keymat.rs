// SPDX-License-Identifier: MIT OR Apache-2.0

//! Closed algorithm domains used by local and remote key material providers.

use core::fmt;
use core::str::FromStr;

use serde::Deserialize;
use serde::Serialize;

use crate::ParseError;

/// Source of key material for a configured provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KeymatProviderKind {
    /// External quantum key distribution service.
    Qkd,
    /// Local HMAC based key derivation.
    Hkdf,
}
impl FromStr for KeymatProviderKind {
    type Err = ParseError;
    fn from_str(wire: &str) -> Result<Self, Self::Err> {
        match wire {
            "qkd" => Ok(Self::Qkd),
            "hkdf" => Ok(Self::Hkdf),
            _ => Err(ParseError::KeymatAlgorithm),
        }
    }
}
impl fmt::Display for KeymatProviderKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Qkd => "qkd",
            Self::Hkdf => "hkdf",
        })
    }
}

/// Digest algorithm used by the HKDF provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HkdfHash {
    /// SHA-256 digest.
    Sha256,
    /// SHA-512 digest.
    Sha512,
}
impl FromStr for HkdfHash {
    type Err = ParseError;
    fn from_str(wire: &str) -> Result<Self, Self::Err> {
        match wire {
            "sha256" => Ok(Self::Sha256),
            "sha512" => Ok(Self::Sha512),
            _ => Err(ParseError::KeymatAlgorithm),
        }
    }
}
impl fmt::Display for HkdfHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Sha256 => "sha256",
            Self::Sha512 => "sha512",
        })
    }
}
