// SPDX-License-Identifier: MIT OR Apache-2.0

//! DHCP identity and delegated-prefix wire values.

use alloc::format;
use alloc::string::String;
use alloc::string::ToString as _;
use core::fmt;
use core::str::FromStr;

use serde::Deserialize;
use serde::Serialize;

use crate::ParseError;
use crate::primitives::ip::IpPrefix;
use crate::primitives::system::RouterOsDuration;

/// Bridge relay agent identifier text, including `RouterOS` substitution variables.
///
/// Preserve expression spelling; variable expansion remains the router's job.
/// Console metadata limits the configured expression to 255 characters;
/// this does not validate the size or syntax of its expanded payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct DhcpAgentIdTemplate(String);
impl DhcpAgentIdTemplate {
    /// Original expression, without expanding host or interface information.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl FromStr for DhcpAgentIdTemplate {
    type Err = ParseError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value.chars().count() > 255 {
            return Err(ParseError::DhcpAgentIdTemplate);
        }
        Ok(Self(value.to_string()))
    }
}
impl TryFrom<String> for DhcpAgentIdTemplate {
    type Error = ParseError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        value.parse()
    }
}
impl From<DhcpAgentIdTemplate> for String {
    fn from(value: DhcpAgentIdTemplate) -> Self {
        value.0
    }
}
impl fmt::Display for DhcpAgentIdTemplate {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// A DHCP unique identifier rendered as hexadecimal bytes by `RouterOS`.
///
/// Legacy v6 binding rows can expose only the hardware-address payload rather
/// than the full DUID. Both forms preserve their bytes without inventing a header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct DhcpDuid(String);
impl DhcpDuid {
    /// Return canonical lowercase hexadecimal with its `0x` prefix.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
    /// Return the hexadecimal bytes without the display prefix.
    #[must_use]
    pub fn payload(&self) -> &str {
        &self.0[2..]
    }
}
impl FromStr for DhcpDuid {
    type Err = ParseError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let hex = value
            .strip_prefix("0x")
            .or_else(|| value.strip_prefix("0X"))
            .unwrap_or(value);
        if hex.is_empty() || hex.len() % 2 != 0 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(ParseError::DhcpDuid);
        }
        Ok(Self(format!("0x{}", hex.to_ascii_lowercase())))
    }
}
impl TryFrom<String> for DhcpDuid {
    type Error = ParseError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        value.parse()
    }
}
impl From<DhcpDuid> for String {
    fn from(value: DhcpDuid) -> Self {
        value.0
    }
}
impl fmt::Display for DhcpDuid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A delegated IPv6 prefix and its remaining lifetime in one API field.
///
/// Captured clients render this as `2001:db8:600::/64, 1m51s`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct DhcpDelegatedPrefix {
    /// Validated IPv6 network returned by the server.
    prefix: IpPrefix,
    /// Remaining valid lifetime paired with that network.
    expires_after: RouterOsDuration,
}
impl DhcpDelegatedPrefix {
    /// Return the delegated IPv6 prefix.
    #[must_use]
    pub fn prefix(&self) -> &IpPrefix {
        &self.prefix
    }
    /// Return its remaining valid lifetime.
    #[must_use]
    pub fn expires_after(&self) -> RouterOsDuration {
        self.expires_after
    }
}
impl FromStr for DhcpDelegatedPrefix {
    type Err = ParseError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (prefix, lifetime) = value.split_once(',').ok_or(ParseError::DhcpDelegatedPrefix)?;
        let prefix: IpPrefix = prefix.trim().parse().map_err(|_| ParseError::DhcpDelegatedPrefix)?;
        if !prefix.address().is_ipv6() {
            return Err(ParseError::DhcpDelegatedPrefix);
        }
        let expires_after = lifetime.trim().parse().map_err(|_| ParseError::DhcpDelegatedPrefix)?;
        Ok(Self { prefix, expires_after })
    }
}
impl TryFrom<String> for DhcpDelegatedPrefix {
    type Error = ParseError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        value.parse()
    }
}
impl From<DhcpDelegatedPrefix> for String {
    fn from(value: DhcpDelegatedPrefix) -> Self {
        value.to_string()
    }
}
impl fmt::Display for DhcpDelegatedPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}, {}", self.prefix, self.expires_after)
    }
}
