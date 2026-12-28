// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bounded numeric firewall matchers with explicit negation.

use alloc::string::String;
use alloc::string::ToString as _;
use core::fmt;
use core::str::FromStr;

use serde::Deserialize;
use serde::Serialize;

use crate::ParseError;
use crate::parse_non_empty;

/// Six-bit limit shared by DSCP and `RouterOS` packet-priority matchers.
const MAX_MATCH_VALUE: u8 = 63;

/// Validated decimal matcher payload; negation belongs to the matcher.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct NumericMatcher {
    /// Numeric value after removing the optional negation marker.
    value: u8,
    /// Whether the matcher excludes the specified value.
    negated: bool,
}
impl NumericMatcher {
    /// Parse one optionally negated decimal integer without accepting ranges.
    fn parse(wire: &str) -> Result<Self, ()> {
        let (wire, negated) = wire.strip_prefix('!').map_or((wire, false), |wire| (wire, true));
        if wire.is_empty() || !wire.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(());
        }
        let value: u8 = wire.parse().map_err(|_| ())?;
        if value > MAX_MATCH_VALUE {
            return Err(());
        }
        Ok(Self { value, negated })
    }
}
impl fmt::Display for NumericMatcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.negated {
            f.write_str("!")?;
        }
        self.value.fmt(f)
    }
}

/// A DSCP value matched by a firewall rule, optionally negated.
///
/// Values range from zero through 63; wire examples are `8` and `!7`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct FirewallDscpMatch(NumericMatcher);
impl FirewallDscpMatch {
    /// Construct a bounded matcher with explicit negation.
    ///
    /// # Errors
    ///
    /// Returns an error when the value exceeds 63.
    pub const fn new(value: u8, negated: bool) -> Result<Self, ParseError> {
        if value > MAX_MATCH_VALUE {
            return Err(ParseError::FirewallDscpMatch);
        }
        Ok(Self(NumericMatcher { value, negated }))
    }
    /// Return the numeric value independently of negation.
    #[must_use]
    pub const fn value(self) -> u8 {
        self.0.value
    }
    /// Return whether this matcher excludes the specified value.
    #[must_use]
    pub const fn is_negated(self) -> bool {
        self.0.negated
    }
}
impl FromStr for FirewallDscpMatch {
    type Err = ParseError;
    fn from_str(wire: &str) -> Result<Self, Self::Err> {
        NumericMatcher::parse(wire)
            .map(Self)
            .map_err(|()| ParseError::FirewallDscpMatch)
    }
}
impl fmt::Display for FirewallDscpMatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}
impl TryFrom<String> for FirewallDscpMatch {
    type Error = ParseError;
    fn try_from(wire: String) -> Result<Self, Self::Error> {
        wire.parse()
    }
}
impl From<FirewallDscpMatch> for String {
    fn from(value: FirewallDscpMatch) -> Self {
        value.to_string()
    }
}

/// A packet priority matched by a firewall rule, optionally negated.
///
/// Values range from zero through 63; wire examples are `8` and `!7`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct FirewallPriorityMatch(NumericMatcher);
impl FirewallPriorityMatch {
    /// Construct a bounded matcher with explicit negation.
    ///
    /// # Errors
    ///
    /// Returns an error when the value exceeds 63.
    pub const fn new(value: u8, negated: bool) -> Result<Self, ParseError> {
        if value > MAX_MATCH_VALUE {
            return Err(ParseError::FirewallPriorityMatch);
        }
        Ok(Self(NumericMatcher { value, negated }))
    }
    /// Return the numeric value independently of negation.
    #[must_use]
    pub const fn value(self) -> u8 {
        self.0.value
    }
    /// Return whether this matcher excludes the specified value.
    #[must_use]
    pub const fn is_negated(self) -> bool {
        self.0.negated
    }
}
impl FromStr for FirewallPriorityMatch {
    type Err = ParseError;
    fn from_str(wire: &str) -> Result<Self, Self::Err> {
        NumericMatcher::parse(wire)
            .map(Self)
            .map_err(|()| ParseError::FirewallPriorityMatch)
    }
}
impl fmt::Display for FirewallPriorityMatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}
impl TryFrom<String> for FirewallPriorityMatch {
    type Error = ParseError;
    fn try_from(wire: String) -> Result<Self, Self::Error> {
        wire.parse()
    }
}
impl From<FirewallPriorityMatch> for String {
    fn from(value: FirewallPriorityMatch) -> Self {
        value.to_string()
    }
}

/// A nonempty firewall address-list reference, preserving its exact spelling.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct FirewallAddressListName(String);
impl FirewallAddressListName {
    /// Return the configured list name without changing its casing or whitespace.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl FromStr for FirewallAddressListName {
    type Err = ParseError;
    fn from_str(wire: &str) -> Result<Self, Self::Err> {
        parse_non_empty(wire).map(Self)
    }
}
impl fmt::Display for FirewallAddressListName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
impl TryFrom<String> for FirewallAddressListName {
    type Error = ParseError;
    fn try_from(wire: String) -> Result<Self, Self::Error> {
        wire.parse()
    }
}
impl From<FirewallAddressListName> for String {
    fn from(value: FirewallAddressListName) -> Self {
        value.0
    }
}

/// A nonempty firewall packet-mark reference, preserving its exact spelling.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct FirewallPacketMarkName(String);
impl FirewallPacketMarkName {
    /// Return the configured packet-mark name without changing its casing or whitespace.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl FromStr for FirewallPacketMarkName {
    type Err = ParseError;
    fn from_str(wire: &str) -> Result<Self, Self::Err> {
        parse_non_empty(wire).map(Self)
    }
}
impl fmt::Display for FirewallPacketMarkName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
impl TryFrom<String> for FirewallPacketMarkName {
    type Error = ParseError;
    fn try_from(wire: String) -> Result<Self, Self::Error> {
        wire.parse()
    }
}
impl From<FirewallPacketMarkName> for String {
    fn from(value: FirewallPacketMarkName) -> Self {
        value.0
    }
}
