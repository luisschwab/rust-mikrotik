// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/routing/bfd/interface/print`, `/routing/bfd/configuration/print`.

use alloc::string::String;
use core::fmt;
use core::str::FromStr;
use core::time::Duration;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::ParseError;
use crate::primitives::interface::InterfaceName;
use crate::primitives::system::RouterOsDuration;

/// Bare decimal seconds returned by the legacy BFD interface menu.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct BfdInterval(String);

impl BfdInterval {
    /// Return the interval as a standard duration.
    #[must_use]
    pub fn as_duration(&self) -> Duration {
        let (seconds, fraction) = self.0.split_once('.').unwrap_or((&self.0, ""));
        let seconds = seconds.parse::<u64>().unwrap_or(0);
        let nanos = fraction.parse::<u32>().unwrap_or(0) * 10_u32.pow(9 - fraction.len() as u32);
        Duration::new(seconds, nanos)
    }
}

impl FromStr for BfdInterval {
    type Err = ParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (seconds, fraction) = value.split_once('.').unwrap_or((value, ""));
        let valid = !seconds.is_empty()
            && seconds.bytes().all(|byte| byte.is_ascii_digit())
            && seconds.parse::<u64>().is_ok()
            && fraction.len() <= 9
            && (fraction.is_empty() || fraction.bytes().all(|byte| byte.is_ascii_digit()));
        if valid {
            Ok(Self(value.into()))
        } else {
            Err(ParseError::RouterOsDuration)
        }
    }
}

impl fmt::Display for BfdInterval {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for BfdInterval {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// Response row from `/routing/bfd/interface/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RoutingBfdInterface {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Whether this is the default BFD interface rule.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub default: Option<bool>,
    /// Whether this BFD interface rule is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Interface or `all` to which the rule applies.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub interface: Option<InterfaceName>,
    /// Desired transmit interval in decimal seconds.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub interval: Option<BfdInterval>,
    /// Whether the rule is invalid.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub invalid: Option<bool>,
    /// Minimum receive interval in decimal seconds.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub min_rx: Option<BfdInterval>,
    /// Detection-time multiplier.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub multiplier: Option<u8>,
    /// User-supplied rule comment, emitted after the native comment command.
    pub comment: Option<String>,
}

/// A `/routing/bfd/configuration/print` row.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RoutingBfdConfiguration {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Next row ID in the configured list order, when reported.
    #[serde(rename = ".nextid", deserialize_with = "crate::optional_from_str")]
    pub next_id: Option<RouterOsId>,
    /// Matched interface expression.
    pub interfaces: Option<String>,
    /// Minimum receive interval.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub min_rx: Option<RouterOsDuration>,
    /// Minimum transmit interval.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub min_tx: Option<RouterOsDuration>,
    /// Detection multiplier.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub multiplier: Option<u8>,
    /// Whether this entry is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Whether the configuration is currently inactive.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub inactive: Option<bool>,
    /// User-supplied comment.
    pub comment: Option<String>,
}

#[cfg(test)]
mod tests {
    use core::time::Duration;

    use super::BfdInterval;

    #[test]
    fn bfd_intervals_decode_bare_decimal_seconds() {
        assert_eq!(
            "0.2".parse::<BfdInterval>().unwrap().as_duration(),
            Duration::from_millis(200)
        );
        assert_eq!(
            "2".parse::<BfdInterval>().unwrap().as_duration(),
            Duration::from_secs(2)
        );
        assert!("0.1234567890".parse::<BfdInterval>().is_err());
    }
}
