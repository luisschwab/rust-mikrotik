// SPDX-License-Identifier: MIT OR Apache-2.0

//! Finite and infinite durations, optional durations and ranges.

use alloc::string::String;
use alloc::string::ToString as _;
use core::fmt;
use core::str::FromStr;
use core::time::Duration;

use serde::Deserialize;
use serde::Serialize;

use crate::ParseError;

/// A `RouterOS` duration, accepting compact units and clock text such as `2d03:04:05`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RouterOsDuration {
    /// Finite duration value.
    Finite(Duration),
    /// `RouterOS` sentinel duration value `never`.
    Never,
    /// `RouterOS` sentinel duration value `infinity`.
    Infinity,
    /// Unbounded IPv6 address lifetime reported as `forever`.
    Forever,
}

impl RouterOsDuration {
    /// Return the [`RouterOsDuration`] as a [`Duration`].
    #[must_use]
    pub const fn as_duration(&self) -> Duration {
        match self {
            Self::Finite(duration) => *duration,
            Self::Never | Self::Infinity | Self::Forever => Duration::MAX,
        }
    }
}

impl FromStr for RouterOsDuration {
    type Err = ParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value == "never" {
            Ok(Self::Never)
        } else if value == "infinity" {
            Ok(Self::Infinity)
        } else if value == "forever" {
            Ok(Self::Forever)
        } else {
            parse_router_os_duration(value).map(Self::Finite)
        }
    }
}

impl fmt::Display for RouterOsDuration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Finite(duration) => write_router_os_duration(*duration, f),
            Self::Never => f.write_str("never"),
            Self::Infinity => f.write_str("infinity"),
            Self::Forever => f.write_str("forever"),
        }
    }
}

impl From<Duration> for RouterOsDuration {
    fn from(value: Duration) -> Self {
        Self::Finite(value)
    }
}

impl From<RouterOsDuration> for Duration {
    fn from(value: RouterOsDuration) -> Self {
        value.as_duration()
    }
}

impl Serialize for RouterOsDuration {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for RouterOsDuration {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// A `RouterOS` timeout that can explicitly be disabled with `none`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RouterOsDurationOrNone {
    /// No timeout is configured.
    None,
    /// A finite or sentinel `RouterOS` duration.
    Duration(RouterOsDuration),
}

impl FromStr for RouterOsDurationOrNone {
    type Err = ParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value == "none" {
            Ok(Self::None)
        } else {
            value.parse().map(Self::Duration)
        }
    }
}

impl fmt::Display for RouterOsDurationOrNone {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("none"),
            Self::Duration(duration) => duration.fmt(f),
        }
    }
}

impl Serialize for RouterOsDurationOrNone {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for RouterOsDurationOrNone {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// `RouterOS` duration range such as `0s..1m`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RouterOsDurationRange {
    /// Inclusive range start.
    start: RouterOsDuration,
    /// Inclusive range end.
    end: RouterOsDuration,
}

impl RouterOsDurationRange {
    /// Return the start of the range.
    pub const fn start(&self) -> RouterOsDuration {
        self.start
    }

    /// Return the end of the range.
    pub const fn end(&self) -> RouterOsDuration {
        self.end
    }
}

impl FromStr for RouterOsDurationRange {
    type Err = ParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (start, end) = value.split_once("..").ok_or(ParseError::RouterOsDurationRange)?;

        Ok(Self {
            start: start.parse().map_err(|_| ParseError::RouterOsDurationRange)?,
            end: end.parse().map_err(|_| ParseError::RouterOsDurationRange)?,
        })
    }
}

impl fmt::Display for RouterOsDurationRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}..{}", self.start, self.end)
    }
}

impl Serialize for RouterOsDurationRange {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for RouterOsDurationRange {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// Parse a `RouterOS` duration string into a standard duration.
fn parse_router_os_duration(value: &str) -> Result<Duration, ParseError> {
    if value.is_empty() {
        return Err(ParseError::RouterOsDuration);
    }

    if value.bytes().all(|byte| byte.is_ascii_digit()) {
        return value
            .parse::<u64>()
            .map(Duration::from_secs)
            .map_err(|_| ParseError::RouterOsDuration);
    }

    let mut remaining = value;
    let mut total = Duration::ZERO;
    let mut calendar_prefix = true;

    while !remaining.is_empty() {
        let digit_count = remaining.bytes().take_while(u8::is_ascii_digit).count();

        if digit_count == 0 {
            return Err(ParseError::RouterOsDuration);
        }

        let (number, rest) = remaining.split_at(digit_count);
        if rest.starts_with(':') {
            if !calendar_prefix {
                return Err(ParseError::RouterOsDuration);
            }
            return total
                .checked_add(parse_duration_clock(remaining)?)
                .ok_or(ParseError::RouterOsDuration);
        }
        let value = number.parse::<u64>().map_err(|_| ParseError::RouterOsDuration)?;
        let (unit, rest) = parse_duration_unit(rest)?;
        let component = unit.duration(value)?;
        calendar_prefix &= matches!(unit, DurationUnit::Weeks | DurationUnit::Days);

        total = total.checked_add(component).ok_or(ParseError::RouterOsDuration)?;
        remaining = rest;
    }

    Ok(total)
}

/// Parse clock-form durations after any week/day prefix, preserving nanoseconds.
/// Duration hours may exceed 23; minute and second components must stay below 60.
fn parse_duration_clock(value: &str) -> Result<Duration, ParseError> {
    let mut parts = value.split(':');
    let hours = parse_duration_clock_integer(parts.next().ok_or(ParseError::RouterOsDuration)?)?;
    let minutes = parse_duration_clock_integer(parts.next().ok_or(ParseError::RouterOsDuration)?)?;
    let seconds = parts.next().unwrap_or("0");
    if parts.next().is_some() || minutes >= 60 {
        return Err(ParseError::RouterOsDuration);
    }
    let (seconds, fraction) = seconds
        .split_once('.')
        .map_or((seconds, None), |(seconds, fraction)| (seconds, Some(fraction)));
    let seconds = parse_duration_clock_integer(seconds)?;
    if seconds >= 60 {
        return Err(ParseError::RouterOsDuration);
    }
    let mut nanos = 0;
    if let Some(fraction) = fraction {
        if fraction.is_empty() || fraction.len() > 9 || !fraction.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(ParseError::RouterOsDuration);
        }
        nanos = fraction.parse::<u32>().map_err(|_| ParseError::RouterOsDuration)?;
        // At most nine decimal digits make scaling to nanoseconds overflow-free.
        for _ in fraction.len()..9 {
            nanos *= 10;
        }
    }
    duration_from_secs(hours, 3_600)?
        .checked_add(Duration::from_secs(minutes * 60 + seconds))
        .and_then(|duration| duration.checked_add(Duration::from_nanos(u64::from(nanos))))
        .ok_or(ParseError::RouterOsDuration)
}

/// Clock components contain unsigned decimal digits only, without a leading sign.
fn parse_duration_clock_integer(value: &str) -> Result<u64, ParseError> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(ParseError::RouterOsDuration);
    }
    value.parse().map_err(|_| ParseError::RouterOsDuration)
}

/// Units accepted by `RouterOS` duration strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DurationUnit {
    /// Week unit.
    Weeks,
    /// Day unit.
    Days,
    /// Hour unit.
    Hours,
    /// Minute unit.
    Minutes,
    /// Second unit.
    Seconds,
    /// Millisecond unit.
    Milliseconds,
    /// Microsecond unit.
    Microseconds,
    /// Nanosecond unit.
    Nanoseconds,
}

impl DurationUnit {
    /// Convert a numeric component in this unit into a duration.
    fn duration(self, value: u64) -> Result<Duration, ParseError> {
        match self {
            Self::Weeks => duration_from_secs(value, 7 * 24 * 60 * 60),
            Self::Days => duration_from_secs(value, 24 * 60 * 60),
            Self::Hours => duration_from_secs(value, 60 * 60),
            Self::Minutes => duration_from_secs(value, 60),
            Self::Seconds => Ok(Duration::from_secs(value)),
            Self::Milliseconds => Ok(Duration::from_millis(value)),
            Self::Microseconds => Ok(Duration::from_micros(value)),
            Self::Nanoseconds => Ok(Duration::from_nanos(value)),
        }
    }
}

/// Convert a seconds-based unit into a duration with overflow checking.
fn duration_from_secs(value: u64, multiplier: u64) -> Result<Duration, ParseError> {
    value
        .checked_mul(multiplier)
        .map(Duration::from_secs)
        .ok_or(ParseError::RouterOsDuration)
}

/// Parse the next duration unit suffix and return the remaining string.
fn parse_duration_unit(value: &str) -> Result<(DurationUnit, &str), ParseError> {
    if let Some(rest) = value.strip_prefix("min") {
        Ok((DurationUnit::Minutes, rest))
    } else if let Some(rest) = value.strip_prefix("ms") {
        Ok((DurationUnit::Milliseconds, rest))
    } else if let Some(rest) = value.strip_prefix("us") {
        Ok((DurationUnit::Microseconds, rest))
    } else if let Some(rest) = value.strip_prefix("ns") {
        Ok((DurationUnit::Nanoseconds, rest))
    } else if let Some(rest) = value.strip_prefix('w') {
        Ok((DurationUnit::Weeks, rest))
    } else if let Some(rest) = value.strip_prefix('d') {
        Ok((DurationUnit::Days, rest))
    } else if let Some(rest) = value.strip_prefix('h') {
        Ok((DurationUnit::Hours, rest))
    } else if let Some(rest) = value.strip_prefix('m') {
        Ok((DurationUnit::Minutes, rest))
    } else if let Some(rest) = value.strip_prefix('s') {
        Ok((DurationUnit::Seconds, rest))
    } else {
        Err(ParseError::RouterOsDuration)
    }
}

/// Format a standard duration using compact `RouterOS` duration units.
fn write_router_os_duration(duration: Duration, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let mut seconds = duration.as_secs();
    let milliseconds = duration.subsec_millis();
    let microseconds = duration.subsec_micros() % 1_000;
    let nanoseconds = duration.subsec_nanos() % 1_000;
    let weeks = seconds / (7 * 24 * 60 * 60);
    seconds %= 7 * 24 * 60 * 60;
    let days = seconds / (24 * 60 * 60);
    seconds %= 24 * 60 * 60;
    let hours = seconds / (60 * 60);
    seconds %= 60 * 60;
    let minutes = seconds / 60;
    seconds %= 60;

    if duration.is_zero() {
        return f.write_str("0s");
    }

    if weeks > 0 {
        write!(f, "{weeks}w")?;
    }
    if days > 0 {
        write!(f, "{days}d")?;
    }
    if hours > 0 {
        write!(f, "{hours}h")?;
    }
    if minutes > 0 {
        write!(f, "{minutes}m")?;
    }
    if seconds > 0 {
        write!(f, "{seconds}s")?;
    }
    if milliseconds > 0 {
        write!(f, "{milliseconds}ms")?;
    }
    if microseconds > 0 {
        write!(f, "{microseconds}us")?;
    }
    if nanoseconds > 0 {
        write!(f, "{nanoseconds}ns")?;
    }

    Ok(())
}
