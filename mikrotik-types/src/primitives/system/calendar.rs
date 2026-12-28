// SPDX-License-Identifier: MIT OR Apache-2.0

//! Dates, times and timestamps in current and legacy `RouterOS` formats.

use alloc::string::String;
use alloc::string::ToString as _;
use core::fmt;
use core::ops::Range;
use core::str::FromStr;

use serde::Deserialize;
use serde::Serialize;
use time::Date;
use time::Month;
use time::PrimitiveDateTime;
use time::Time;

use crate::ParseError;

/// `RouterOS` local date/time without timezone information.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RouterOsDateTime(PrimitiveDateTime);

impl RouterOsDateTime {
    /// Return the date/time value.
    #[must_use]
    pub const fn as_datetime(&self) -> PrimitiveDateTime {
        self.0
    }

    /// Return the date/time value by value.
    #[must_use]
    pub const fn into_datetime(self) -> PrimitiveDateTime {
        self.0
    }
}

impl FromStr for RouterOsDateTime {
    type Err = ParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        parse_router_os_datetime(value).map(Self)
    }
}

impl fmt::Display for RouterOsDateTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let date = self.0.date();
        let time = self.0.time();

        write!(
            f,
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            date.year(),
            u8::from(date.month()),
            date.day(),
            time.hour(),
            time.minute(),
            time.second()
        )
    }
}

impl From<PrimitiveDateTime> for RouterOsDateTime {
    fn from(value: PrimitiveDateTime) -> Self {
        Self(value)
    }
}

impl From<RouterOsDateTime> for PrimitiveDateTime {
    fn from(value: RouterOsDateTime) -> Self {
        value.0
    }
}

impl Serialize for RouterOsDateTime {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for RouterOsDateTime {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// `RouterOS` local date without timezone information.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RouterOsDate(Date);

impl RouterOsDate {
    /// Return the date value.
    pub const fn as_date(&self) -> Date {
        self.0
    }
}

impl FromStr for RouterOsDate {
    type Err = ParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        parse_router_os_date(value)
            .map(Self)
            .map_err(|_| ParseError::RouterOsDate)
    }
}

impl fmt::Display for RouterOsDate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:04}-{:02}-{:02}",
            self.0.year(),
            u8::from(self.0.month()),
            self.0.day()
        )
    }
}

impl Serialize for RouterOsDate {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for RouterOsDate {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// `RouterOS` local time without timezone information.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RouterOsTime(Time);

impl RouterOsTime {
    /// Return the time value.
    pub const fn as_time(&self) -> Time {
        self.0
    }
}

impl FromStr for RouterOsTime {
    type Err = ParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        parse_time_hms_as(value, ParseError::RouterOsTime).map(Self)
    }
}

impl fmt::Display for RouterOsTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:02}:{:02}:{:02}", self.0.hour(), self.0.minute(), self.0.second())
    }
}

impl Serialize for RouterOsTime {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for RouterOsTime {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// Parse either current ISO-like or legacy `RouterOS` date-time text.
fn parse_router_os_datetime(value: &str) -> Result<PrimitiveDateTime, ParseError> {
    if value.len() == 19 && value.as_bytes().get(4) == Some(&b'-') {
        parse_iso_like_datetime(value)
    } else {
        parse_legacy_datetime(value)
    }
}

/// Parse either current ISO-like or legacy `RouterOS` date text.
fn parse_router_os_date(value: &str) -> Result<Date, ParseError> {
    if value.len() == 10 && value.as_bytes().get(4) == Some(&b'-') {
        parse_iso_like_date_as(value, ParseError::RouterOsDate)
    } else {
        parse_legacy_date_as(value, ParseError::RouterOsDate)
    }
}

/// Parse `YYYY-MM-DD HH:MM:SS` date-time text.
fn parse_iso_like_datetime(value: &str) -> Result<PrimitiveDateTime, ParseError> {
    if value.as_bytes().get(10) != Some(&b' ') {
        return Err(ParseError::RouterOsDateTime);
    }
    let time = parse_time_hms(value.get(11..19).ok_or(ParseError::RouterOsDateTime)?)?;
    let date = parse_iso_like_date_as(&value[..10], ParseError::RouterOsDateTime)?;

    Ok(PrimitiveDateTime::new(date, time))
}

/// Parse `YYYY-MM-DD` date text using a caller-selected parse error.
fn parse_iso_like_date_as(value: &str, error: ParseError) -> Result<Date, ParseError> {
    let year = parse_i32_slice_as(value, 0..4, error)?;
    let month = parse_month_number_as(parse_u8_slice_as(value, 5..7, error)?, error)?;
    let day = parse_u8_slice_as(value, 8..10, error)?;

    if value.len() != 10 || value.as_bytes().get(4) != Some(&b'-') || value.as_bytes().get(7) != Some(&b'-') {
        return Err(error);
    }

    Date::from_calendar_date(year, month, day).map_err(|_| error)
}

/// Parse legacy `mon/DD/YYYY HH:MM:SS` date-time text.
fn parse_legacy_datetime(value: &str) -> Result<PrimitiveDateTime, ParseError> {
    let (date, time) = value.split_once(' ').ok_or(ParseError::RouterOsDateTime)?;
    Ok(PrimitiveDateTime::new(
        parse_legacy_date_as(date, ParseError::RouterOsDateTime)?,
        parse_time_hms(time)?,
    ))
}

/// Parse legacy `mon/DD/YYYY` date text using a caller-selected parse error.
fn parse_legacy_date_as(value: &str, error: ParseError) -> Result<Date, ParseError> {
    let mut date_parts = value.split('/');
    let month = parse_month_name_as(date_parts.next().ok_or(error)?, error)?;
    let day = parse_u8_as(date_parts.next().ok_or(error)?, error)?;
    let year = parse_i32_as(date_parts.next().ok_or(error)?, error)?;

    if date_parts.next().is_some() {
        return Err(error);
    }

    Date::from_calendar_date(year, month, day).map_err(|_| error)
}

/// Parse `HH:MM:SS` as a time using the date-time parse error.
fn parse_time_hms(value: &str) -> Result<Time, ParseError> {
    parse_time_hms_as(value, ParseError::RouterOsDateTime)
}

/// Parse `HH:MM:SS` as a time using a caller-selected parse error.
fn parse_time_hms_as(value: &str, error: ParseError) -> Result<Time, ParseError> {
    let mut parts = value.split(':');
    let hour = parse_u8_as(parts.next().ok_or(error)?, error)?;
    let minute = parse_u8_as(parts.next().ok_or(error)?, error)?;
    let second = parse_u8_as(parts.next().ok_or(error)?, error)?;

    if parts.next().is_some() {
        return Err(error);
    }

    Time::from_hms(hour, minute, second).map_err(|_| error)
}

/// Parse a three-letter English month name using a caller-selected parse error.
fn parse_month_name_as(value: &str, error: ParseError) -> Result<Month, ParseError> {
    if value.eq_ignore_ascii_case("jan") {
        Ok(Month::January)
    } else if value.eq_ignore_ascii_case("feb") {
        Ok(Month::February)
    } else if value.eq_ignore_ascii_case("mar") {
        Ok(Month::March)
    } else if value.eq_ignore_ascii_case("apr") {
        Ok(Month::April)
    } else if value.eq_ignore_ascii_case("may") {
        Ok(Month::May)
    } else if value.eq_ignore_ascii_case("jun") {
        Ok(Month::June)
    } else if value.eq_ignore_ascii_case("jul") {
        Ok(Month::July)
    } else if value.eq_ignore_ascii_case("aug") {
        Ok(Month::August)
    } else if value.eq_ignore_ascii_case("sep") {
        Ok(Month::September)
    } else if value.eq_ignore_ascii_case("oct") {
        Ok(Month::October)
    } else if value.eq_ignore_ascii_case("nov") {
        Ok(Month::November)
    } else if value.eq_ignore_ascii_case("dec") {
        Ok(Month::December)
    } else {
        Err(error)
    }
}

/// Parse a one-based month number using a caller-selected parse error.
fn parse_month_number_as(value: u8, error: ParseError) -> Result<Month, ParseError> {
    Month::try_from(value).map_err(|_| error)
}

/// Parse a byte range from a string as `i32` using a caller-selected parse error.
fn parse_i32_slice_as(value: &str, range: Range<usize>, error: ParseError) -> Result<i32, ParseError> {
    parse_i32_as(value.get(range).ok_or(error)?, error)
}

/// Parse a byte range from a string as `u8` using a caller-selected parse error.
fn parse_u8_slice_as(value: &str, range: Range<usize>, error: ParseError) -> Result<u8, ParseError> {
    parse_u8_as(value.get(range).ok_or(error)?, error)
}

/// Parse a string as `i32` using a caller-selected parse error.
fn parse_i32_as(value: &str, error: ParseError) -> Result<i32, ParseError> {
    value.parse().map_err(|_| error)
}

/// Parse a string as `u8` using a caller-selected parse error.
fn parse_u8_as(value: &str, error: ParseError) -> Result<u8, ParseError> {
    value.parse().map_err(|_| error)
}
