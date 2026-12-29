// SPDX-License-Identifier: MIT OR Apache-2.0

//! Version, calendar, duration, byte size and time zone values returned by `RouterOS`.

mod byte_size;
mod calendar;
mod duration;
#[cfg(test)]
mod tests;
mod time_zone;
mod version;

pub use byte_size::RouterOsByteSize;
pub use calendar::RouterOsDate;
pub use calendar::RouterOsDateTime;
pub use calendar::RouterOsTime;
pub use duration::RouterOsDuration;
pub use duration::RouterOsDurationOrNone;
pub use duration::RouterOsDurationRange;
pub use time_zone::RouterOsTimeZoneOffset;
pub use version::RouterOsVersion;
