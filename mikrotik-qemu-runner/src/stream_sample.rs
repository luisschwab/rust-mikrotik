// SPDX-License-Identifier: MIT OR Apache-2.0

//! Explicit bounded sampling for disk commands that emit repeated native progress frames.

use core::num::NonZeroUsize;

use serde::Deserialize;

use crate::Error;
use crate::Result;

/// Maximum sampling duration per bootstrap operation.
const MAX_SAMPLE_SECONDS: u16 = 30;
/// Maximum retained response rows per bootstrap operation.
const MAX_SAMPLE_ROWS: usize = 1024;

/// Deadline and row bound; the client cancels the command by tag when either is reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouterStreamSample {
    /// Caller-enforced deadline, independent of any native command duration.
    seconds: u16,
    /// Positive response row bound.
    max_rows: NonZeroUsize,
}
impl RouterStreamSample {
    /// Construct bounded sampling settings.
    ///
    /// # Errors
    /// Returns an error outside 1–30 seconds or above 1,024 response rows.
    pub fn new(seconds: u16, max_rows: NonZeroUsize) -> Result<Self> {
        let sample = Self { seconds, max_rows };
        sample.validate("/disk/test")?;
        Ok(sample)
    }

    /// Sampling deadline in seconds.
    #[must_use]
    pub const fn seconds(self) -> u16 {
        self.seconds
    }

    /// Maximum retained native response rows.
    #[must_use]
    pub const fn max_rows(self) -> NonZeroUsize {
        self.max_rows
    }

    /// Reject unsupported sampling contracts and resource bounds before any guest starts.
    pub(crate) fn validate(self, command: &str) -> Result<()> {
        if !matches!(command, "/disk/test" | "/disk/monitor-traffic")
            || self.seconds == 0
            || self.seconds > MAX_SAMPLE_SECONDS
            || self.max_rows.get() > MAX_SAMPLE_ROWS
        {
            return Err(Error::Config(format!(
                "{command}: sampling requires a disk progress command, 1..=30 seconds and 1..=1024 rows"
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_bounds_reject_zero_excessive_and_unrelated_requests_before_execution() {
        let rows = NonZeroUsize::MIN;
        assert!(RouterStreamSample::new(0, rows).is_err());
        assert!(RouterStreamSample::new(31, rows).is_err());
        let sample = RouterStreamSample::new(6, rows).unwrap();
        assert!(sample.validate("/disk/test").is_ok());
        assert!(sample.validate("/disk/monitor-traffic").is_ok());
        assert!(sample.validate("/system/reboot").is_err());
        for manifest in ["seconds = 0\nmax_rows = 1", "seconds = 6\nmax_rows = 1025"] {
            let parsed: RouterStreamSample = toml::from_str(manifest).unwrap();
            assert!(parsed.validate("/disk/test").is_err());
        }
        assert!(toml::from_str::<RouterStreamSample>("seconds = 6\nmax_rows = 0").is_err());
    }
}
