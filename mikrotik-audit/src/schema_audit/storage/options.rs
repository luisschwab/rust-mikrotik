// SPDX-License-Identifier: MIT OR Apache-2.0

//! Select only independent storage contracts needed by an incremental audit.

use core::str::FromStr;

use mikrotik_types::api::service::DiskTestPattern;

/// Owned-media contracts sharing a fresh formatting precondition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnedStorageContract {
    /// Run every implemented contract, retaining independent failures.
    All,
    /// Reset counters and prove asynchronous trim without rerunning read benchmarks.
    Trim,
    /// Prove selected-disk disappearance and subsequent filesystem discovery.
    EjectScan,
}

impl OwnedStorageContract {
    /// Stable checkpoint spelling for the selected contract.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Trim => "trim",
            Self::EjectScan => "eject-scan",
        }
    }
}

impl FromStr for OwnedStorageContract {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "all" => Ok(Self::All),
            "trim" => Ok(Self::Trim),
            "eject-scan" => Ok(Self::EjectScan),
            _ => Err("owned storage contract must be all, trim or eject-scan"),
        }
    }
}

/// Typed contract and read-pattern selection for one fresh owned-media audit.
#[derive(Debug, Clone, Copy)]
pub struct OwnedStorageAuditOptions {
    /// Only this contract's operations run after mandatory filesystem preparation.
    pub(super) contract: OwnedStorageContract,
    /// Native access pattern, independently fingerprinted even in focused runs.
    pub(super) pattern: DiskTestPattern,
}

impl OwnedStorageAuditOptions {
    /// Select the exact operations and native read pattern before guest startup.
    #[must_use]
    pub const fn new(contract: OwnedStorageContract, pattern: DiskTestPattern) -> Self {
        Self { contract, pattern }
    }
}
