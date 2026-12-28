// SPDX-License-Identifier: MIT OR Apache-2.0

//! Semantic network placement, independent of device hardware and protocols.

use core::fmt;

use serde::Deserialize;
use serde::Serialize;

/// Operator-facing topology band, ordered from provider to customer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkLayer {
    /// External transit or explicitly assigned external relationship.
    Upstream,
    /// Operator border connected to external networks.
    Edge,
    /// Infrastructure combining downstream sites.
    Aggregation,
    /// Infrastructure delivering customer connectivity.
    Access,
    /// Customer-side equipment.
    FinalCustomer,
}

impl NetworkLayer {
    /// All bands in display order.
    pub const ALL: [Self; 5] = [
        Self::Upstream,
        Self::Edge,
        Self::Aggregation,
        Self::Access,
        Self::FinalCustomer,
    ];

    /// Human-readable band heading.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Upstream => "Upstream",
            Self::Edge => "Edge",
            Self::Aggregation => "Aggregation",
            Self::Access => "Access",
            Self::FinalCustomer => "Final Customer",
        }
    }
}

impl fmt::Display for NetworkLayer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}
