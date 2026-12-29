// SPDX-License-Identifier: MIT OR Apache-2.0

//! Links reconstructed from neighbor discovery and operator input.

use alloc::vec::Vec;

use serde::Deserialize;
use serde::Serialize;

use crate::device::TopologyNodeKey;
use crate::primitives::interface::InterfaceName;
use crate::primitives::ip::DiscoveryProtocol;

/// A discovered or operator-curated topology link.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopologyLink {
    /// Local node identifier.
    pub local_node: TopologyNodeKey,
    /// Local interface name.
    pub local_interface: Option<InterfaceName>,
    /// Remote node identifier.
    pub remote_node: TopologyNodeKey,
    /// Remote interface name, when known.
    pub remote_interface: Option<InterfaceName>,
    /// Discovery protocols that reported this link.
    pub discovered_by: Vec<DiscoveryProtocol>,
    /// Confidence score from 0 to 100.
    pub confidence: u8,
}

impl TopologyLink {
    /// Return true when this link has BGP session or connection evidence.
    #[must_use]
    pub fn is_bgp(&self) -> bool {
        self.discovered_by.iter().any(
            |protocol| matches!(protocol, DiscoveryProtocol::Unknown(protocol) if protocol.eq_ignore_ascii_case("bgp")),
        )
    }

    /// Return true when this link is a bridge/VLAN management fallback.
    #[must_use]
    pub fn is_management(&self) -> bool {
        self.discovered_by.iter().any(
            |protocol| {
                matches!(protocol, DiscoveryProtocol::Unknown(protocol) if protocol.eq_ignore_ascii_case("management"))
            },
        )
    }

    /// Return true when this link only anchors an otherwise unconnected collected node.
    #[must_use]
    pub fn is_fallback(&self) -> bool {
        self.discovered_by.iter().any(
            |protocol| matches!(protocol, DiscoveryProtocol::Unknown(protocol) if protocol.eq_ignore_ascii_case("fallback")),
        )
    }

    /// Return true when this link has route next-hop evidence.
    #[must_use]
    pub fn is_route(&self) -> bool {
        self.discovered_by.iter().any(
            |protocol| matches!(protocol, DiscoveryProtocol::Unknown(protocol) if protocol.eq_ignore_ascii_case("route")),
        )
    }

    /// Return true when this link has wireless/backhaul evidence.
    #[must_use]
    pub fn is_wireless(&self) -> bool {
        self.is_registration_wireless() || self.is_heuristic_wireless()
    }

    /// Return true when this link has live registration-table evidence.
    #[must_use]
    pub fn is_registration_wireless(&self) -> bool {
        self.discovered_by.iter().any(|protocol| {
            matches!(
                protocol,
                DiscoveryProtocol::Unknown(protocol) if protocol.eq_ignore_ascii_case("wireless-registration")
            )
        })
    }

    /// Return true when this link has name/neighbor-derived wireless evidence.
    #[must_use]
    pub fn is_heuristic_wireless(&self) -> bool {
        self.discovered_by.iter().any(
            |protocol| {
                matches!(protocol, DiscoveryProtocol::Unknown(protocol) if protocol.eq_ignore_ascii_case("wireless"))
            },
        )
    }

    /// Return true when this link has direct layer-3 adjacency evidence.
    #[must_use]
    pub fn is_l3(&self) -> bool {
        self.discovered_by.iter().any(
            |protocol| matches!(protocol, DiscoveryProtocol::Unknown(protocol) if protocol.eq_ignore_ascii_case("l3")),
        )
    }

    /// Return true when reciprocal MNDP evidence identifies a physical router-radio attachment.
    #[must_use]
    pub fn is_mndp_attachment(&self) -> bool {
        self.discovered_by.iter().any(|protocol| {
            matches!(
                protocol,
                DiscoveryProtocol::Unknown(protocol) if protocol.eq_ignore_ascii_case("mndp-attachment")
            )
        })
    }
}
