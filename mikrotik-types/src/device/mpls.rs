// SPDX-License-Identifier: MIT OR Apache-2.0

//! MPLS forwarding, label distribution and traffic engineering.

use alloc::vec::Vec;

use serde::Deserialize;
use serde::Serialize;

use super::EndpointSnapshot;
use crate::api::service::Mpls;
use crate::api::service::MplsInterface;
use crate::api::service::MplsLdp;
use crate::api::service::MplsLdpAcceptFilter;
use crate::api::service::MplsLdpAdvertiseFilter;
use crate::api::service::MplsLdpInterface;
use crate::api::service::MplsLdpNeighbor;
use crate::api::service::MplsLocalMapping;
use crate::api::service::MplsMangleRule;
use crate::api::service::MplsRemoteMapping;
use crate::api::service::MplsSettings;
use crate::api::service::MplsTrafficEngInterface;
use crate::api::service::MplsTrafficEngPath;
use crate::api::service::TrafficEngineeringTunnel;

/// Endpoint snapshots collected from the `/mpls` section.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct MplsSnapshot {
    /// `/mpls/ldp/neighbor/print` rows.
    #[serde(default)]
    pub ldp_neighbors: EndpointSnapshot<Vec<MplsLdpNeighbor>>,
    /// `/mpls/ldp/local-mapping/print` rows.
    #[serde(default)]
    pub local_mappings: EndpointSnapshot<Vec<MplsLocalMapping>>,
    /// `/mpls/ldp/remote-mapping/print` rows.
    #[serde(default)]
    pub remote_mappings: EndpointSnapshot<Vec<MplsRemoteMapping>>,
    /// `/mpls/local-bindings/print` rows.
    #[serde(default)]
    pub legacy_local_bindings: EndpointSnapshot<Vec<MplsLocalMapping>>,
    /// `/mpls/remote-bindings/print` rows.
    #[serde(default)]
    pub legacy_remote_bindings: EndpointSnapshot<Vec<MplsRemoteMapping>>,
    /// `/mpls/print` rows.
    #[serde(default)]
    pub settings: EndpointSnapshot<Vec<Mpls>>,
    /// `/mpls/ldp/print` rows.
    #[serde(default)]
    pub mpls_ldp_rows: EndpointSnapshot<Vec<MplsLdp>>,
    /// `/mpls/ldp/interface/print` rows.
    #[serde(default)]
    pub mpls_ldp_interfaces: EndpointSnapshot<Vec<MplsLdpInterface>>,
    /// `/mpls/ldp/accept-filter/print` rows.
    #[serde(default)]
    pub mpls_ldp_accept_filters: EndpointSnapshot<Vec<MplsLdpAcceptFilter>>,
    /// `/mpls/ldp/advertise-filter/print` rows.
    #[serde(default)]
    pub mpls_ldp_advertise_filters: EndpointSnapshot<Vec<MplsLdpAdvertiseFilter>>,
    /// `/mpls/interface/print` rows.
    #[serde(default)]
    pub mpls_interface_rows: EndpointSnapshot<Vec<MplsInterface>>,
    /// `/mpls/mangle/print` rows.
    #[serde(default)]
    pub mpls_mangle_rules: EndpointSnapshot<Vec<MplsMangleRule>>,
    /// `/mpls/traffic-eng/path/print` rows.
    #[serde(default)]
    pub mpls_traffic_eng_paths: EndpointSnapshot<Vec<MplsTrafficEngPath>>,
    /// `/mpls/traffic-eng/tunnel-path/print` v6 path configurations.
    #[serde(default)]
    pub legacy_traffic_eng_paths: EndpointSnapshot<Vec<MplsTrafficEngPath>>,
    /// `/mpls/traffic-eng/interface/print` resource reservations.
    #[serde(default)]
    pub traffic_eng_interfaces: EndpointSnapshot<Vec<MplsTrafficEngInterface>>,
    /// `/mpls/traffic-eng/tunnel/print` v7 tunnel configurations.
    #[serde(default)]
    pub traffic_eng_tunnels: EndpointSnapshot<Vec<TrafficEngineeringTunnel>>,
    /// `/interface/traffic-eng/print` v6 tunnel configurations.
    #[serde(default)]
    pub legacy_traffic_eng_interfaces: EndpointSnapshot<Vec<TrafficEngineeringTunnel>>,
    /// `/mpls/settings/print` rows.
    pub mpls_settings: EndpointSnapshot<Vec<MplsSettings>>,
}
