// SPDX-License-Identifier: MIT OR Apache-2.0

//! IPv6 addressing, routing, neighbor discovery and `DHCPv6` state.

use alloc::vec::Vec;

use serde::Deserialize;
use serde::Serialize;

use super::EndpointSnapshot;
use crate::api::ip::FirewallConnection;
use crate::api::ip::Ipv6Address;
use crate::api::ip::Ipv6DhcpClient;
use crate::api::ip::Ipv6DhcpClientOption;
use crate::api::ip::Ipv6DhcpRelay;
use crate::api::ip::Ipv6DhcpRelayOption;
use crate::api::ip::Ipv6DhcpServer;
use crate::api::ip::Ipv6DhcpServerBinding;
use crate::api::ip::Ipv6DhcpServerOption;
use crate::api::ip::Ipv6DhcpServerOptionSet;
use crate::api::ip::Ipv6FirewallAddressListEntry;
use crate::api::ip::Ipv6FirewallFilterRule;
use crate::api::ip::Ipv6FirewallMangleRule;
use crate::api::ip::Ipv6FirewallNatRule;
use crate::api::ip::Ipv6FirewallRawRule;
use crate::api::ip::Ipv6NdPrefix;
use crate::api::ip::Ipv6NdPrefixDefault;
use crate::api::ip::Ipv6NdProxy;
use crate::api::ip::Ipv6NdSettings;
use crate::api::ip::Ipv6Neighbor;
use crate::api::ip::Ipv6NeighborDiscovery;
use crate::api::ip::Ipv6Pool;
use crate::api::ip::Ipv6Route;
use crate::api::ip::Ipv6Settings;

/// Endpoint snapshots collected from the `/ipv6` section.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Ipv6Snapshot {
    /// `/ipv6/dhcp-client/print` rows.
    #[serde(default)]
    pub dhcp_clients: EndpointSnapshot<Vec<Ipv6DhcpClient>>,
    /// `/ipv6/dhcp-client/option/print` rows.
    #[serde(default)]
    pub dhcp_client_options: EndpointSnapshot<Vec<Ipv6DhcpClientOption>>,
    /// `/ipv6/dhcp-server/print` rows.
    #[serde(default)]
    pub dhcp_servers: EndpointSnapshot<Vec<Ipv6DhcpServer>>,
    /// `/ipv6/dhcp-server/binding/print` rows.
    #[serde(default)]
    pub dhcp_server_bindings: EndpointSnapshot<Vec<Ipv6DhcpServerBinding>>,
    /// `/ipv6/dhcp-server/option/print` rows.
    #[serde(default)]
    pub dhcp_server_options: EndpointSnapshot<Vec<Ipv6DhcpServerOption>>,
    /// `/ipv6/dhcp-server/option/sets/print` rows.
    #[serde(default)]
    pub dhcp_server_option_sets: EndpointSnapshot<Vec<Ipv6DhcpServerOptionSet>>,
    /// `/ipv6/dhcp-relay/print` rows.
    #[serde(default)]
    pub dhcp_relays: EndpointSnapshot<Vec<Ipv6DhcpRelay>>,
    /// `/ipv6/firewall/connection/print` rows.
    #[serde(default)]
    pub firewall_connections: EndpointSnapshot<Vec<FirewallConnection>>,
    /// `/ipv6/firewall/address-list/print` rows.
    #[serde(default)]
    pub firewall_address_list_entries: EndpointSnapshot<Vec<Ipv6FirewallAddressListEntry>>,
    /// `/ipv6/firewall/filter/print` rows.
    #[serde(default)]
    pub firewall_filter_rules: EndpointSnapshot<Vec<Ipv6FirewallFilterRule>>,
    /// `/ipv6/firewall/mangle/print` rows.
    #[serde(default)]
    pub firewall_mangle_rules: EndpointSnapshot<Vec<Ipv6FirewallMangleRule>>,
    /// `/ipv6/firewall/nat/print` rows.
    #[serde(default)]
    pub firewall_nat_rules: EndpointSnapshot<Vec<Ipv6FirewallNatRule>>,
    /// `/ipv6/firewall/raw/print` rows.
    #[serde(default)]
    pub firewall_raw_rules: EndpointSnapshot<Vec<Ipv6FirewallRawRule>>,
    /// `/ipv6/pool/print` rows.
    #[serde(default)]
    pub pools: EndpointSnapshot<Vec<Ipv6Pool>>,
    /// `/ipv6/nd/settings/print` rows.
    #[serde(default)]
    pub ipv6_nd_settings_rows: EndpointSnapshot<Vec<Ipv6NdSettings>>,
    /// `/ipv6/nd/prefix/print` rows.
    #[serde(default)]
    pub ipv6_nd_prefix_rows: EndpointSnapshot<Vec<Ipv6NdPrefix>>,
    /// `/ipv6/nd/prefix/default/print` rows.
    #[serde(default)]
    pub ipv6_nd_prefix_default_rows: EndpointSnapshot<Vec<Ipv6NdPrefixDefault>>,
    /// `/ipv6/nd/proxy/print` rows.
    #[serde(default)]
    pub ipv6_nd_proxy_rows: EndpointSnapshot<Vec<Ipv6NdProxy>>,
    /// `/ipv6/dhcp-relay/option/print` rows.
    #[serde(default)]
    pub ipv6_dhcp_relay_option_rows: EndpointSnapshot<Vec<Ipv6DhcpRelayOption>>,
    /// `/ipv6/address/print` rows.
    pub ipv6_addresses: EndpointSnapshot<Vec<Ipv6Address>>,
    /// `/ipv6/neighbor/print` rows.
    pub ipv6_neighbors: EndpointSnapshot<Vec<Ipv6Neighbor>>,
    /// `/ipv6/nd/print` rows.
    pub ipv6_neighbor_discovery: EndpointSnapshot<Vec<Ipv6NeighborDiscovery>>,
    /// `/ipv6/route/print` rows.
    pub ipv6_routes: EndpointSnapshot<Vec<Ipv6Route>>,
    /// `/ipv6/settings/print` rows.
    pub ipv6_settings: EndpointSnapshot<Vec<Ipv6Settings>>,
}
