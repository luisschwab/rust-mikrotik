// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/ip/dhcp-client/print`, `/ip/dhcp-client/option/print`.

use alloc::string::String;
use alloc::vec::Vec;
use core::net::IpAddr;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::GatewayCheck;
use crate::primitives::SensitiveString;
use crate::primitives::interface::InterfaceName;
use crate::primitives::ip::DhcpClientStatus;
use crate::primitives::ip::IpPrefix;
use crate::primitives::system::RouterOsDuration;

/// Response row from `/ip/dhcp-client/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct DhcpClient {
    /// `CAPsMAN` controller addresses received in the active DHCP lease.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub caps_managers: Vec<IpAddr>,
    /// Authentication material for server-initiated DHCP renewal.
    #[serde(skip_serializing)]
    pub reconfigure_key: Option<SensitiveString>,
    /// Number of authenticated reconfiguration messages received by this client.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub reconfigure_last_counter: Option<u64>,
    /// Secondary NTP server received from DHCP.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub secondary_ntp: Option<IpAddr>,
    /// Primary NTP server received from DHCP.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub primary_ntp: Option<IpAddr>,

    /// Diagnostic explaining the current row state.
    #[serde(rename = ".about")]
    pub about: Option<String>,

    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Interface associated with this row.
    pub interface: Option<InterfaceName>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Address assigned to the DHCP client.
    pub address: Option<IpPrefix>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Configured gateway value.
    pub gateway: Option<IpAddr>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// DHCP server address.
    pub dhcp_server: Option<IpAddr>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Primary DNS server learned by the DHCP client.
    pub primary_dns: Option<IpAddr>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Secondary DNS server learned by the DHCP client.
    pub secondary_dns: Option<IpAddr>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Remaining time before this row expires.
    pub expires_after: Option<RouterOsDuration>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Administrative distance for installed default routes.
    pub default_route_distance: Option<u32>,
    /// Current DHCP client status.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub status: Option<DhcpClientStatus>,
    /// Comment configured on this dhcp client.
    pub comment: Option<String>,
    /// DHCP options requested or applied by the client.
    pub dhcp_options: Option<String>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether a default route is installed from this configuration.
    pub add_default_route: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this row is disabled.
    pub disabled: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this row was created dynamically by `RouterOS`.
    pub dynamic: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether `RouterOS` considers this row invalid.
    pub invalid: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether DNS servers learned from the peer are used.
    pub use_peer_dns: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether NTP servers learned from the peer are used.
    pub use_peer_ntp: Option<bool>,
    /// Whether the client accepts DHCP reconfiguration messages.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub allow_reconfigure: Option<bool>,
    /// Gateway reachability check used for installed routes.
    pub check_gateway: Option<GatewayCheck>,
    /// Routing tables where default routes are installed.
    pub default_route_tables: Option<String>,
    /// DHCP client name, when `RouterOS` exposes one.
    pub name: Option<String>,
    /// DHCP broadcast handling mode.
    pub use_broadcast: Option<String>,
}

/// Response row from `/ip/dhcp-client/option/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct DhcpClientOption {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Option name.
    pub name: Option<String>,
    /// DHCP option code.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub code: Option<u16>,
    /// Human-readable option value or expression.
    pub value: Option<String>,
    /// Encoded value as reported by `RouterOS`.
    pub raw_value: Option<String>,
    /// Whether this is a built-in option.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub default: Option<bool>,
    /// Comment configured on this option.
    pub comment: Option<String>,
}
