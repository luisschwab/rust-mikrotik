// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/ip/dhcp-server/lease/print`.

use alloc::string::String;
use alloc::vec::Vec;
use core::net::IpAddr;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::FirewallAddressListName;
use crate::primitives::QueueTypeName;
use crate::primitives::SensitiveString;
use crate::primitives::ip::DhcpLeaseStatus;
use crate::primitives::ip::DhcpReconfigureStatus;
use crate::primitives::ip::MacAddress;
use crate::primitives::system::RouterOsDuration;

/// Response row from `/ip/dhcp-server/lease/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct DhcpLease {
    /// Lease-specific DHCP option names.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub dhcp_option: Vec<String>,
    /// Configured relay circuit identifier matcher in its original wire syntax.
    pub agent_circuit_id: Option<String>,
    /// Configured relay remote identifier matcher in its original wire syntax.
    pub agent_remote_id: Option<String>,
    /// Circuit identifier reported by the active relay.
    pub active_agent_circuit_id: Option<String>,
    /// Remote identifier reported by the active relay.
    pub active_agent_remote_id: Option<String>,
    /// Server-side progress of an authenticated reconfiguration attempt.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub reconfigure_status: Option<DhcpReconfigureStatus>,
    /// Authentication material for server-initiated DHCP renewal.
    #[serde(skip_serializing)]
    pub reconfigure_key: Option<SensitiveString>,
    /// Number of authenticated reconfiguration messages sent for this lease.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub reconfigure_last_sent: Option<u64>,
    /// Lease-specific lifetime after renewal.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub lease_time: Option<RouterOsDuration>,
    /// Address lists associated with a bound static lease.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub address_lists: Vec<FirewallAddressListName>,
    /// Combined rate and burst policy, preserving the complete wire grammar.
    pub rate_limit: Option<String>,
    /// Whether IPv4 and IPv6 leases may share a generated queue.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub allow_dual_stack_queue: Option<bool>,
    /// Placement of the generated queue, such as `first` on v6.
    pub insert_queue_before: Option<String>,
    /// Queue discipline selected by v7 for this lease.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub queue_type: Option<QueueTypeName>,
    /// Whether this reservation denies access to the client.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub block_access: Option<bool>,
    /// Client vendor class identifier.
    pub class_id: Option<String>,

    /// Src mac address reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub src_mac_address: Option<MacAddress>,
    /// Always broadcast reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub always_broadcast: Option<bool>,
    /// Comment reported by `RouterOS`.
    pub comment: Option<String>,
    /// Use src mac reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub use_src_mac: Option<bool>,

    /// Internal `RouterOS` row id.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Configured or leased address.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub address: Option<IpAddr>,
    /// Active address, when bound.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub active_address: Option<IpAddr>,
    /// Configured or leased MAC address.
    pub mac_address: Option<MacAddress>,
    /// Active MAC address, when bound.
    pub active_mac_address: Option<MacAddress>,
    /// DHCP lease hostname, when the client provides one.
    pub host_name: Option<String>,
    /// DHCP server name.
    pub server: Option<String>,
    /// Active DHCP server name.
    pub active_server: Option<String>,
    /// DHCP lease status.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub status: Option<DhcpLeaseStatus>,
    /// Client id.
    pub client_id: Option<String>,
    /// Active client id.
    pub active_client_id: Option<String>,
    /// Lease age.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub age: Option<RouterOsDuration>,
    /// Expiration duration.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub expires_after: Option<RouterOsDuration>,
    /// Last seen duration.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub last_seen: Option<RouterOsDuration>,
    /// Whether the lease is blocked.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub blocked: Option<bool>,
    /// Whether the lease is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Whether the lease is dynamic.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub dynamic: Option<bool>,
    /// Whether the lease came from `RADIUS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub radius: Option<bool>,
}
