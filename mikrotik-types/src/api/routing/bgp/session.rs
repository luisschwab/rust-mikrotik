// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/routing/bgp/session/print`.

use alloc::string::String;
use alloc::vec::Vec;
use core::net::IpAddr;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::BgpAddressFamily;
use crate::primitives::BgpRole;
use crate::primitives::BgpSessionName;
use crate::primitives::FirewallAddressListName;
use crate::primitives::routing::BgpSessionState;
use crate::primitives::system::RouterOsDateTime;
use crate::primitives::system::RouterOsDuration;

/// Response row from `/routing/bgp/session/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct BgpSession {
    /// Presence flag marking a session explicitly stopped by its control command.
    #[serde(deserialize_with = "crate::optional_presence_bool")]
    pub stopped: Option<bool>,

    /// Presence flag identifying an external BGP session.
    #[serde(deserialize_with = "crate::optional_presence_bool")]
    pub ebgp: Option<bool>,
    /// Presence flag identifying an internal BGP session.
    #[serde(deserialize_with = "crate::optional_presence_bool")]
    pub ibgp: Option<bool>,
    /// Whether the negotiated session traverses multiple IP hops.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub multihop: Option<bool>,
    /// Local relationship explicitly reported on an internal session.
    #[serde(rename = "local.role", deserialize_with = "crate::optional_from_str")]
    pub local_role: Option<BgpRole>,
    /// Families for which the local endpoint sent an end-of-RIB marker.
    #[serde(rename = "local.eor", deserialize_with = "crate::comma_list_from_str")]
    pub local_eor: Vec<BgpAddressFamily>,
    /// Families for which the remote endpoint sent an end-of-RIB marker.
    #[serde(rename = "remote.eor", deserialize_with = "crate::comma_list_from_str")]
    pub remote_eor: Vec<BgpAddressFamily>,
    /// TCP port used by a peer on a nondefault BGP port.
    #[serde(rename = "remote.port", deserialize_with = "crate::optional_from_str")]
    pub remote_port: Option<u16>,
    /// Hold timer advertised in the remote OPEN message.
    #[serde(rename = "remote.hold-time", deserialize_with = "crate::optional_from_str")]
    pub remote_hold_time: Option<RouterOsDuration>,
    /// Remote graceful-restart interval in whole seconds.
    #[serde(rename = "remote.gr-time", deserialize_with = "crate::optional_from_str")]
    pub remote_gr_time: Option<u32>,
    /// Families advertised by the remote graceful-restart capability.
    #[serde(rename = "remote.gr-afi", deserialize_with = "crate::comma_list_from_str")]
    pub remote_gr_afi: Vec<BgpAddressFamily>,

    /// Retain sent prefix attributes for saved-advertisement diagnostics.
    #[serde(rename = "output.keep-sent-attributes", deserialize_with = "crate::optional_bool")]
    pub output_keep_sent_attributes: Option<bool>,
    /// Firewall address list used to originate networks on this active session.
    #[serde(rename = "output.network", deserialize_with = "crate::optional_from_str")]
    pub output_network: Option<FirewallAddressListName>,
    /// Internal `RouterOS` session row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Session name.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub name: Option<BgpSessionName>,
    /// BGP instance that owns the session.
    pub instance: Option<String>,
    /// Negotiated hold timer.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub hold_time: Option<RouterOsDuration>,
    /// Negotiated keepalive timer.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub keepalive_time: Option<RouterOsDuration>,
    /// Time when the connection last started.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub last_started: Option<RouterOsDateTime>,
    /// Time when the session last stopped; retained on inactive session rows.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub last_stopped: Option<RouterOsDateTime>,
    /// Local endpoint address.
    #[serde(rename = "local.address", deserialize_with = "crate::optional_from_str")]
    pub local_address: Option<IpAddr>,
    /// Local address families as `RouterOS` reports them.
    #[serde(rename = "local.afi", deserialize_with = "crate::comma_list_from_str")]
    pub local_afi: Vec<BgpAddressFamily>,
    /// Local autonomous system number.
    #[serde(rename = "local.as", deserialize_with = "crate::optional_from_str")]
    pub local_as: Option<u32>,
    /// Bytes sent by the local endpoint.
    #[serde(rename = "local.bytes", deserialize_with = "crate::optional_from_str")]
    pub local_bytes: Option<u64>,
    /// Capabilities advertised by the local endpoint.
    #[serde(rename = "local.capabilities", deserialize_with = "crate::comma_list_from_str")]
    pub local_capabilities: Vec<String>,
    /// Local cluster ID, when route reflection is in use.
    #[serde(rename = "local.cluster-id", deserialize_with = "crate::optional_from_str")]
    pub local_cluster_id: Option<IpAddr>,
    /// Local BGP router ID.
    #[serde(rename = "local.id", deserialize_with = "crate::optional_from_str")]
    pub local_id: Option<IpAddr>,
    /// Messages sent by the local endpoint.
    #[serde(rename = "local.messages", deserialize_with = "crate::optional_from_str")]
    pub local_messages: Option<u64>,
    /// Remote peer address.
    #[serde(alias = "remote.address")]
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub remote_address: Option<IpAddr>,
    /// Remote autonomous system number.
    #[serde(alias = "remote.as")]
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub remote_as: Option<u32>,
    /// Remote address families as `RouterOS` reports them.
    #[serde(rename = "remote.afi", deserialize_with = "crate::comma_list_from_str")]
    pub remote_afi: Vec<BgpAddressFamily>,
    /// Bytes received from the remote endpoint.
    #[serde(rename = "remote.bytes", deserialize_with = "crate::optional_from_str")]
    pub remote_bytes: Option<u64>,
    /// Capabilities advertised by the remote endpoint.
    #[serde(rename = "remote.capabilities", deserialize_with = "crate::comma_list_from_str")]
    pub remote_capabilities: Vec<String>,
    /// Remote BGP router ID.
    #[serde(rename = "remote.id", deserialize_with = "crate::optional_from_str")]
    pub remote_id: Option<IpAddr>,
    /// Messages received from the remote endpoint.
    #[serde(rename = "remote.messages", deserialize_with = "crate::optional_from_str")]
    pub remote_messages: Option<u64>,
    /// Routing input process ID.
    #[serde(rename = "input.procid", deserialize_with = "crate::optional_from_str")]
    pub input_procid: Option<u32>,
    /// Routing output process ID.
    #[serde(rename = "output.procid", deserialize_with = "crate::optional_from_str")]
    pub output_procid: Option<u32>,
    /// Number of accepted prefixes.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub prefix_count: Option<u32>,
    /// Length of the current connection.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub uptime: Option<RouterOsDuration>,
    /// Session state.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub state: Option<BgpSessionState>,
    /// Whether the session is established.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub established: Option<bool>,
}
