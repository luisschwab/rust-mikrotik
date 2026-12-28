// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/ip/proxy/connections/print`.

use alloc::string::String;
use core::net::IpAddr;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;

/// Proxy connection phases from the documented table and actual `rx-body` captures.
/// See <https://help.mikrotik.com/docs/spaces/ROS/pages/132350000/Proxy>.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProxyConnectionState {
    /// Connection finalization.
    Closing,
    /// Establishing a remote connection.
    Connecting,
    /// Converting HTTP headers or footers.
    Converting,
    /// Checking hotspot authorization.
    Hotspot,
    /// No transfer currently active.
    Idle,
    /// Resolving the remote hostname.
    Resolving,
    /// Receiving a response body; observed on both CHR heads.
    RxBody,
    /// Receiving HTTP headers.
    RxHeader,
    /// Transmitting an HTTP body.
    TxBody,
    /// Transmitting the chunk terminator.
    TxEof,
    /// Transmitting HTTP headers.
    TxHeader,
    /// Waiting for data from a peer.
    Waiting,
}

/// `/ip/proxy/connections/print` records are runtime state, not proxy access rules.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct ProxyConnection {
    /// Internal runtime connection ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Originating IP address.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub src_address: Option<IpAddr>,
    /// Destination IP address.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub dst_address: Option<IpAddr>,
    /// Protocol label on versions exposing the documented column.
    pub protocol: Option<String>,
    /// Most recently handled protocol label, present in actual CHR captures.
    pub last_protocol: Option<String>,
    /// Current HTTP connection phase.
    pub state: Option<ProxyConnectionState>,
    /// Transmitted byte counter.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub tx_bytes: Option<u64>,
    /// Received byte counter.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub rx_bytes: Option<u64>,
    /// Whether this is the server side.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub server: Option<bool>,
    /// Whether this is the client side.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub client: Option<bool>,
}
