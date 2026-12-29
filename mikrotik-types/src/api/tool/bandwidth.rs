// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/tool/bandwidth-server/print`, `/tool/bandwidth-test`, `/tool/bandwidth-server/session/print`.

use alloc::string::String;
use alloc::vec::Vec;
use core::net::IpAddr;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::BandwidthTestStatus;
use crate::primitives::ip::IpPrefix;
use crate::primitives::system::RouterOsDuration;

/// Response row from `/tool/bandwidth-server/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct BandwidthServer {
    /// IPv4 networks allowed to initiate bandwidth tests.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub allowed_addresses4: Vec<IpPrefix>,
    /// IPv6 networks allowed to initiate bandwidth tests.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub allowed_addresses6: Vec<IpPrefix>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// First UDP port allocated by the bandwidth-test server.
    pub allocate_udp_ports_from: Option<u16>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Maximum concurrent sessions accepted by the service.
    pub max_sessions: Option<u32>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether clients must authenticate before using the service.
    pub authenticate: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this feature is enabled.
    pub enabled: Option<bool>,
}

/// Traffic direction relative to the bandwidth-test client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BandwidthTestDirection {
    /// Direction has not yet been negotiated.
    #[serde(rename = "(unknown)")]
    Unknown,
    /// Receive traffic sent by the server.
    Receive,
    /// Send traffic to the server.
    Transmit,
    /// Send and receive simultaneously.
    Both,
}

/// Progress records from a finite `/tool/bandwidth-test` request.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct BandwidthTestProgress {
    /// Update section index.
    #[serde(rename = ".section", deserialize_with = "crate::optional_from_str")]
    pub section: Option<u32>,
    /// Current test lifecycle state.
    pub status: Option<BandwidthTestStatus>,
    /// Elapsed duration of the test.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub duration: Option<RouterOsDuration>,
    /// Number of TCP test connections.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub connection_count: Option<u16>,
    /// Current transmit rate in bits per second.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub tx_current: Option<u64>,
    /// Transmit rate averaged over ten seconds.
    #[serde(rename = "tx-10-second-average", deserialize_with = "crate::optional_from_str")]
    pub tx_10_second_average: Option<u64>,
    /// Transmit rate averaged over this test.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub tx_total_average: Option<u64>,
    /// Current receive rate in bits per second.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub rx_current: Option<u64>,
    /// Receive rate averaged over ten seconds.
    #[serde(rename = "rx-10-second-average", deserialize_with = "crate::optional_from_str")]
    pub rx_10_second_average: Option<u64>,
    /// Receive rate averaged over this test.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub rx_total_average: Option<u64>,
    /// Number of lost UDP packets.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub lost_packets: Option<u64>,
    /// Whether packets contain random payload data.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub random_data: Option<bool>,
    /// Which endpoint sends test traffic.
    pub direction: Option<BandwidthTestDirection>,
    /// Transmit packet size in bytes.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub tx_size: Option<u32>,
    /// Receive packet size in bytes.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub rx_size: Option<u32>,
    /// Local router CPU utilization in percent.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub local_cpu_load: Option<u8>,
    /// Server CPU utilization in percent.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub remote_cpu_load: Option<u8>,
}

/// Transport used by an active bandwidth-test session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BandwidthTestProtocol {
    /// Reliable stream traffic.
    Tcp,
    /// Datagram traffic.
    Udp,
}

/// Active `/tool/bandwidth-server/session/print` rows.
///
/// Sessions exist only while a client test runs. Client addresses may be IPv4
/// or IPv4-mapped IPv6 depending on the `RouterOS` release.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct BandwidthServerSession {
    /// Internal session identifier.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Client network address, retaining its reported address family.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub client: Option<IpAddr>,
    /// Authenticated client account name.
    pub user: Option<String>,
    /// Traffic transport.
    pub protocol: Option<BandwidthTestProtocol>,
    /// Direction relative to the client.
    pub direction: Option<BandwidthTestDirection>,
    /// Whether test payload data is randomized.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub random_data: Option<bool>,
    /// Requested client transmit rate in bits per second.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub local_tx_speed: Option<u64>,
    /// Requested server transmit rate in bits per second.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub remote_tx_speed: Option<u64>,
    /// Requested TCP connection count.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub tcp_connection_count: Option<u16>,
    /// Number of lost UDP packets.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub lost_packets: Option<u64>,
    /// UDP transmit packet size in bytes.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub tx_size: Option<u32>,
    /// Current transmit rate in bits per second.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub tx_current: Option<u64>,
    /// Transmit rate averaged over ten seconds.
    #[serde(rename = "tx-10-second-average", deserialize_with = "crate::optional_from_str")]
    pub tx_10_second_average: Option<u64>,
    /// Transmit rate averaged over the session.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub tx_total_average: Option<u64>,
    /// Current receive rate in bits per second.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub rx_current: Option<u64>,
    /// Receive rate averaged over ten seconds.
    #[serde(rename = "rx-10-second-average", deserialize_with = "crate::optional_from_str")]
    pub rx_10_second_average: Option<u64>,
    /// Receive rate averaged over the session.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub rx_total_average: Option<u64>,
}
