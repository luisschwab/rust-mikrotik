// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/port/print`, `/port/firmware/print`, `/port/remote-access`, `/port/remote-access/print`.

use alloc::string::String;
use alloc::vec::Vec;
use core::net::IpAddr;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::IpAddressSelection;
use crate::primitives::SerialPortReference;
use crate::primitives::SerialRemotePeer;

/// Response row from `/port/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Port {
    /// Device identifier supplied by the serial backend.
    pub device: Option<String>,

    /// `RouterOS` `.id` field.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// `RouterOS` `baud-rate` field.
    #[serde(rename = "baud-rate")]
    pub baud_rate: Option<String>,
    /// `RouterOS` `channels` field.
    #[serde(rename = "channels")]
    pub channels: Option<String>,
    /// `RouterOS` `data-bits` field.
    #[serde(rename = "data-bits")]
    pub data_bits: Option<String>,
    /// `RouterOS` `flow-control` field.
    #[serde(rename = "flow-control")]
    pub flow_control: Option<String>,
    /// `RouterOS` `inactive` field.
    #[serde(rename = "inactive")]
    pub inactive: Option<String>,
    /// `RouterOS` `line-state` field.
    #[serde(rename = "line-state")]
    pub line_state: Option<String>,
    /// `RouterOS` `name` field.
    #[serde(rename = "name")]
    pub name: Option<String>,
    /// `RouterOS` `parity` field.
    #[serde(rename = "parity")]
    pub parity: Option<String>,
    /// `RouterOS` `stop-bits` field.
    #[serde(rename = "stop-bits")]
    pub stop_bits: Option<String>,
    /// `RouterOS` `used-by` field.
    #[serde(rename = "used-by")]
    pub used_by: Option<String>,
}

/// Response row from `/port/firmware/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct PortFirmware {
    /// Firmware directory used for serial modems.
    pub directory: Option<String>,
    /// Whether `DirectIP` modems are ignored.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub ignore_directip_modem: Option<bool>,
}

/// Serial forwarding protocol selected by `/port/remote-access`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SerialAccessProtocol {
    /// Raw serial bytes over a TCP stream.
    Raw,
    /// RFC 2217 Telnet COM port control.
    Rfc2217,
    /// Raw TCP listener in the expanded v7 serial forwarding schema.
    #[serde(rename = "tcp-server")]
    TcpServer,
    /// Outbound TCP serial forwarding connection.
    #[serde(rename = "tcp-client")]
    TcpClient,
    /// UDP serial forwarding.
    Udp,
}

/// Response row from `/port/remote-access/print` on v6 or v7.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct SerialRemoteAccess {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Assigned serial port or the unassigned sentinel.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub port: Option<SerialPortReference>,
    /// Channel within the selected serial device.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub channel: Option<u32>,
    /// V7 listening TCP port.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub ip_port: Option<u16>,
    /// V6 listening TCP port.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub tcp_port: Option<u16>,
    /// Forwarding protocol.
    pub protocol: Option<SerialAccessProtocol>,
    /// V7 remote hosts, networks, or ranges with optional `@port` selectors.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub remote_addresses: Vec<SerialRemotePeer>,
    /// V6 allowed remote hosts, networks, or ranges.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub allowed_addresses: Vec<IpAddressSelection>,
    /// Local listening address, when configured.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub local_address: Option<IpAddr>,
    /// Connected remote host, when present.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub remote_address: Option<IpAddr>,
    /// Whether forwarding is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Whether the configured service is inactive.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub inactive: Option<bool>,
    /// Whether a peer currently owns the forwarding session.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub active: Option<bool>,
    /// Whether the assigned serial channel is busy.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub busy: Option<bool>,
    /// Whether serial byte logging is active.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub logging_active: Option<bool>,
    /// Current forwarding peer address.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub active_peer: Option<IpAddr>,
    /// Current forwarding peer's transport port.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub active_peer_port: Option<u16>,
    /// Configured serial byte log file.
    pub log_file: Option<String>,
    /// Administrator comment.
    pub comment: Option<String>,
}
