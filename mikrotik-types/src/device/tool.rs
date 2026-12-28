// SPDX-License-Identifier: MIT OR Apache-2.0

//! Diagnostic, monitoring and traffic generation tools.

use alloc::vec::Vec;

use serde::Deserialize;
use serde::Serialize;

use super::EndpointSnapshot;
use crate::api::tool::BandwidthServer;
use crate::api::tool::BandwidthServerSession;
use crate::api::tool::Email;
use crate::api::tool::Graphing;
use crate::api::tool::MacServerPing;
use crate::api::tool::Netwatch;
use crate::api::tool::Romon;
use crate::api::tool::RomonPort;
use crate::api::tool::Sms;
use crate::api::tool::Sniffer;
use crate::api::tool::SnifferConnection;
use crate::api::tool::SnifferHost;
use crate::api::tool::SnifferPacket;
use crate::api::tool::SnifferProtocol;
use crate::api::tool::ToolGraphingInterface;
use crate::api::tool::ToolGraphingQueue;
use crate::api::tool::ToolGraphingResource;
use crate::api::tool::ToolMacServer;
use crate::api::tool::ToolMacServerMacWinbox;
use crate::api::tool::TrafficGenerator;
use crate::api::tool::TrafficGeneratorLatencyDistribution;
use crate::api::tool::TrafficGeneratorPort;
use crate::api::tool::TrafficGeneratorStatistics;
use crate::api::tool::TrafficGeneratorStream;
use crate::api::tool::TrafficMonitor;
use crate::api::tool::TrafficPacketTemplate;
use crate::api::tool::TrafficRawPacketTemplate;

/// Endpoint snapshots collected from the `/tool` section.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ToolSnapshot {
    /// `/tool/traffic-monitor/print` rows.
    #[serde(default)]
    pub traffic_monitors: EndpointSnapshot<Vec<TrafficMonitor>>,
    /// `/tool/graphing/resource/print` rows.
    #[serde(default)]
    pub tool_graphing_resources: EndpointSnapshot<Vec<ToolGraphingResource>>,
    /// `/tool/netwatch/print` rows.
    #[serde(default)]
    pub netwatch: EndpointSnapshot<Vec<Netwatch>>,
    /// `/tool/graphing/queue/print` rows.
    #[serde(default)]
    pub tool_graphing_queue_rows: EndpointSnapshot<Vec<ToolGraphingQueue>>,
    /// `/tool/mac-server/print` rows.
    #[serde(default)]
    pub tool_mac_server_rows: EndpointSnapshot<Vec<ToolMacServer>>,
    /// `/tool/mac-server/mac-winbox/print` rows.
    #[serde(default)]
    pub tool_mac_server_mac_winbox_rows: EndpointSnapshot<Vec<ToolMacServerMacWinbox>>,
    /// `/tool/graphing/interface/print` rows.
    #[serde(default)]
    pub tool_graphing_interface_rows: EndpointSnapshot<Vec<ToolGraphingInterface>>,
    /// `/tool/bandwidth-server/print` rows.
    pub bandwidth_servers: EndpointSnapshot<Vec<BandwidthServer>>,
    /// `/tool/bandwidth-server/session/print` active rows.
    #[serde(default)]
    pub bandwidth_server_sessions: EndpointSnapshot<Vec<BandwidthServerSession>>,
    /// `/tool/e-mail/print` rows.
    pub emails: EndpointSnapshot<Vec<Email>>,
    /// `/tool/graphing/print` rows.
    pub graphing: EndpointSnapshot<Vec<Graphing>>,
    /// `/tool/mac-server/ping/print` rows.
    pub mac_server_pings: EndpointSnapshot<Vec<MacServerPing>>,
    /// `/tool/romon/print` rows.
    pub romon: EndpointSnapshot<Vec<Romon>>,
    /// `/tool/romon/port/print` rows.
    pub romon_ports: EndpointSnapshot<Vec<RomonPort>>,
    /// `/tool/sms/print` rows.
    pub sms: EndpointSnapshot<Vec<Sms>>,
    /// `/tool/sniffer/print` rows.
    pub sniffers: EndpointSnapshot<Vec<Sniffer>>,
    /// `/tool/sniffer/packet/print` rows with private payloads.
    #[serde(default)]
    pub sniffer_packets: EndpointSnapshot<Vec<SnifferPacket>>,
    /// `/tool/sniffer/protocol/print` aggregate rows.
    #[serde(default)]
    pub sniffer_protocols: EndpointSnapshot<Vec<SnifferProtocol>>,
    /// `/tool/sniffer/host/print` directional traffic rows.
    #[serde(default)]
    pub sniffer_hosts: EndpointSnapshot<Vec<SnifferHost>>,
    /// `/tool/sniffer/connection/print` TCP tracking rows.
    #[serde(default)]
    pub sniffer_connections: EndpointSnapshot<Vec<SnifferConnection>>,
    /// `/tool/traffic-generator/print` rows.
    pub traffic_generators: EndpointSnapshot<Vec<TrafficGenerator>>,
    /// `/tool/traffic-generator/stats/port/print` runtime rows.
    #[serde(default)]
    pub traffic_generator_port_statistics: EndpointSnapshot<Vec<TrafficGeneratorStatistics>>,
    /// `/tool/traffic-generator/stats/stream/print` runtime rows.
    #[serde(default)]
    pub traffic_generator_stream_statistics: EndpointSnapshot<Vec<TrafficGeneratorStatistics>>,
    /// `/tool/traffic-generator/stats/raw/print` runtime rows.
    #[serde(default)]
    pub traffic_generator_raw_statistics: EndpointSnapshot<Vec<TrafficGeneratorStatistics>>,
    /// `/tool/traffic-generator/raw-packet-template/print` rows.
    #[serde(default)]
    pub traffic_raw_packet_templates: EndpointSnapshot<Vec<TrafficRawPacketTemplate>>,
    /// `/tool/traffic-generator/port/print` rows.
    #[serde(default)]
    pub traffic_generator_ports: EndpointSnapshot<Vec<TrafficGeneratorPort>>,
    /// `/tool/traffic-generator/packet-template/print` rows.
    #[serde(default)]
    pub traffic_packet_templates: EndpointSnapshot<Vec<TrafficPacketTemplate>>,
    /// `/tool/traffic-generator/stream/print` rows.
    #[serde(default)]
    pub traffic_generator_streams: EndpointSnapshot<Vec<TrafficGeneratorStream>>,
    /// `/tool/traffic-generator/stats/latency-distribution/print` rows.
    pub traffic_generator_latency_distributions: EndpointSnapshot<Vec<TrafficGeneratorLatencyDistribution>>,
}
