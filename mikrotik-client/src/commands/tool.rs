// SPDX-License-Identifier: MIT OR Apache-2.0

//! `RouterOS` tool print command paths.

/// `RouterOS` print command `/tool/bandwidth-server/print`.
const TOOL_BANDWIDTH_SERVER_PRINT: &str = "/tool/bandwidth-server/print";

/// `RouterOS` print command `/tool/e-mail/print`.
const TOOL_EMAIL_PRINT: &str = "/tool/e-mail/print";

/// `RouterOS` print command `/tool/graphing/print`.
const TOOL_GRAPHING_PRINT: &str = "/tool/graphing/print";

/// `RouterOS` print command `/tool/mac-server/ping/print`.
const TOOL_MAC_SERVER_PING_PRINT: &str = "/tool/mac-server/ping/print";

/// `RouterOS` print command `/tool/romon/print`.
const TOOL_ROMON_PRINT: &str = "/tool/romon/print";

/// `RouterOS` print command `/tool/romon/port/print`.
const TOOL_ROMON_PORT_PRINT: &str = "/tool/romon/port/print";

/// `RouterOS` print command `/tool/sms/print`.
const TOOL_SMS_PRINT: &str = "/tool/sms/print";

/// `RouterOS` print command `/tool/sniffer/print`.
const TOOL_SNIFFER_PRINT: &str = "/tool/sniffer/print";

/// `RouterOS` print command `/tool/traffic-generator/print`.
const TOOL_TRAFFIC_GENERATOR_PRINT: &str = "/tool/traffic-generator/print";

/// `RouterOS` print command `/tool/traffic-generator/stats/latency-distribution/print`.
const TOOL_TRAFFIC_GENERATOR_LATENCY_DISTRIBUTION_PRINT: &str =
    "/tool/traffic-generator/stats/latency-distribution/print";

/// `RouterOS` print commands in this command family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Tool {
    /// `/tool/traffic-generator/stats/raw/print`.
    TrafficGeneratorRawStatistics,
    /// `/tool/traffic-generator/stats/stream/print`.
    TrafficGeneratorStreamStatistics,
    /// `/tool/traffic-generator/stats/port/print`.
    TrafficGeneratorPortStatistics,
    /// `/tool/bandwidth-server/session/print`.
    BandwidthServerSession,
    /// `/tool/traffic-monitor/print`.
    TrafficMonitor,
    /// `/tool/graphing/resource/print`.
    ToolGraphingResource,
    /// `/tool/netwatch/print`.
    Netwatch,
    /// `/tool/graphing/queue/print`.
    ToolGraphingQueue,
    /// `/tool/graphing/interface/print`.
    ToolGraphingInterface,
    /// `/tool/mac-server/mac-winbox/print`.
    ToolMacServerMacWinbox,
    /// `/tool/mac-server/print`.
    ToolMacServer,
    /// `RouterOS` print command.
    BandwidthServer,
    /// `RouterOS` print command.
    Email,
    /// `RouterOS` print command.
    Graphing,
    /// `RouterOS` print command.
    MacServerPing,
    /// `RouterOS` print command.
    Romon,
    /// `RouterOS` print command.
    RomonPort,
    /// `RouterOS` print command.
    Sms,
    /// `RouterOS` print command.
    Sniffer,
    /// `/tool/sniffer/packet/print`.
    SnifferPacket,
    /// `/tool/sniffer/protocol/print`.
    SnifferProtocol,
    /// `/tool/sniffer/host/print`.
    SnifferHost,
    /// `/tool/sniffer/connection/print`.
    SnifferConnection,
    /// `RouterOS` print command.
    TrafficGenerator,
    /// `/tool/traffic-generator/raw-packet-template/print`.
    TrafficRawPacketTemplate,
    /// `/tool/traffic-generator/port/print`.
    TrafficGeneratorPort,
    /// `/tool/traffic-generator/packet-template/print`.
    TrafficPacketTemplate,
    /// `/tool/traffic-generator/stream/print`.
    TrafficGeneratorStream,
    /// `RouterOS` print command.
    TrafficGeneratorLatencyDistribution,
}

impl Tool {
    /// All command variants in generated order.
    pub const ALL: &[Self] = &[
        Self::TrafficGeneratorRawStatistics,
        Self::TrafficGeneratorStreamStatistics,
        Self::TrafficGeneratorPortStatistics,
        Self::BandwidthServerSession,
        Self::TrafficMonitor,
        Self::ToolGraphingResource,
        Self::Netwatch,
        Self::ToolGraphingQueue,
        Self::ToolGraphingInterface,
        Self::ToolMacServerMacWinbox,
        Self::ToolMacServer,
        Self::BandwidthServer,
        Self::Email,
        Self::Graphing,
        Self::MacServerPing,
        Self::Romon,
        Self::RomonPort,
        Self::Sms,
        Self::Sniffer,
        Self::SnifferPacket,
        Self::SnifferProtocol,
        Self::SnifferHost,
        Self::SnifferConnection,
        Self::TrafficGenerator,
        Self::TrafficRawPacketTemplate,
        Self::TrafficGeneratorPort,
        Self::TrafficPacketTemplate,
        Self::TrafficGeneratorStream,
        Self::TrafficGeneratorLatencyDistribution,
    ];

    /// Return the `RouterOS` API command path.
    pub const fn as_path(self) -> &'static str {
        match self {
            Self::TrafficGeneratorRawStatistics => "/tool/traffic-generator/stats/raw/print",
            Self::TrafficGeneratorStreamStatistics => "/tool/traffic-generator/stats/stream/print",
            Self::TrafficGeneratorPortStatistics => "/tool/traffic-generator/stats/port/print",
            Self::TrafficMonitor => "/tool/traffic-monitor/print",
            Self::ToolGraphingResource => "/tool/graphing/resource/print",
            Self::Netwatch => "/tool/netwatch/print",
            Self::ToolGraphingQueue => "/tool/graphing/queue/print",
            Self::ToolGraphingInterface => "/tool/graphing/interface/print",
            Self::ToolMacServerMacWinbox => "/tool/mac-server/mac-winbox/print",
            Self::ToolMacServer => "/tool/mac-server/print",
            Self::BandwidthServer => TOOL_BANDWIDTH_SERVER_PRINT,
            Self::BandwidthServerSession => "/tool/bandwidth-server/session/print",
            Self::Email => TOOL_EMAIL_PRINT,
            Self::Graphing => TOOL_GRAPHING_PRINT,
            Self::MacServerPing => TOOL_MAC_SERVER_PING_PRINT,
            Self::Romon => TOOL_ROMON_PRINT,
            Self::RomonPort => TOOL_ROMON_PORT_PRINT,
            Self::Sms => TOOL_SMS_PRINT,
            Self::Sniffer => TOOL_SNIFFER_PRINT,
            Self::SnifferPacket => "/tool/sniffer/packet/print",
            Self::SnifferProtocol => "/tool/sniffer/protocol/print",
            Self::SnifferHost => "/tool/sniffer/host/print",
            Self::SnifferConnection => "/tool/sniffer/connection/print",
            Self::TrafficGenerator => TOOL_TRAFFIC_GENERATOR_PRINT,
            Self::TrafficRawPacketTemplate => "/tool/traffic-generator/raw-packet-template/print",
            Self::TrafficGeneratorPort => "/tool/traffic-generator/port/print",
            Self::TrafficPacketTemplate => "/tool/traffic-generator/packet-template/print",
            Self::TrafficGeneratorStream => "/tool/traffic-generator/stream/print",
            Self::TrafficGeneratorLatencyDistribution => TOOL_TRAFFIC_GENERATOR_LATENCY_DISTRIBUTION_PRINT,
        }
    }
}

mikrotik_common::impl_command_display!(Tool);
