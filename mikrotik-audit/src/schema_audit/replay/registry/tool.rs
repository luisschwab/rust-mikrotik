// SPDX-License-Identifier: MIT OR Apache-2.0

//! Concrete tool response models for offline native replay.

use mikrotik_types::api::tool::BandwidthServer;
use mikrotik_types::api::tool::BandwidthServerSession;
use mikrotik_types::api::tool::Email;
use mikrotik_types::api::tool::Graphing;
use mikrotik_types::api::tool::MacServer;
use mikrotik_types::api::tool::MacServerPing;
use mikrotik_types::api::tool::Netwatch;
use mikrotik_types::api::tool::PingResult;
use mikrotik_types::api::tool::Romon;
use mikrotik_types::api::tool::RomonPort;
use mikrotik_types::api::tool::Sms;
use mikrotik_types::api::tool::Sniffer;
use mikrotik_types::api::tool::SnifferConnection;
use mikrotik_types::api::tool::SnifferHost;
use mikrotik_types::api::tool::SnifferPacket;
use mikrotik_types::api::tool::SnifferProtocol;
use mikrotik_types::api::tool::ToolGraphingInterface;
use mikrotik_types::api::tool::ToolGraphingQueue;
use mikrotik_types::api::tool::ToolGraphingResource;
use mikrotik_types::api::tool::ToolMacServer;
use mikrotik_types::api::tool::ToolMacServerMacWinbox;
use mikrotik_types::api::tool::TrafficGenerator;
use mikrotik_types::api::tool::TrafficGeneratorLatencyDistribution;
use mikrotik_types::api::tool::TrafficGeneratorPort;
use mikrotik_types::api::tool::TrafficGeneratorStream;
use mikrotik_types::api::tool::TrafficMonitor;
use mikrotik_types::api::tool::TrafficPacketTemplate;
use mikrotik_types::api::tool::TrafficRawPacketTemplate;

use super::Entry;
use super::entry;

/// Return the concrete endpoint/model decoder registrations for this section.
pub(super) fn entries() -> Vec<Entry> {
    vec![
        entry::<PingResult>("/ping", "tool.ping-result"),
        entry::<ToolGraphingResource>("/tool/graphing/resource/print", "tool.tool-graphing-resource"),
        entry::<TrafficMonitor>("/tool/traffic-monitor/print", "tool.traffic-monitor"),
        entry::<ToolGraphingInterface>("/tool/graphing/interface/print", "tool.tool-graphing-interface"),
        entry::<ToolMacServerMacWinbox>("/tool/mac-server/mac-winbox/print", "tool.tool-mac-server-mac-winbox"),
        entry::<ToolMacServer>("/tool/mac-server/print", "tool.tool-mac-server"),
        entry::<ToolGraphingQueue>("/tool/graphing/queue/print", "tool.tool-graphing-queue"),
        entry::<SnifferPacket>("/tool/sniffer/packet/print", "tool.sniffer-packet"),
        entry::<SnifferProtocol>("/tool/sniffer/protocol/print", "tool.sniffer-protocol"),
        entry::<SnifferHost>("/tool/sniffer/host/print", "tool.sniffer-host"),
        entry::<SnifferConnection>("/tool/sniffer/connection/print", "tool.sniffer-connection"),
        entry::<BandwidthServerSession>("/tool/bandwidth-server/session/print", "tool.bandwidth-server-session"),
        entry::<TrafficRawPacketTemplate>(
            "/tool/traffic-generator/raw-packet-template/print",
            "tool.traffic-raw-packet-template",
        ),
        entry::<TrafficGeneratorPort>("/tool/traffic-generator/port/print", "tool.traffic-generator-port"),
        entry::<TrafficPacketTemplate>(
            "/tool/traffic-generator/packet-template/print",
            "tool.traffic-packet-template",
        ),
        entry::<TrafficGeneratorStream>("/tool/traffic-generator/stream/print", "tool.traffic-generator-stream"),
        entry::<Netwatch>("/tool/netwatch/print", "tool.netwatch"),
        entry::<BandwidthServer>("/tool/bandwidth-server/print", "tool.bandwidth-server"),
        entry::<Email>("/tool/e-mail/print", "tool.email"),
        entry::<Graphing>("/tool/graphing/print", "tool.graphing"),
        entry::<MacServer>("/tool/mac-server/print", "tool.mac-server"),
        entry::<MacServerPing>("/tool/mac-server/ping/print", "tool.mac-server-ping"),
        entry::<Romon>("/tool/romon/print", "tool.romon"),
        entry::<RomonPort>("/tool/romon/port/print", "tool.romon-port"),
        entry::<Sniffer>("/tool/sniffer/print", "tool.sniffer"),
        entry::<Sms>("/tool/sms/print", "tool.sms"),
        entry::<TrafficGenerator>("/tool/traffic-generator/print", "tool.traffic-generator"),
        entry::<TrafficGeneratorLatencyDistribution>(
            "/tool/traffic-generator/stats/latency-distribution/print",
            "tool.traffic-generator-latency-distribution",
        ),
    ]
}
