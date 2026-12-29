// SPDX-License-Identifier: MIT OR Apache-2.0

//! Queue, SNMP, tool, and user snapshot collection.

use mikrotik_client::commands::PrintCommand;
use mikrotik_client::commands::queue::Queue;
use mikrotik_client::commands::snmp::Snmp;
use mikrotik_client::commands::tool::Tool;
use mikrotik_client::commands::user::User;
use mikrotik_types::device::QueueSnapshot;
use mikrotik_types::device::SnmpSnapshot;
use mikrotik_types::device::ToolSnapshot;
use mikrotik_types::device::UserSnapshot;

use super::EndpointCollector;
use crate::SnapshotSource;

/// Collect `/queue` endpoints.
pub(super) async fn collect_queue(collector: &EndpointCollector<'_, impl SnapshotSource>) -> QueueSnapshot {
    QueueSnapshot {
        queue_trees: collector.optional_many(PrintCommand::Queue(Queue::QueueTree)).await,
        simple_queues: collector.optional_many(PrintCommand::Queue(Queue::SimpleQueue)).await,
        queue_interfaces: collector
            .optional_many(PrintCommand::Queue(Queue::QueueInterface))
            .await,
        queue_types: collector.optional_many(PrintCommand::Queue(Queue::QueueType)).await,
    }
}

/// Collect `/snmp` endpoints.
pub(super) async fn collect_snmp(collector: &EndpointCollector<'_, impl SnapshotSource>) -> SnmpSnapshot {
    SnmpSnapshot {
        snmp: collector.optional_many(PrintCommand::Snmp(Snmp::Snmp)).await,
        snmp_communities: collector.optional_many(PrintCommand::Snmp(Snmp::SnmpCommunity)).await,
    }
}

/// Collect `/tool` endpoints.
pub(super) async fn collect_tool(collector: &EndpointCollector<'_, impl SnapshotSource>) -> ToolSnapshot {
    ToolSnapshot {
        traffic_monitors: collector.optional_many(tool(Tool::TrafficMonitor)).await,
        tool_graphing_resources: collector.optional_many(tool(Tool::ToolGraphingResource)).await,
        netwatch: collector.optional_many(tool(Tool::Netwatch)).await,
        tool_graphing_queue_rows: collector.optional_many(tool(Tool::ToolGraphingQueue)).await,
        tool_mac_server_rows: collector.optional_many(PrintCommand::Tool(Tool::ToolMacServer)).await,
        tool_mac_server_mac_winbox_rows: collector
            .optional_many(PrintCommand::Tool(Tool::ToolMacServerMacWinbox))
            .await,
        tool_graphing_interface_rows: collector
            .optional_many(PrintCommand::Tool(Tool::ToolGraphingInterface))
            .await,
        bandwidth_servers: collector.optional_many(tool(Tool::BandwidthServer)).await,
        bandwidth_server_sessions: collector.optional_many(tool(Tool::BandwidthServerSession)).await,
        emails: collector.optional_many(tool(Tool::Email)).await,
        graphing: collector.optional_many(tool(Tool::Graphing)).await,
        mac_server_pings: collector.optional_many(tool(Tool::MacServerPing)).await,
        romon: collector.optional_many(tool(Tool::Romon)).await,
        romon_ports: collector.optional_many(tool(Tool::RomonPort)).await,
        sms: collector.optional_many(tool(Tool::Sms)).await,
        sniffers: collector.optional_many(tool(Tool::Sniffer)).await,
        sniffer_packets: collector.optional_many(tool(Tool::SnifferPacket)).await,
        sniffer_protocols: collector.optional_many(tool(Tool::SnifferProtocol)).await,
        sniffer_hosts: collector.optional_many(tool(Tool::SnifferHost)).await,
        sniffer_connections: collector.optional_many(tool(Tool::SnifferConnection)).await,
        traffic_generators: collector.optional_many(tool(Tool::TrafficGenerator)).await,
        traffic_generator_port_statistics: collector
            .optional_many(tool(Tool::TrafficGeneratorPortStatistics))
            .await,
        traffic_generator_stream_statistics: collector
            .optional_many(tool(Tool::TrafficGeneratorStreamStatistics))
            .await,
        traffic_generator_raw_statistics: collector.optional_many(tool(Tool::TrafficGeneratorRawStatistics)).await,
        traffic_raw_packet_templates: collector.optional_many(tool(Tool::TrafficRawPacketTemplate)).await,
        traffic_generator_ports: collector.optional_many(tool(Tool::TrafficGeneratorPort)).await,
        traffic_packet_templates: collector.optional_many(tool(Tool::TrafficPacketTemplate)).await,
        traffic_generator_streams: collector.optional_many(tool(Tool::TrafficGeneratorStream)).await,
        traffic_generator_latency_distributions: collector
            .optional_many(tool(Tool::TrafficGeneratorLatencyDistribution))
            .await,
    }
}

/// Collect `/user` endpoints.
pub(super) async fn collect_user(collector: &EndpointCollector<'_, impl SnapshotSource>) -> UserSnapshot {
    UserSnapshot {
        active_users: collector.optional_many(user(User::ActiveUser)).await,
        ssh_keys: collector.optional_many(user(User::SshKey)).await,
        ssh_private_keys: collector.optional_many(user(User::SshPrivateKey)).await,
        users: collector.optional_many(user(User::User)).await,
        user_aaa: collector.optional_many(user(User::UserAaa)).await,
        user_groups: collector.optional_many(user(User::UserGroup)).await,
        user_settings: collector.optional_many(user(User::UserSettings)).await,
    }
}

/// Wrap a `/tool` command in the top-level print command.
const fn tool(command: Tool) -> PrintCommand {
    PrintCommand::Tool(command)
}

/// Wrap a `/user` command in the top-level print command.
const fn user(command: User) -> PrintCommand {
    PrintCommand::User(command)
}
