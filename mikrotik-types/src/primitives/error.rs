// SPDX-License-Identifier: MIT OR Apache-2.0

//! Errors for `RouterOS` scalar parsing.

use core::fmt;

/// Error returned when parsing a primitive value fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    /// Unsupported key material provider or HKDF hash algorithm.
    KeymatAlgorithm,
    /// Invalid `IPsec` SPI or lifetime pair.
    IpsecRuntime,
    /// Wireless signal grace is neither always nor a finite duration.
    WirelessSignalGrace,
    /// Wireless time selection has an invalid endpoint or weekday.
    WirelessTimeWindow,
    /// Wireless MHz value is not an exact nonnegative kHz quantity.
    WirelessMhz,
    /// Wireless signal range is unordered or outside its native dBm bounds.
    WirelessSignalRange,
    /// Invalid signed hour/minute clock offset.
    UtcOffset,
    /// Invalid fixed-position LACP state flags.
    LacpPortFlags,
    /// Invalid spanning-tree bridge port priority.
    BridgePortPriority,
    /// Invalid `RouterOS` row id.
    RouterOsId,
    /// Required string value was empty.
    NonEmptyString,
    /// Invalid BGP route distinguisher or wire-field width.
    BgpRouteDistinguisher,
    /// Invalid MPLS configuration value.
    MplsValue,
    /// Invalid host, prefix, or ordered address interval.
    IpAddressSelection,
    /// Invalid serial address selection or explicit peer port.
    SerialRemotePeer,
    /// Invalid MAC address.
    MacAddress,
    /// Invalid traffic-generator TCP/UDP port or inclusive range.
    TrafficTemplatePort,
    /// Invalid traffic-generator random header range.
    TrafficTemplateRandomRange,
    /// Invalid optionally negated DSCP matcher.
    FirewallDscpMatch,
    /// Invalid optionally negated packet-priority matcher.
    FirewallPriorityMatch,
    /// Invalid IP or MAC ping responder address.
    PingHost,
    /// Invalid DHCP hexadecimal identifier.
    DhcpDuid,
    /// Bridge DHCP relay agent expression exceeds its configured length limit.
    DhcpAgentIdTemplate,
    /// Invalid delegated IPv6 prefix and lifetime pair.
    DhcpDelegatedPrefix,
    /// Invalid decimal-second packet capture timestamp.
    SnifferTimestamp,
    /// Invalid captured traffic percentage.
    SnifferTrafficShare,
    /// Invalid sniffer KiB count or byte conversion overflow.
    SnifferBufferSize,
    /// Invalid directional sniffer counters.
    SnifferCounterPair,
    /// Invalid IPv4 pool address, range, or prefix.
    Ipv4PoolRanges,
    /// Invalid MTU value.
    Mtu,
    /// Invalid `RouterOS` duration.
    RouterOsDuration,
    /// Invalid `RouterOS` duration range.
    RouterOsDurationRange,
    /// Invalid `RouterOS` byte size.
    RouterOsByteSize,
    /// Invalid `RouterOS` timezone offset.
    RouterOsTimeZoneOffset,
    /// Invalid `RouterOS` date/time.
    RouterOsDateTime,
    /// Invalid `RouterOS` date.
    RouterOsDate,
    /// Invalid `RouterOS` time.
    RouterOsTime,
    /// Invalid IP prefix.
    IpPrefix,
    /// Invalid scoped IP address.
    ScopedIpAddress,
    /// Invalid IP endpoint address.
    IpEndpointAddress,
    /// Invalid SOCKS endpoint address, including a malformed port-only source.
    SocksEndpointAddress,
    /// Invalid PPP destination/gateway/metric triple.
    PppStaticRoute,
    /// Invalid OSPF range cost.
    OspfRangeCost,
    /// Invalid device status.
    DeviceStatus,
    /// Invalid device kind.
    DeviceKind,
    /// Invalid device role.
    DeviceRole,
    /// Invalid packet-loss percentage.
    PacketLossPercentage,
    /// Malformed or nonfinite flood-ping RTT.
    FloodPingLatency,
    /// Malformed speed-test latency summary.
    SpeedTestLatency,
    /// Malformed speed-test packet loss summary.
    SpeedTestLoss,
    /// Malformed speed-test throughput or CPU-load value.
    SpeedTestThroughput,
    /// Invalid traceroute latency.
    TracerouteLatency,
    /// Invalid LAN host source.
    LanHostSource,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KeymatAlgorithm => f.write_str("unsupported key material algorithm"),
            Self::IpsecRuntime => f.write_str("invalid IPsec runtime scalar"),
            Self::WirelessSignalGrace => f.write_str("invalid wireless signal grace"),
            Self::WirelessTimeWindow => f.write_str("invalid wireless time selection"),
            Self::WirelessMhz => f.write_str("invalid wireless MHz value"),
            Self::WirelessSignalRange => f.write_str("invalid wireless signal range"),
            Self::UtcOffset => f.write_str("invalid UTC offset"),
            Self::LacpPortFlags => f.write_str("invalid LACP state flags"),
            Self::BridgePortPriority => f.write_str("invalid bridge port priority"),
            Self::RouterOsId => f.write_str("invalid RouterOS row id"),
            Self::NonEmptyString => f.write_str("value must not be empty"),
            Self::TrafficTemplatePort => f.write_str("invalid traffic-generator port or range"),
            Self::TrafficTemplateRandomRange => f.write_str("invalid traffic-generator random header range"),
            Self::MplsValue => f.write_str("invalid MPLS configuration value"),
            Self::IpAddressSelection => f.write_str("invalid IP address selection"),
            Self::SerialRemotePeer => f.write_str("invalid serial remote peer specification"),
            Self::BgpRouteDistinguisher => f.write_str("invalid BGP route distinguisher"),
            Self::MacAddress => f.write_str("invalid MAC address"),
            Self::FirewallDscpMatch => f.write_str("invalid firewall DSCP matcher"),
            Self::FirewallPriorityMatch => f.write_str("invalid firewall priority matcher"),
            Self::PingHost => f.write_str("invalid ping host address"),
            Self::DhcpDuid => f.write_str("invalid DHCP hexadecimal identifier"),
            Self::DhcpAgentIdTemplate => f.write_str("DHCP agent identifier template exceeds 255 characters"),
            Self::DhcpDelegatedPrefix => f.write_str("invalid delegated IPv6 prefix and lifetime"),
            Self::SnifferCounterPair => f.write_str("invalid directional sniffer counters"),
            Self::SnifferBufferSize => f.write_str("invalid sniffer KiB limit"),
            Self::SnifferTrafficShare => f.write_str("invalid captured traffic percentage"),
            Self::SnifferTimestamp => f.write_str("invalid packet capture timestamp"),
            Self::Ipv4PoolRanges => f.write_str("invalid IPv4 pool ranges"),
            Self::Mtu => f.write_str("invalid MTU"),
            Self::RouterOsDuration => f.write_str("invalid RouterOS duration"),
            Self::RouterOsDurationRange => f.write_str("invalid RouterOS duration range"),
            Self::RouterOsByteSize => f.write_str("invalid RouterOS byte size"),
            Self::RouterOsTimeZoneOffset => f.write_str("invalid RouterOS timezone offset"),
            Self::RouterOsDateTime => f.write_str("invalid RouterOS date/time"),
            Self::RouterOsDate => f.write_str("invalid RouterOS date"),
            Self::RouterOsTime => f.write_str("invalid RouterOS time"),
            Self::IpPrefix => f.write_str("invalid IP prefix"),
            Self::ScopedIpAddress => f.write_str("invalid scoped IP address"),
            Self::IpEndpointAddress => f.write_str("invalid IP endpoint address"),
            Self::PppStaticRoute => f.write_str("invalid PPP static route"),
            Self::SocksEndpointAddress => f.write_str("invalid SOCKS endpoint address"),
            Self::OspfRangeCost => f.write_str("invalid OSPF range cost"),
            Self::DeviceStatus => f.write_str("invalid device status"),
            Self::DeviceKind => f.write_str("invalid device kind"),
            Self::DeviceRole => f.write_str("invalid device role"),
            Self::SpeedTestLatency => f.write_str("invalid speed-test latency summary"),
            Self::SpeedTestLoss => f.write_str("invalid speed-test loss summary"),
            Self::SpeedTestThroughput => f.write_str("invalid speed-test throughput"),
            Self::FloodPingLatency => f.write_str("invalid flood-ping latency"),
            Self::PacketLossPercentage => f.write_str("invalid packet-loss percentage"),
            Self::TracerouteLatency => f.write_str("invalid traceroute latency"),
            Self::LanHostSource => f.write_str("invalid LAN host source"),
        }
    }
}
