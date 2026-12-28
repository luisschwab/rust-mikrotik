// SPDX-License-Identifier: MIT OR Apache-2.0

//! Explicit Ethernet wire rows preserve strict unknown-field auditing.
//!
//! Serde flattening absorbs unknown map fields before `serde_ignored` can observe
//! them and prevents declared-field inspection. These private wire rows expose
//! every counter at the root; conversion retains the grouped public counter API.

use alloc::string::String;
use alloc::vec::Vec;

use serde::Deserialize;

use crate::RouterOsId;
use crate::api::interface::EthernetCounters;
use crate::api::interface::EthernetInterface;
use crate::api::interface::EthernetSwitch;
use crate::api::interface::EthernetSwitchPort;
use crate::primitives::ArpMode;
use crate::primitives::LoopProtection;
use crate::primitives::LoopProtectionStatus;
use crate::primitives::interface::ArpTimeout;
use crate::primitives::interface::InterfaceName;
use crate::primitives::interface::Mtu;
use crate::primitives::ip::MacAddress;
use crate::primitives::system::RouterOsDuration;

/// Explicit binary API shape for `EthernetInterface`.
#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(super) struct EthernetInterfaceRow {
    /// Whether ARP acceptance is enabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    arp_accept: Option<bool>,
    /// Printed Ethernet cable-pair setting.
    cable_settings: Option<String>,
    /// Whether Ethernet full duplex is enabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    full_duplex: Option<bool>,
    /// Whether carrier detection is ignored for running state.
    #[serde(deserialize_with = "crate::optional_bool")]
    disable_running_check: Option<bool>,
    /// Configured Ethernet link speed in `RouterOS` wire syntax.
    speed: Option<String>,
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    id: Option<RouterOsId>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Name of this ethernet interface.
    name: Option<InterfaceName>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Factory default interface name.
    default_name: Option<InterfaceName>,
    /// Comment configured on this ethernet interface.
    comment: Option<String>,
    /// Advertised addresses or link capabilities.
    advertise: Option<String>,
    /// ARP handling mode.
    arp: Option<ArpMode>,
    /// Timeout used for learned ARP entries.
    arp_timeout: Option<ArpTimeout>,
    /// Configured interface bandwidth setting.
    bandwidth: Option<String>,
    /// Loop protection mode.
    loop_protect: Option<LoopProtection>,
    /// Current loop-protection status.
    loop_protect_status: Option<LoopProtectionStatus>,
    /// Receive flow-control mode.
    rx_flow_control: Option<String>,
    /// Transmit flow-control mode.
    tx_flow_control: Option<String>,
    /// Switch chip or switch group associated with the interface.
    switch: Option<String>,
    /// MAC address associated with this row.
    mac_address: Option<MacAddress>,
    /// Original hardware MAC address.
    orig_mac_address: Option<MacAddress>,
    /// Configured MTU.
    mtu: Option<Mtu>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Layer-2 MTU.
    l2mtu: Option<u32>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Duration an interface stays disabled after loop detection.
    loop_protect_disable_time: Option<RouterOsDuration>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Interval between loop-protection probe packets.
    loop_protect_send_interval: Option<RouterOsDuration>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether Ethernet link autonegotiation is enabled.
    auto_negotiation: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this row is disabled.
    disabled: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this interface or service is running.
    running: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether the Ethernet interface is a slave interface.
    slave: Option<bool>,

    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Bytes received by the Ethernet driver.
    driver_rx_byte: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Received packet count.
    driver_rx_packet: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Bytes transmitted by the Ethernet driver.
    driver_tx_byte: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Transmitted packet count.
    driver_tx_packet: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Received byte count.
    rx_bytes: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Transmitted byte count.
    tx_bytes: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Received broadcast Ethernet frames.
    rx_broadcast: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Transmitted broadcast Ethernet frames.
    tx_broadcast: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Received multicast Ethernet frames.
    rx_multicast: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Transmitted multicast Ethernet frames.
    tx_multicast: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Received Ethernet frames with FCS errors.
    rx_fcs_error: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Received Ethernet frames with alignment errors.
    rx_align_error: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Receive overflow counter.
    rx_overflow: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Transmit collision counter.
    tx_collision: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Excessive transmit collision counter.
    tx_excessive_collision: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Late transmit collision counter.
    tx_late_collision: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Transmit underrun counter.
    tx_underrun: Vec<u64>,
}

impl From<EthernetInterfaceRow> for EthernetInterface {
    fn from(row: EthernetInterfaceRow) -> Self {
        Self {
            cable_settings: row.cable_settings,
            full_duplex: row.full_duplex,
            disable_running_check: row.disable_running_check,
            speed: row.speed,
            id: row.id,
            name: row.name,
            default_name: row.default_name,
            comment: row.comment,
            advertise: row.advertise,
            arp_accept: row.arp_accept,
            arp: row.arp,
            arp_timeout: row.arp_timeout,
            bandwidth: row.bandwidth,
            loop_protect: row.loop_protect,
            loop_protect_status: row.loop_protect_status,
            rx_flow_control: row.rx_flow_control,
            tx_flow_control: row.tx_flow_control,
            switch: row.switch,
            mac_address: row.mac_address,
            orig_mac_address: row.orig_mac_address,
            mtu: row.mtu,
            l2mtu: row.l2mtu,
            loop_protect_disable_time: row.loop_protect_disable_time,
            loop_protect_send_interval: row.loop_protect_send_interval,
            auto_negotiation: row.auto_negotiation,
            disabled: row.disabled,
            running: row.running,
            slave: row.slave,
            counters: EthernetCounters {
                driver_rx_byte: row.driver_rx_byte,
                driver_rx_packet: row.driver_rx_packet,
                driver_tx_byte: row.driver_tx_byte,
                driver_tx_packet: row.driver_tx_packet,
                rx_bytes: row.rx_bytes,
                tx_bytes: row.tx_bytes,
                rx_broadcast: row.rx_broadcast,
                tx_broadcast: row.tx_broadcast,
                rx_multicast: row.rx_multicast,
                tx_multicast: row.tx_multicast,
                rx_fcs_error: row.rx_fcs_error,
                rx_align_error: row.rx_align_error,
                rx_overflow: row.rx_overflow,
                tx_collision: row.tx_collision,
                tx_excessive_collision: row.tx_excessive_collision,
                tx_late_collision: row.tx_late_collision,
                tx_underrun: row.tx_underrun,
            },
        }
    }
}

/// Explicit binary API shape for `EthernetSwitch`.
#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(super) struct EthernetSwitchRow {
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    id: Option<RouterOsId>,
    /// Name of this ethernet switch.
    name: Option<String>,
    #[serde(rename = "type")]
    /// Switch chip type.
    switch_type: Option<String>,
    /// Switch port mirrored as the traffic source.
    mirror_source: Option<String>,
    /// Switch port receiving mirrored traffic.
    mirror_target: Option<String>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether switch CPU-port flow control is enabled.
    cpu_flow_control: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether `RouterOS` considers this row invalid.
    invalid: Option<bool>,

    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Bytes received by the Ethernet driver.
    driver_rx_byte: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Received packet count.
    driver_rx_packet: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Bytes transmitted by the Ethernet driver.
    driver_tx_byte: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Transmitted packet count.
    driver_tx_packet: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Received byte count.
    rx_bytes: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Transmitted byte count.
    tx_bytes: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Received broadcast Ethernet frames.
    rx_broadcast: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Transmitted broadcast Ethernet frames.
    tx_broadcast: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Received multicast Ethernet frames.
    rx_multicast: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Transmitted multicast Ethernet frames.
    tx_multicast: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Received Ethernet frames with FCS errors.
    rx_fcs_error: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Received Ethernet frames with alignment errors.
    rx_align_error: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Receive overflow counter.
    rx_overflow: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Transmit collision counter.
    tx_collision: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Excessive transmit collision counter.
    tx_excessive_collision: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Late transmit collision counter.
    tx_late_collision: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Transmit underrun counter.
    tx_underrun: Vec<u64>,
}

impl From<EthernetSwitchRow> for EthernetSwitch {
    fn from(row: EthernetSwitchRow) -> Self {
        Self {
            id: row.id,
            name: row.name,
            switch_type: row.switch_type,
            mirror_source: row.mirror_source,
            mirror_target: row.mirror_target,
            cpu_flow_control: row.cpu_flow_control,
            invalid: row.invalid,
            counters: EthernetCounters {
                driver_rx_byte: row.driver_rx_byte,
                driver_rx_packet: row.driver_rx_packet,
                driver_tx_byte: row.driver_tx_byte,
                driver_tx_packet: row.driver_tx_packet,
                rx_bytes: row.rx_bytes,
                tx_bytes: row.tx_bytes,
                rx_broadcast: row.rx_broadcast,
                tx_broadcast: row.tx_broadcast,
                rx_multicast: row.rx_multicast,
                tx_multicast: row.tx_multicast,
                rx_fcs_error: row.rx_fcs_error,
                rx_align_error: row.rx_align_error,
                rx_overflow: row.rx_overflow,
                tx_collision: row.tx_collision,
                tx_excessive_collision: row.tx_excessive_collision,
                tx_late_collision: row.tx_late_collision,
                tx_underrun: row.tx_underrun,
            },
        }
    }
}

/// Explicit binary API shape for `EthernetSwitchPort`.
#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(super) struct EthernetSwitchPortRow {
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    id: Option<RouterOsId>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Name of this ethernet switch port.
    name: Option<InterfaceName>,
    /// Switch chip or switch group associated with the interface.
    switch: Option<String>,
    /// VLAN header handling mode for the switch port.
    vlan_header: Option<String>,
    /// VLAN mode configured for the switch port.
    vlan_mode: Option<String>,
    /// Default VLAN ID assigned to untagged traffic.
    default_vlan_id: Option<String>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether `RouterOS` considers this row invalid.
    invalid: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this interface or service is running.
    running: Option<bool>,

    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Bytes received by the Ethernet driver.
    driver_rx_byte: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Received packet count.
    driver_rx_packet: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Bytes transmitted by the Ethernet driver.
    driver_tx_byte: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Transmitted packet count.
    driver_tx_packet: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Received byte count.
    rx_bytes: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Transmitted byte count.
    tx_bytes: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Received broadcast Ethernet frames.
    rx_broadcast: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Transmitted broadcast Ethernet frames.
    tx_broadcast: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Received multicast Ethernet frames.
    rx_multicast: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Transmitted multicast Ethernet frames.
    tx_multicast: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Received Ethernet frames with FCS errors.
    rx_fcs_error: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Received Ethernet frames with alignment errors.
    rx_align_error: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Receive overflow counter.
    rx_overflow: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Transmit collision counter.
    tx_collision: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Excessive transmit collision counter.
    tx_excessive_collision: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Late transmit collision counter.
    tx_late_collision: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Transmit underrun counter.
    tx_underrun: Vec<u64>,
}

impl From<EthernetSwitchPortRow> for EthernetSwitchPort {
    fn from(row: EthernetSwitchPortRow) -> Self {
        Self {
            id: row.id,
            name: row.name,
            switch: row.switch,
            vlan_header: row.vlan_header,
            vlan_mode: row.vlan_mode,
            default_vlan_id: row.default_vlan_id,
            invalid: row.invalid,
            running: row.running,
            counters: EthernetCounters {
                driver_rx_byte: row.driver_rx_byte,
                driver_rx_packet: row.driver_rx_packet,
                driver_tx_byte: row.driver_tx_byte,
                driver_tx_packet: row.driver_tx_packet,
                rx_bytes: row.rx_bytes,
                tx_bytes: row.tx_bytes,
                rx_broadcast: row.rx_broadcast,
                tx_broadcast: row.tx_broadcast,
                rx_multicast: row.rx_multicast,
                tx_multicast: row.tx_multicast,
                rx_fcs_error: row.rx_fcs_error,
                rx_align_error: row.rx_align_error,
                rx_overflow: row.rx_overflow,
                tx_collision: row.tx_collision,
                tx_excessive_collision: row.tx_excessive_collision,
                tx_late_collision: row.tx_late_collision,
                tx_underrun: row.tx_underrun,
            },
        }
    }
}
