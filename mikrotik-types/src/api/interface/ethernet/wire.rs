// SPDX-License-Identifier: MIT OR Apache-2.0

//! Explicit Ethernet wire rows preserve strict unknown-field auditing.
//!
//! Serde flattening absorbs unknown map fields before `serde_ignored` can observe
//! them and prevents declared-field inspection. These private wire rows expose
//! every counter at the root; conversion retains the grouped public counter API.

use alloc::string::String;
use alloc::vec::Vec;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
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

/// Expand the same flat counter names for every physical Ethernet menu.
macro_rules! ethernet_row {
    ($row:ident, $model:ident, { $($(#[$attr:meta])* $field:ident: $ty:ty,)* }, $($counter:ident),*) => {
        #[derive(Default, Deserialize)]
        #[serde(default, rename_all = "kebab-case")]
        pub(super) struct $row {
            $($(#[$attr])* $field: $ty,)*
            $(
                #[serde(deserialize_with = "crate::comma_list_from_str")]
                $counter: Vec<u64>,
            )*
        }

        impl From<$row> for $model {
            fn from(row: $row) -> Self {
                Self {
                    $($field: row.$field,)*
                    counters: EthernetCounters { $($counter: row.$counter,)* },
                }
            }
        }
    };
}

/// Declare the public counters and every strict decoder from one list.
macro_rules! ethernet_counters {
    ($($counter:ident => $description:literal,)*) => {
        /// Ethernet packet and byte counters shared by Ethernet menus.
        #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(default, rename_all = "kebab-case")]
        pub struct EthernetCounters {
            $(
                #[doc = $description]
                #[serde(deserialize_with = "crate::comma_list_from_str")]
                pub $counter: Vec<u64>,
            )*
        }

        ethernet_row!(EthernetInterfaceRow, EthernetInterface, {
            fec_mode: Option<String>,
            #[serde(deserialize_with = "crate::optional_bool")]
            poe_lldp_enabled: Option<bool>,
            poe_out: Option<String>,
            #[serde(deserialize_with = "crate::optional_from_str")]
            poe_priority: Option<u32>,
            power_cycle_interval: Option<String>,
            #[serde(deserialize_with = "crate::optional_bool")]
            power_cycle_ping_enabled: Option<bool>,
            combo_mode: Option<String>,
            #[serde(deserialize_with = "crate::optional_bool")]
            sfp_ignore_rx_los: Option<bool>,
            sfp_rate_select: Option<String>,
            #[serde(deserialize_with = "crate::optional_from_str")]
            sfp_shutdown_temperature: Option<i32>,
            #[serde(deserialize_with = "crate::optional_bool")]
            arp_accept: Option<bool>,
            cable_settings: Option<String>,
            #[serde(deserialize_with = "crate::optional_bool")]
            full_duplex: Option<bool>,
            #[serde(deserialize_with = "crate::optional_bool")]
            disable_running_check: Option<bool>,
            speed: Option<String>,
            #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
            id: Option<RouterOsId>,
            #[serde(deserialize_with = "crate::optional_from_str")]
            name: Option<InterfaceName>,
            #[serde(deserialize_with = "crate::optional_from_str")]
            default_name: Option<InterfaceName>,
            comment: Option<String>,
            advertise: Option<String>,
            arp: Option<ArpMode>,
            arp_timeout: Option<ArpTimeout>,
            bandwidth: Option<String>,
            loop_protect: Option<LoopProtection>,
            loop_protect_status: Option<LoopProtectionStatus>,
            rx_flow_control: Option<String>,
            tx_flow_control: Option<String>,
            switch: Option<String>,
            mac_address: Option<MacAddress>,
            orig_mac_address: Option<MacAddress>,
            mtu: Option<Mtu>,
            #[serde(deserialize_with = "crate::optional_from_str")]
            l2mtu: Option<u32>,
            #[serde(deserialize_with = "crate::optional_from_str")]
            loop_protect_disable_time: Option<RouterOsDuration>,
            #[serde(deserialize_with = "crate::optional_from_str")]
            loop_protect_send_interval: Option<RouterOsDuration>,
            #[serde(deserialize_with = "crate::optional_bool")]
            auto_negotiation: Option<bool>,
            #[serde(deserialize_with = "crate::optional_bool")]
            disabled: Option<bool>,
            #[serde(deserialize_with = "crate::optional_bool")]
            running: Option<bool>,
            #[serde(deserialize_with = "crate::optional_bool")]
            slave: Option<bool>,
        }, $($counter),*);

        ethernet_row!(EthernetSwitchRow, EthernetSwitch, {
            #[serde(deserialize_with = "crate::optional_from_str")]
            custom_drop_packet: Option<u64>,
            #[serde(deserialize_with = "crate::optional_bool")]
            l3_hw_offloading: Option<bool>,
            #[serde(deserialize_with = "crate::optional_from_str")]
            not_learned: Option<u64>,
            #[serde(deserialize_with = "crate::optional_bool")]
            qos_hw_offloading: Option<bool>,
            #[serde(deserialize_with = "crate::optional_bool")]
            rspan: Option<bool>,
            #[serde(deserialize_with = "crate::optional_from_str")]
            rspan_egress_vlan_id: Option<u16>,
            #[serde(deserialize_with = "crate::optional_from_str")]
            rspan_ingress_vlan_id: Option<u16>,
            #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
            id: Option<RouterOsId>,
            name: Option<String>,
            #[serde(rename = "type")]
            switch_type: Option<String>,
            mirror_source: Option<String>,
            mirror_target: Option<String>,
            #[serde(deserialize_with = "crate::optional_bool")]
            cpu_flow_control: Option<bool>,
            #[serde(deserialize_with = "crate::optional_bool")]
            invalid: Option<bool>,
        }, $($counter),*);

        ethernet_row!(EthernetSwitchPortRow, EthernetSwitchPort, {
            #[serde(deserialize_with = "crate::optional_bool")]
            l3_hw_offloading: Option<bool>,
            #[serde(deserialize_with = "crate::optional_bool")]
            limit_broadcasts: Option<bool>,
            #[serde(deserialize_with = "crate::optional_bool")]
            limit_unknown_multicasts: Option<bool>,
            #[serde(deserialize_with = "crate::optional_bool")]
            limit_unknown_unicasts: Option<bool>,
            #[serde(deserialize_with = "crate::optional_bool")]
            mirror_egress: Option<bool>,
            #[serde(deserialize_with = "crate::optional_bool")]
            mirror_ingress: Option<bool>,
            #[serde(deserialize_with = "crate::optional_from_str")]
            storm_rate: Option<u32>,
            #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
            id: Option<RouterOsId>,
            #[serde(deserialize_with = "crate::optional_from_str")]
            name: Option<InterfaceName>,
            switch: Option<String>,
            vlan_header: Option<String>,
            vlan_mode: Option<String>,
            default_vlan_id: Option<String>,
            #[serde(deserialize_with = "crate::optional_bool")]
            invalid: Option<bool>,
            #[serde(deserialize_with = "crate::optional_bool")]
            running: Option<bool>,
        }, $($counter),*);
    };
}

ethernet_counters! {
    driver_rx_byte => "Bytes received by the Ethernet driver.",
    driver_rx_packet => "Received packet count.",
    driver_tx_byte => "Bytes transmitted by the Ethernet driver.",
    driver_tx_packet => "Transmitted packet count.",
    rx_bytes => "Received byte count.",
    tx_bytes => "Transmitted byte count.",
    rx_broadcast => "Received broadcast Ethernet frames.",
    tx_broadcast => "Transmitted broadcast Ethernet frames.",
    rx_multicast => "Received multicast Ethernet frames.",
    tx_multicast => "Transmitted multicast Ethernet frames.",
    rx_fcs_error => "Received Ethernet frames with FCS errors.",
    rx_align_error => "Received Ethernet frames with alignment errors.",
    rx_overflow => "Receive overflow counter.",
    tx_collision => "Transmit collision counter.",
    tx_excessive_collision => "Excessive transmit collision counter.",
    tx_late_collision => "Late transmit collision counter.",
    tx_underrun => "Transmit underrun counter.",
    rx_1024_1518 => "Receive 1024–1518 byte frames.",
    rx_128_255 => "Receive 128–255 byte frames.",
    rx_1519_max => "Receive 1519–max byte frames.",
    rx_256_511 => "Receive 256–511 byte frames.",
    rx_512_1023 => "Receive 512–1023 byte frames.",
    rx_64 => "Receive 64 byte frames.",
    rx_65_127 => "Receive 65–127 byte frames.",
    rx_carrier_error => "Receive carrier error count.",
    rx_code_error => "Receive code error count.",
    rx_control => "Receive control count.",
    rx_drop => "Receive drop count.",
    rx_error_events => "Receive error events count.",
    rx_fragment => "Receive fragment count.",
    rx_ip_header_checksum_error => "Receive IP header checksum error count.",
    rx_jabber => "Receive jabber count.",
    rx_length_error => "Receive length error count.",
    rx_packet => "Receive packet count.",
    rx_pause => "Receive pause count.",
    rx_tcp_checksum_error => "Receive TCP checksum error count.",
    rx_too_long => "Receive too long count.",
    rx_too_short => "Receive too short count.",
    rx_udp_checksum_error => "Receive UDP checksum error count.",
    rx_unicast => "Receive unicast count.",
    rx_unknown_op => "Receive unknown op count.",
    tx_1024_1518 => "Transmit 1024–1518 byte frames.",
    tx_128_255 => "Transmit 128–255 byte frames.",
    tx_1519_max => "Transmit 1519–max byte frames.",
    tx_256_511 => "Transmit 256–511 byte frames.",
    tx_512_1023 => "Transmit 512–1023 byte frames.",
    tx_64 => "Transmit 64 byte frames.",
    tx_65_127 => "Transmit 65–127 byte frames.",
    tx_carrier_sense_error => "Transmit carrier sense error count.",
    tx_control => "Transmit control count.",
    tx_deferred => "Transmit deferred count.",
    tx_drop => "Transmit drop count.",
    tx_drop_byte => "Transmit drop byte count.",
    tx_drop_packet => "Transmit drop packet count.",
    tx_drop_queue0_byte => "Transmit drop queue 0 byte count.",
    tx_drop_queue0_packet => "Transmit drop queue 0 packet count.",
    tx_drop_queue1_byte => "Transmit drop queue 1 byte count.",
    tx_drop_queue1_packet => "Transmit drop queue 1 packet count.",
    tx_drop_queue2_byte => "Transmit drop queue 2 byte count.",
    tx_drop_queue2_packet => "Transmit drop queue 2 packet count.",
    tx_drop_queue3_byte => "Transmit drop queue 3 byte count.",
    tx_drop_queue3_packet => "Transmit drop queue 3 packet count.",
    tx_drop_queue4_byte => "Transmit drop queue 4 byte count.",
    tx_drop_queue4_packet => "Transmit drop queue 4 packet count.",
    tx_drop_queue5_byte => "Transmit drop queue 5 byte count.",
    tx_drop_queue5_packet => "Transmit drop queue 5 packet count.",
    tx_drop_queue6_byte => "Transmit drop queue 6 byte count.",
    tx_drop_queue6_packet => "Transmit drop queue 6 packet count.",
    tx_drop_queue7_byte => "Transmit drop queue 7 byte count.",
    tx_drop_queue7_packet => "Transmit drop queue 7 packet count.",
    tx_excessive_deferred => "Transmit excessive deferred count.",
    tx_fcs_error => "Transmit FCS error count.",
    tx_fragment => "Transmit fragment count.",
    tx_jabber => "Transmit jabber count.",
    tx_multiple_collision => "Transmit multiple collision count.",
    tx_packet => "Transmit packet count.",
    tx_pause => "Transmit pause count.",
    tx_queue0_byte => "Transmit queue 0 byte count.",
    tx_queue0_packet => "Transmit queue 0 packet count.",
    tx_queue1_byte => "Transmit queue 1 byte count.",
    tx_queue1_packet => "Transmit queue 1 packet count.",
    tx_queue2_byte => "Transmit queue 2 byte count.",
    tx_queue2_packet => "Transmit queue 2 packet count.",
    tx_queue3_byte => "Transmit queue 3 byte count.",
    tx_queue3_packet => "Transmit queue 3 packet count.",
    tx_queue4_byte => "Transmit queue 4 byte count.",
    tx_queue4_packet => "Transmit queue 4 packet count.",
    tx_queue5_byte => "Transmit queue 5 byte count.",
    tx_queue5_packet => "Transmit queue 5 packet count.",
    tx_queue6_byte => "Transmit queue 6 byte count.",
    tx_queue6_packet => "Transmit queue 6 packet count.",
    tx_queue7_byte => "Transmit queue 7 byte count.",
    tx_queue7_packet => "Transmit queue 7 packet count.",
    tx_rx_1024_1518 => "Combined transmit and receive 1024–1518 byte frames.",
    tx_rx_1024_max => "Combined transmit and receive 1024–max byte frames.",
    tx_rx_128_255 => "Combined transmit and receive 128–255 byte frames.",
    tx_rx_1519_max => "Combined transmit and receive 1519–max byte frames.",
    tx_rx_256_511 => "Combined transmit and receive 256–511 byte frames.",
    tx_rx_512_1023 => "Combined transmit and receive 512–1023 byte frames.",
    tx_rx_64 => "Combined transmit and receive 64 byte frames.",
    tx_rx_65_127 => "Combined transmit and receive 65–127 byte frames.",
    tx_single_collision => "Transmit single collision count.",
    tx_too_long => "Transmit too long count.",
    tx_too_short => "Transmit too short count.",
    tx_total_collision => "Transmit total collision count.",
    tx_unicast => "Transmit unicast count.",
}
