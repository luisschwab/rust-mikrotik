// SPDX-License-Identifier: MIT OR Apache-2.0

//! Complete device state and selection of a stable topology key.

use alloc::borrow::ToOwned as _;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use serde::Deserialize;
use serde::Serialize;

use super::CapsManSnapshot;
use super::CertificateSnapshot;
use super::ConsoleSnapshot;
use super::DeviceSerial;
use super::DiskSnapshot;
use super::EndpointSnapshot;
use super::FileSnapshot;
use super::InterfaceSnapshot;
use super::IpSnapshot;
use super::Ipv6Snapshot;
use super::MplsSnapshot;
use super::PartitionsSnapshot;
use super::PppSnapshot;
use super::QueueSnapshot;
use super::RadiusSnapshot;
use super::RoutingSnapshot;
use super::SerialSnapshot;
use super::SnmpSnapshot;
use super::SystemSnapshot;
use super::ToolSnapshot;
use super::TopologyNodeKey;
use super::UserSnapshot;
use crate::Row;
use crate::api::service::Dude;
use crate::api::service::DudeDevice;
use crate::api::service::DudeDeviceType;
use crate::api::service::DudeNotification;
use crate::api::service::DudeProbe;
use crate::api::service::DudeService;
use crate::api::service::DudeSettings;
use crate::api::system::Routerboard;

/// Typed and raw endpoint rows read from one `RouterOS` device.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RouterOsSnapshot {
    /// Collected `/dude` endpoint.
    #[serde(default)]
    pub dude: EndpointSnapshot<Vec<Dude>>,
    /// Owned or client-configured `/dude/device/print` rows.
    #[serde(default)]
    pub dude_devices: EndpointSnapshot<Vec<DudeDevice>>,
    /// `/dude/service/print` rows, retaining endpoint-local failures.
    #[serde(default)]
    pub dude_services: EndpointSnapshot<Vec<DudeService>>,
    /// Built-in `/dude/device-type/print` rows.
    #[serde(default)]
    pub dude_device_types: EndpointSnapshot<Vec<DudeDeviceType>>,
    /// Built-in `/dude/notification/print` rows.
    #[serde(default)]
    pub dude_notifications: EndpointSnapshot<Vec<DudeNotification>>,
    /// Built-in `/dude/probe/print` rows.
    #[serde(default)]
    pub dude_probes: EndpointSnapshot<Vec<DudeProbe>>,
    /// `/dude/settings/print` rows, empty on a fresh server.
    #[serde(default)]
    pub dude_settings: EndpointSnapshot<Vec<DudeSettings>>,
    /// Collected `/system` endpoints.
    pub system: SystemSnapshot,
    /// Collected `/interface` endpoints.
    pub interface: InterfaceSnapshot,
    /// Collected `/ip` endpoints.
    pub ip: IpSnapshot,
    /// Collected `/ipv6` endpoints.
    pub ipv6: Ipv6Snapshot,
    /// Collected `/certificate` endpoints.
    pub certificate: CertificateSnapshot,
    /// Collected `/console` endpoints.
    pub console: ConsoleSnapshot,
    /// Collected `/disk` endpoints.
    pub disk: DiskSnapshot,
    /// Collected serial service endpoints.
    #[serde(default)]
    pub serial: SerialSnapshot,
    /// Collected `/file` endpoints.
    pub file: FileSnapshot,
    /// Collected `/partitions` endpoints.
    pub partitions: PartitionsSnapshot,
    /// Collected `/caps-man` endpoints.
    pub caps_man: CapsManSnapshot,
    /// Collected `/mpls` endpoints.
    pub mpls: MplsSnapshot,
    /// Collected `/ppp` endpoints.
    pub ppp: PppSnapshot,
    /// Collected `/radius` endpoints.
    pub radius: RadiusSnapshot,
    /// Collected `/queue` endpoints.
    pub queue: QueueSnapshot,
    /// Collected `/snmp` endpoints.
    pub snmp: SnmpSnapshot,
    /// Collected `/tool` endpoints.
    pub tool: ToolSnapshot,
    /// Collected `/routing` endpoints.
    pub routing: RoutingSnapshot,
    /// Collected `/user` endpoints.
    pub user: UserSnapshot,
    /// Raw `RouterOS` rows by endpoint name.
    pub raw: BTreeMap<String, Vec<Row>>,
}

impl RouterOsSnapshot {
    /// Return the `RouterBOARD` serial exposed by `RouterOS`.
    #[must_use]
    pub fn device_serial(&self) -> Option<DeviceSerial> {
        self.system
            .routerboard
            .data
            .serial_number
            .as_deref()
            .and_then(|value| value.parse().ok())
    }

    /// Return the strongest topology identity exposed by `RouterOS`.
    #[must_use]
    pub fn topology_node_key(&self) -> Option<TopologyNodeKey> {
        self.device_serial().map(Into::into).or_else(|| {
            self.system
                .identity
                .data
                .name
                .as_deref()
                .map(|value| value.to_owned().into())
        })
    }

    /// Return whether `RouterBOARD` current and upgrade firmware differ.
    #[must_use]
    pub fn routerboard_fw_update_pending(routerboard: &Routerboard) -> bool {
        routerboard
            .current_firmware
            .as_ref()
            .zip(routerboard.upgrade_firmware.as_ref())
            .is_some_and(|(current, upgrade)| current != upgrade)
    }
}
