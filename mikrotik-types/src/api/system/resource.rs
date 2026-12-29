// SPDX-License-Identifier: MIT OR Apache-2.0

//! Response types for the `/system/resource` menu family.

use alloc::string::String;
use alloc::vec::Vec;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::system::RouterOsDateTime;
use crate::primitives::system::RouterOsDuration;
use crate::primitives::system::RouterOsVersion;

/// Response row from `/system/resource/hardware/usb-settings/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SystemResourceHardwareUsbSettings {
    /// `RouterOS` `authorization` field.
    #[serde(rename = "authorization")]
    pub authorization: Option<String>,
}

/// Response row from `/system/resource/pci/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct SystemResourcePci {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// PCI device class label.
    pub category: Option<String>,
    /// Bus and slot address as reported by `RouterOS`.
    pub device: Option<String>,
    /// Hexadecimal PCI device ID.
    pub device_id: Option<String>,
    /// PCI I/O port ranges.
    #[serde(deserialize_with = "crate::comma_list")]
    pub io: Vec<String>,
    /// Assigned interrupt number.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub irq: Option<u16>,
    /// PCI memory-mapped ranges.
    #[serde(deserialize_with = "crate::comma_list")]
    pub memory: Vec<String>,
    /// PCI device name.
    pub name: Option<String>,
    /// PCI vendor name.
    pub vendor: Option<String>,
    /// Hexadecimal PCI vendor ID.
    pub vendor_id: Option<String>,
}

/// Response row from `/system/resource/print`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Resource {
    /// Minimum software version supported by the hardware.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub minimum_version: Option<RouterOsVersion>,

    /// Router uptime as `RouterOS` reports it, for example `4d17h7m22s`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub uptime: Option<RouterOsDuration>,
    /// `RouterOS` version string.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub version: Option<RouterOsVersion>,
    /// Build timestamp as local `RouterOS` date/time.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub build_time: Option<RouterOsDateTime>,
    /// Factory software version.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub factory_software: Option<RouterOsVersion>,
    /// Amount of free memory in bytes.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub free_memory: Option<u64>,
    /// Amount of total memory in bytes.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub total_memory: Option<u64>,
    /// CPU name.
    pub cpu: Option<String>,
    /// CPU core count.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub cpu_count: Option<u16>,
    /// Current CPU frequency in MHz.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub cpu_frequency: Option<u32>,
    /// Current CPU load percentage.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub cpu_load: Option<u8>,
    /// Free storage in bytes.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub free_hdd_space: Option<u64>,
    /// Total storage in bytes.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub total_hdd_space: Option<u64>,
    /// Percentage of bad storage blocks, when reported.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub bad_blocks: Option<f32>,
    /// `RouterOS` architecture name.
    pub architecture_name: Option<String>,
    /// Board name.
    pub board_name: Option<String>,
    /// Platform name.
    pub platform: Option<String>,
    /// Sectors written since reboot.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub write_sect_since_reboot: Option<u64>,
    /// Total sectors written.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub write_sect_total: Option<u64>,
}

/// Response row from `/system/resource/cpu/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct ResourceCpu {
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    /// CPU identifier or usage associated with the row.
    pub cpu: Option<String>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// CPU load percentage.
    pub load: Option<u8>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// IRQ number or IRQ CPU usage counter.
    pub irq: Option<u8>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Disk usage percentage associated with the CPU resource row.
    pub disk: Option<u8>,
}

/// Response row from `/system/resource/hardware/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct ResourceHardware {
    /// Hardware device identifier, such as a PCI bus address.
    pub device_name: Option<String>,
    /// Parent hardware device path.
    pub parent: Option<String>,
    /// Hardware device serial number.
    pub serial_number: Option<String>,
    /// Reported bus speed, including bus type and unit.
    pub speed: Option<String>,
    /// Ports reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub ports: Option<u32>,
    /// Usb version reported by `RouterOS`.
    pub usb_version: Option<String>,

    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    /// Hardware device name.
    pub device: Option<String>,
    /// Device type.
    #[serde(rename = "type")]
    pub hardware_type: Option<String>,
    /// Driver associated with this hardware row.
    pub driver: Option<String>,
    /// IRQ assigned to this hardware row.
    pub irq: Option<String>,
    /// Memory or I/O resource range.
    pub memory: Option<String>,
    /// Hardware device category.
    pub category: Option<String>,
    /// Bus-specific device identifier.
    pub device_id: Option<String>,
    /// Hardware path of the device.
    pub device_path: Option<String>,
    /// Whether this hardware entry is inactive.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub inactive: Option<bool>,
    /// I/O resource range.
    pub io: Option<String>,
    /// Physical or bus location of the device.
    pub location: Option<String>,
    /// Hardware resource name.
    pub name: Option<String>,
    /// Owner or subsystem using the hardware resource.
    pub owner: Option<String>,
    /// Hardware vendor name.
    pub vendor: Option<String>,
    /// Bus-specific vendor identifier.
    pub vendor_id: Option<String>,
}

/// Response row from `/system/resource/usb/settings/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct ResourceUsbSettings {
    #[serde(deserialize_with = "crate::optional_bool")]
    /// USB authorization mode.
    pub authorization: Option<bool>,
}

/// Response row from `/system/resource/irq/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct ResourceIrq {
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    /// IRQ number or IRQ CPU usage counter.
    pub irq: Option<String>,
    /// CPU identifier or usage associated with the row.
    pub cpu: Option<String>,
    /// CPU currently handling this IRQ.
    pub active_cpu: Option<String>,
    /// Users of this IRQ resource.
    pub users: Option<String>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Counter value for this statistic row.
    pub count: Option<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Counter values split by CPU.
    pub per_cpu_count: Vec<u64>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether the entry is read-only.
    pub read_only: Option<bool>,
}
