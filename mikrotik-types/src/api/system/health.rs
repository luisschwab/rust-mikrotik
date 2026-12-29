// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/system/health/settings/print`, `/system/health/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::system::RouterOsDuration;

/// Response row from `/system/health/settings/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SystemHealthSettings {
    /// Fan speed adjustment interval.
    #[serde(rename = "fan-control-interval")]
    pub fan_control_interval: Option<String>,
    /// Temperature for maximum fan speed.
    #[serde(rename = "fan-full-speed-temp", deserialize_with = "crate::optional_from_str")]
    pub fan_full_speed_temp: Option<i32>,
    /// Minimum fan speed percentage.
    #[serde(rename = "fan-min-speed-percent", deserialize_with = "crate::optional_from_str")]
    pub fan_min_speed_percent: Option<u8>,
    /// Target temperature for fan control.
    #[serde(rename = "fan-target-temp", deserialize_with = "crate::optional_from_str")]
    pub fan_target_temp: Option<i32>,
    /// Whether CPU overheating protection is enabled.
    #[serde(rename = "cpu-overtemp-check", deserialize_with = "crate::optional_bool")]
    pub cpu_overtemp_check: Option<bool>,
    /// Delay before checking CPU temperature.
    #[serde(rename = "cpu-overtemp-startup-delay")]
    pub cpu_overtemp_startup_delay: Option<String>,
    /// CPU shutdown temperature in degrees Celsius.
    #[serde(rename = "cpu-overtemp-threshold", deserialize_with = "crate::optional_from_str")]
    pub cpu_overtemp_threshold: Option<i32>,
}

/// Response row from `/system/health/print`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Health {
    /// Temperature threshold for turning on the fan.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub fan_on_threshold: Option<f64>,
    /// Reported fan switch state.
    pub fan_switch: Option<String>,

    /// Supply voltage reported by legacy health output.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub voltage: Option<f64>,
    /// Supply current reported by legacy health output.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub current: Option<f64>,
    /// Power consumption reported by legacy health output.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub power_consumption: Option<f64>,
    /// Board temperature reported by legacy health output.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub temperature: Option<f64>,
    /// CPU temperature reported by legacy health output.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub cpu_temperature: Option<f64>,
    /// CPU overtemperature threshold.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub cpu_overtemp_threshold: Option<f64>,
    /// Whether CPU overtemperature checking is enabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub cpu_overtemp_check: Option<bool>,
    /// Startup delay for CPU overtemperature checking.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub cpu_overtemp_startup_delay: Option<RouterOsDuration>,
    /// First fan speed in RPM.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub fan1_speed: Option<u32>,
    /// Second fan speed in RPM.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub fan2_speed: Option<u32>,
    /// Currently active fan.
    pub active_fan: Option<String>,
    /// Hardware-specific fan control mode.
    pub fan_mode: Option<String>,
    /// Configured fan selection.
    pub use_fan: Option<String>,
    /// Psu1 state reported by `RouterOS`.
    pub psu1_state: Option<String>,
    /// Psu2 state reported by `RouterOS`.
    pub psu2_state: Option<String>,

    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    /// Health sensor name.
    pub name: Option<String>,
    /// Sensor type.
    #[serde(rename = "type")]
    pub health_type: Option<String>,
    /// Current sensor value.
    pub value: Option<String>,
    /// Current health subsystem state.
    pub state: Option<String>,
    /// Health subsystem state expected after reboot.
    pub state_after_reboot: Option<String>,
}
