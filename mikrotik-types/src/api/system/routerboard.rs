// SPDX-License-Identifier: MIT OR Apache-2.0

//! Response types for the `/system/routerboard` menu family.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::primitives::system::RouterOsDuration;
use crate::primitives::system::RouterOsDurationRange;
use crate::primitives::system::RouterOsVersion;

/// Response row from `/system/routerboard/usb/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SystemRouterboardUsb {
    /// USB bootstrap mode.
    pub bootstrap: Option<String>,
    /// USB operating mode.
    #[serde(rename = "usb-mode")]
    pub usb_mode: Option<String>,
    /// Selected USB connector type.
    #[serde(rename = "type")]
    pub usb_type: Option<String>,
}

/// Empty response row from `/system/routerboard/bios/print` on CHR.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SystemRouterboardBios {}

/// Response row from `/system/routerboard/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Routerboard {
    /// Minimum bootloader firmware version supported by the board.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub minimum_firmware: Option<RouterOsVersion>,
    /// Diagnostic explaining the current row state.
    #[serde(rename = ".about")]
    pub about: Option<String>,

    /// Whether `RouterOS` reports this device as `RouterBOARD` hardware.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub routerboard: Option<bool>,
    /// Board model.
    pub model: Option<String>,
    /// Hardware serial number.
    pub serial_number: Option<String>,
    /// `RouterBOARD` firmware type.
    pub firmware_type: Option<String>,
    /// Factory firmware version.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub factory_firmware: Option<RouterOsVersion>,
    /// Current firmware version.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub current_firmware: Option<RouterOsVersion>,
    /// Upgrade firmware version.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub upgrade_firmware: Option<RouterOsVersion>,
    /// Hardware revision.
    pub revision: Option<String>,
    /// Board name, when present.
    pub board_name: Option<String>,
}

/// Response row from `/system/routerboard/settings/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RouterboardSettings {
    /// Diagnostic explaining the current board settings.
    #[serde(rename = ".about")]
    pub about: Option<String>,

    /// Bootloader serial console baud rate.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub baud_rate: Option<u32>,
    /// Bootloader startup delay.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub boot_delay: Option<RouterOsDuration>,
    /// Whether the hardware reset jumper is enabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub enable_jumper_reset: Option<bool>,
    /// Key selection for entering bootloader setup.
    pub enter_setup_on: Option<String>,
    /// Hardware-specific memory frequency setting, including its unit.
    pub memory_frequency: Option<String>,
    /// Init delay reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub init_delay: Option<RouterOsDuration>,
    /// Boot os reported by `RouterOS`.
    pub boot_os: Option<String>,
    /// Disable pci reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disable_pci: Option<bool>,
    /// Regulatory domain ce reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub regulatory_domain_ce: Option<bool>,

    /// Device selected for `RouterBOOT` startup.
    pub boot_device: Option<String>,
    /// Network boot protocol used by `RouterBOOT`.
    pub boot_protocol: Option<String>,
    /// `RouterBOARD` CPU frequency setting.
    pub cpu_frequency: Option<String>,
    /// Preboot Etherboot mode.
    pub preboot_etherboot: Option<String>,
    /// Server used for preboot Etherboot.
    pub preboot_etherboot_server: Option<String>,
    /// Protected `RouterBOOT` mode.
    pub protected_routerboot: Option<String>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Hold-button duration required to reformat storage.
    pub reformat_hold_button: Option<RouterOsDuration>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Maximum hold-button duration that triggers storage reformat.
    pub reformat_hold_button_max: Option<RouterOsDuration>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether automatic `RouterBOARD` firmware upgrade is enabled.
    pub auto_upgrade: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether `RouterBOOT` is forced to use the backup booter.
    pub force_backup_booter: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether `RouterBOOT` silent boot is enabled.
    pub silent_boot: Option<bool>,
}

/// Response row from `/system/routerboard/reset-button/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RouterboardResetButton {
    /// Script invoked by the reset button.
    #[serde(skip_serializing)]
    pub on_event: Option<crate::primitives::SensitiveString>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Button hold time required for this action.
    pub hold_time: Option<RouterOsDurationRange>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this feature is enabled.
    pub enabled: Option<bool>,
}
