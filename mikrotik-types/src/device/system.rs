// SPDX-License-Identifier: MIT OR Apache-2.0

//! System identity, resources, packages and administrative settings.

use alloc::vec::Vec;

use serde::Deserialize;
use serde::Serialize;

use super::EndpointSnapshot;
use crate::api::service::Port;
use crate::api::service::PortFirmware;
use crate::api::system::Clock;
use crate::api::system::DeviceMode;
use crate::api::system::Health;
use crate::api::system::HistoryEntry;
use crate::api::system::Identity;
use crate::api::system::Led;
use crate::api::system::License;
use crate::api::system::LogEntry;
use crate::api::system::LoggingAction;
use crate::api::system::LoggingRule;
use crate::api::system::Note;
use crate::api::system::NtpClient;
use crate::api::system::NtpKey;
use crate::api::system::NtpServer;
use crate::api::system::Package;
use crate::api::system::PackageUpdate;
use crate::api::system::Resource;
use crate::api::system::ResourceCpu;
use crate::api::system::ResourceHardware;
use crate::api::system::ResourceIrq;
use crate::api::system::ResourceUsbSettings;
use crate::api::system::Routerboard;
use crate::api::system::RouterboardResetButton;
use crate::api::system::RouterboardSettings;
use crate::api::system::SafeMode;
use crate::api::system::Scheduler;
use crate::api::system::Script;
use crate::api::system::ScriptEnvironment;
use crate::api::system::ScriptJob;
use crate::api::system::SystemClockManual;
use crate::api::system::SystemConsole;
use crate::api::system::SystemConsoleScreen;
use crate::api::system::SystemDefaultConfiguration;
use crate::api::system::SystemDefaultConfigurationCapsModeScript;
use crate::api::system::SystemDefaultConfigurationCustomScript;
use crate::api::system::SystemDefaultConfigurationScript;
use crate::api::system::SystemHardware;
use crate::api::system::SystemHealthSettings;
use crate::api::system::SystemKeymatProvider;
use crate::api::system::SystemLedsSettings;
use crate::api::system::SystemNtpClientServers;
use crate::api::system::SystemPackageLocalUpdateMirror;
use crate::api::system::SystemRegulatory;
use crate::api::system::SystemResourceHardwareUsbSettings;
use crate::api::system::SystemResourcePci;
use crate::api::system::SystemRouterboardBios;
use crate::api::system::SystemRouterboardUsb;
use crate::api::system::SystemRtrace;
use crate::api::system::UpgradeMirror;
use crate::api::system::Watchdog;

/// Endpoint snapshots collected from the `/system` section.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SystemSnapshot {
    /// `/port/firmware/print` rows.
    #[serde(default)]
    pub port_firmware: EndpointSnapshot<Vec<PortFirmware>>,
    /// `/system/console/screen/print` rows.
    #[serde(default)]
    pub console_screens: EndpointSnapshot<Vec<SystemConsoleScreen>>,
    /// `/system/hardware/print` rows.
    #[serde(default)]
    pub hardware: EndpointSnapshot<Vec<SystemHardware>>,
    /// `/system/resource/pci/print` rows.
    #[serde(default)]
    pub resource_pci: EndpointSnapshot<Vec<SystemResourcePci>>,
    /// `/system/routerboard/bios/print` rows.
    #[serde(default)]
    pub routerboard_bios: EndpointSnapshot<Vec<SystemRouterboardBios>>,
    /// `/system/rtrace/print` rows.
    #[serde(default)]
    pub system_rtrace_rows: EndpointSnapshot<Vec<SystemRtrace>>,
    /// `/system/routerboard/usb/print` rows.
    #[serde(default)]
    pub system_routerboard_usb_rows: EndpointSnapshot<Vec<SystemRouterboardUsb>>,
    /// `/system/resource/hardware/usb-settings/print` rows.
    #[serde(default)]
    pub system_resource_hardware_usb_settings_rows: EndpointSnapshot<Vec<SystemResourceHardwareUsbSettings>>,
    /// `/system/regulatory/print` rows.
    #[serde(default)]
    pub system_regulatory_rows: EndpointSnapshot<Vec<SystemRegulatory>>,
    /// `/system/package/local-update/mirror/print` rows.
    #[serde(default)]
    pub system_package_local_update_mirror_rows: EndpointSnapshot<Vec<SystemPackageLocalUpdateMirror>>,
    /// `/system/ntp/client/servers/print` rows.
    #[serde(default)]
    pub system_ntp_client_servers_rows: EndpointSnapshot<Vec<SystemNtpClientServers>>,
    /// `/system/leds/settings/print` rows.
    #[serde(default)]
    pub system_leds_settings_rows: EndpointSnapshot<Vec<SystemLedsSettings>>,
    /// `/system/keymat-provider/print` rows.
    #[serde(default)]
    pub system_keymat_provider_rows: EndpointSnapshot<Vec<SystemKeymatProvider>>,
    /// `/system/health/settings/print` rows.
    #[serde(default)]
    pub system_health_settings_rows: EndpointSnapshot<Vec<SystemHealthSettings>>,
    /// `/system/default-configuration/script/print` rows.
    #[serde(default)]
    pub system_default_configuration_script_rows: EndpointSnapshot<Vec<SystemDefaultConfigurationScript>>,
    /// `/system/default-configuration/print` rows.
    #[serde(default)]
    pub system_default_configuration_rows: EndpointSnapshot<Vec<SystemDefaultConfiguration>>,
    /// `/system/default-configuration/custom-script/print` rows.
    #[serde(default)]
    pub system_default_configuration_custom_script_rows: EndpointSnapshot<Vec<SystemDefaultConfigurationCustomScript>>,
    /// `/system/default-configuration/caps-mode-script/print` rows.
    #[serde(default)]
    pub system_default_configuration_caps_mode_script_rows:
        EndpointSnapshot<Vec<SystemDefaultConfigurationCapsModeScript>>,
    /// `/system/console/print` rows.
    #[serde(default)]
    pub system_console_rows: EndpointSnapshot<Vec<SystemConsole>>,
    /// `/system/clock/manual/print` rows.
    #[serde(default)]
    pub system_clock_manual_rows: EndpointSnapshot<Vec<SystemClockManual>>,
    /// `/safe-mode/print` rows.
    #[serde(default)]
    pub safe_mode_rows: EndpointSnapshot<Vec<SafeMode>>,
    /// `/port/print` rows.
    #[serde(default)]
    pub port_rows: EndpointSnapshot<Vec<Port>>,
    /// `/system/identity/print` row.
    pub identity: EndpointSnapshot<Identity>,
    /// `/system/resource/print` row.
    pub resource: EndpointSnapshot<Resource>,
    /// `/system/routerboard/print` row.
    pub routerboard: EndpointSnapshot<Routerboard>,
    /// `/system/clock/print` row.
    pub clock: EndpointSnapshot<Clock>,
    /// `/system/package/print` rows.
    pub packages: EndpointSnapshot<Vec<Package>>,
    /// `/system/package/update/print` rows.
    pub package_updates: EndpointSnapshot<Vec<PackageUpdate>>,
    /// `/system/health/print` rows.
    pub health: EndpointSnapshot<Vec<Health>>,
    /// `/system/resource/cpu/print` rows.
    pub resource_cpus: EndpointSnapshot<Vec<ResourceCpu>>,
    /// `/system/resource/hardware/print` rows.
    pub resource_hardware: EndpointSnapshot<Vec<ResourceHardware>>,
    /// `/system/resource/irq/print` rows.
    pub resource_irqs: EndpointSnapshot<Vec<ResourceIrq>>,
    /// `/system/resource/usb/settings/print` rows.
    pub resource_usb_settings: EndpointSnapshot<Vec<ResourceUsbSettings>>,
    /// `/system/routerboard/settings/print` rows.
    pub routerboard_settings: EndpointSnapshot<Vec<RouterboardSettings>>,
    /// `/system/routerboard/reset-button/print` rows.
    pub routerboard_reset_buttons: EndpointSnapshot<Vec<RouterboardResetButton>>,
    /// `/system/device-mode/print` rows.
    pub device_modes: EndpointSnapshot<Vec<DeviceMode>>,
    /// `/system/history/print` rows.
    pub history_entries: EndpointSnapshot<Vec<HistoryEntry>>,
    /// `/system/leds/print` rows.
    pub leds: EndpointSnapshot<Vec<Led>>,
    /// `/system/license/print` rows.
    pub licenses: EndpointSnapshot<Vec<License>>,
    /// `/log/print` rows.
    pub log_entries: EndpointSnapshot<Vec<LogEntry>>,
    /// `/system/logging/print` rows.
    pub logging_rules: EndpointSnapshot<Vec<LoggingRule>>,
    /// `/system/logging/action/print` rows.
    pub logging_actions: EndpointSnapshot<Vec<LoggingAction>>,
    /// `/system/note/print` rows.
    pub notes: EndpointSnapshot<Vec<Note>>,
    /// `/system/ntp/client/print` rows.
    pub ntp_clients: EndpointSnapshot<Vec<NtpClient>>,
    /// `/system/ntp/server/print` rows.
    pub ntp_servers: EndpointSnapshot<Vec<NtpServer>>,
    /// `/system/ntp/key/print` rows.
    #[serde(default)]
    pub ntp_keys: EndpointSnapshot<Vec<NtpKey>>,
    /// `/system/script/print` rows.
    pub scripts: EndpointSnapshot<Vec<Script>>,
    /// `/system/script/job/print` rows.
    pub script_jobs: EndpointSnapshot<Vec<ScriptJob>>,
    /// Scripting variable metadata; values are omitted from public serialization.
    #[serde(default)]
    pub script_environment: EndpointSnapshot<Vec<ScriptEnvironment>>,
    /// `/system/scheduler/print` rows.
    pub schedulers: EndpointSnapshot<Vec<Scheduler>>,
    /// `/system/upgrade/mirror/print` rows.
    pub upgrade_mirrors: EndpointSnapshot<Vec<UpgradeMirror>>,
    /// `/system/watchdog/print` rows.
    pub watchdogs: EndpointSnapshot<Vec<Watchdog>>,
}
