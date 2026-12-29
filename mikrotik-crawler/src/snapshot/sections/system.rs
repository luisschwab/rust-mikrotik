// SPDX-License-Identifier: MIT OR Apache-2.0

//! `/system` snapshot collection.

use mikrotik_client::commands::PrintCommand;
use mikrotik_client::commands::service::Service;
use mikrotik_client::commands::system::System;
use mikrotik_types::device::SystemSnapshot;

use super::EndpointCollector;
use crate::SnapshotSource;
use crate::error::Result;

/// Collect required identity data and optional `/system` endpoints.
pub(super) async fn collect(collector: &EndpointCollector<'_, impl SnapshotSource>) -> Result<SystemSnapshot> {
    Ok(SystemSnapshot {
        port_firmware: collector
            .optional_many(PrintCommand::Service(Service::PortFirmware))
            .await,
        console_screens: collector.optional_many(command(System::SystemConsoleScreen)).await,
        hardware: collector.optional_many(command(System::SystemHardware)).await,
        resource_pci: collector.optional_many(command(System::SystemResourcePci)).await,
        routerboard_bios: collector.optional_many(command(System::SystemRouterboardBios)).await,
        system_rtrace_rows: collector.optional_many(command(System::SystemRtrace)).await,
        system_routerboard_usb_rows: collector.optional_many(command(System::SystemRouterboardUsb)).await,
        system_resource_hardware_usb_settings_rows: collector
            .optional_many(command(System::SystemResourceHardwareUsbSettings))
            .await,
        system_regulatory_rows: collector.optional_many(command(System::SystemRegulatory)).await,
        system_package_local_update_mirror_rows: collector
            .optional_many(command(System::SystemPackageLocalUpdateMirror))
            .await,
        system_ntp_client_servers_rows: collector.optional_many(command(System::SystemNtpClientServers)).await,
        system_leds_settings_rows: collector.optional_many(command(System::SystemLedsSettings)).await,
        system_keymat_provider_rows: collector.optional_many(command(System::SystemKeymatProvider)).await,
        system_health_settings_rows: collector.optional_many(command(System::SystemHealthSettings)).await,
        system_default_configuration_script_rows: collector
            .optional_many(command(System::SystemDefaultConfigurationScript))
            .await,
        system_default_configuration_rows: collector
            .optional_many(command(System::SystemDefaultConfiguration))
            .await,
        system_default_configuration_custom_script_rows: collector
            .optional_many(command(System::SystemDefaultConfigurationCustomScript))
            .await,
        system_default_configuration_caps_mode_script_rows: collector
            .optional_many(command(System::SystemDefaultConfigurationCapsModeScript))
            .await,
        system_console_rows: collector.optional_many(command(System::SystemConsole)).await,
        system_clock_manual_rows: collector.optional_many(command(System::SystemClockManual)).await,
        safe_mode_rows: collector.optional_many(command(System::SafeMode)).await,
        port_rows: collector.optional_many(PrintCommand::Service(Service::Port)).await,
        identity: collector.required_first(command(System::Identity)).await?,
        resource: collector.required_first(command(System::Resource)).await?,
        routerboard: collector.routerboard().await?,
        clock: collector.optional_first(command(System::Clock)).await,
        packages: collector.optional_many(command(System::Package)).await,
        package_updates: collector.optional_many(command(System::PackageUpdate)).await,
        health: collector.optional_many(command(System::Health)).await,
        resource_cpus: collector.optional_many(command(System::ResourceCpu)).await,
        resource_hardware: collector.optional_many(command(System::ResourceHardware)).await,
        resource_irqs: collector.optional_many(command(System::ResourceIrq)).await,
        resource_usb_settings: collector.optional_many(command(System::ResourceUsbSettings)).await,
        routerboard_settings: collector.optional_many(command(System::RouterboardSettings)).await,
        routerboard_reset_buttons: collector.optional_many(command(System::RouterboardResetButton)).await,
        device_modes: collector.optional_many(command(System::DeviceMode)).await,
        history_entries: collector.optional_many(command(System::HistoryEntry)).await,
        leds: collector.optional_many(command(System::Led)).await,
        licenses: collector.optional_many(command(System::License)).await,
        log_entries: collector.optional_many(command(System::LogEntry)).await,
        logging_rules: collector.optional_many(command(System::LoggingRule)).await,
        logging_actions: collector.optional_many(command(System::LoggingAction)).await,
        notes: collector.optional_many(command(System::Note)).await,
        ntp_clients: collector.optional_many(command(System::NtpClient)).await,
        ntp_servers: collector.optional_many(command(System::NtpServer)).await,
        ntp_keys: collector.optional_many(command(System::NtpKey)).await,
        scripts: collector.optional_many(command(System::Script)).await,
        script_jobs: collector.optional_many(command(System::ScriptJob)).await,
        script_environment: collector.optional_many(command(System::ScriptEnvironment)).await,
        schedulers: collector.optional_many(command(System::Scheduler)).await,
        upgrade_mirrors: collector.optional_many(command(System::UpgradeMirror)).await,
        watchdogs: collector.optional_many(command(System::Watchdog)).await,
    })
}

/// Wrap a `/system` command in the top-level print command.
const fn command(command: System) -> PrintCommand {
    PrintCommand::System(command)
}
