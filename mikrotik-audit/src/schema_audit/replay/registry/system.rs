// SPDX-License-Identifier: MIT OR Apache-2.0

//! Concrete system response models for offline native replay.

use mikrotik_types::api::system::Clock;
use mikrotik_types::api::system::DeviceMode;
use mikrotik_types::api::system::Health;
use mikrotik_types::api::system::HistoryEntry;
use mikrotik_types::api::system::Identity;
use mikrotik_types::api::system::Led;
use mikrotik_types::api::system::License;
use mikrotik_types::api::system::LogEntry;
use mikrotik_types::api::system::LoggingAction;
use mikrotik_types::api::system::LoggingRule;
use mikrotik_types::api::system::Note;
use mikrotik_types::api::system::NtpClient;
use mikrotik_types::api::system::NtpKey;
use mikrotik_types::api::system::NtpServer;
use mikrotik_types::api::system::Package;
use mikrotik_types::api::system::PackageUpdate;
use mikrotik_types::api::system::Resource;
use mikrotik_types::api::system::ResourceCpu;
use mikrotik_types::api::system::ResourceHardware;
use mikrotik_types::api::system::ResourceIrq;
use mikrotik_types::api::system::ResourceUsbSettings;
use mikrotik_types::api::system::Routerboard;
use mikrotik_types::api::system::RouterboardResetButton;
use mikrotik_types::api::system::RouterboardSettings;
use mikrotik_types::api::system::SafeMode;
use mikrotik_types::api::system::Scheduler;
use mikrotik_types::api::system::Script;
use mikrotik_types::api::system::ScriptEnvironment;
use mikrotik_types::api::system::ScriptJob;
use mikrotik_types::api::system::SystemClockManual;
use mikrotik_types::api::system::SystemConsole;
use mikrotik_types::api::system::SystemConsoleScreen;
use mikrotik_types::api::system::SystemDefaultConfiguration;
use mikrotik_types::api::system::SystemDefaultConfigurationCapsModeScript;
use mikrotik_types::api::system::SystemDefaultConfigurationCustomScript;
use mikrotik_types::api::system::SystemDefaultConfigurationScript;
use mikrotik_types::api::system::SystemHardware;
use mikrotik_types::api::system::SystemHealthSettings;
use mikrotik_types::api::system::SystemKeymatProvider;
use mikrotik_types::api::system::SystemLedsSettings;
use mikrotik_types::api::system::SystemNtpClientServers;
use mikrotik_types::api::system::SystemPackageLocalUpdateMirror;
use mikrotik_types::api::system::SystemRegulatory;
use mikrotik_types::api::system::SystemResourceHardwareUsbSettings;
use mikrotik_types::api::system::SystemResourcePci;
use mikrotik_types::api::system::SystemRouterboardBios;
use mikrotik_types::api::system::SystemRouterboardUsb;
use mikrotik_types::api::system::SystemRtrace;
use mikrotik_types::api::system::UpgradeMirror;
use mikrotik_types::api::system::Watchdog;

use super::Entry;
use super::entry;

/// Return the concrete endpoint/model decoder registrations for this section.
pub(super) fn entries() -> Vec<Entry> {
    vec![
        entry::<SafeMode>("/safe-mode/print", "system.safe-mode"),
        entry::<SystemClockManual>("/system/clock/manual/print", "system.system-clock-manual"),
        entry::<SystemConsole>("/system/console/print", "system.system-console"),
        entry::<SystemDefaultConfigurationCapsModeScript>(
            "/system/default-configuration/caps-mode-script/print",
            "system.system-default-configuration-caps-mode-script",
        ),
        entry::<SystemDefaultConfigurationCustomScript>(
            "/system/default-configuration/custom-script/print",
            "system.system-default-configuration-custom-script",
        ),
        entry::<SystemDefaultConfiguration>(
            "/system/default-configuration/print",
            "system.system-default-configuration",
        ),
        entry::<SystemDefaultConfigurationScript>(
            "/system/default-configuration/script/print",
            "system.system-default-configuration-script",
        ),
        entry::<SystemHealthSettings>("/system/health/settings/print", "system.system-health-settings"),
        entry::<SystemKeymatProvider>("/system/keymat-provider/print", "system.system-keymat-provider"),
        entry::<SystemLedsSettings>("/system/leds/settings/print", "system.system-leds-settings"),
        entry::<SystemNtpClientServers>("/system/ntp/client/servers/print", "system.system-ntp-client-servers"),
        entry::<SystemPackageLocalUpdateMirror>(
            "/system/package/local-update/mirror/print",
            "system.system-package-local-update-mirror",
        ),
        entry::<SystemRegulatory>("/system/regulatory/print", "system.system-regulatory"),
        entry::<SystemResourceHardwareUsbSettings>(
            "/system/resource/hardware/usb-settings/print",
            "system.system-resource-hardware-usb-settings",
        ),
        entry::<SystemRouterboardUsb>("/system/routerboard/usb/print", "system.system-routerboard-usb"),
        entry::<SystemRtrace>("/system/rtrace/print", "system.system-rtrace"),
        entry::<SystemConsoleScreen>("/system/console/screen/print", "system.system-console-screen"),
        entry::<SystemHardware>("/system/hardware/print", "system.system-hardware"),
        entry::<SystemResourcePci>("/system/resource/pci/print", "system.system-resource-pci"),
        entry::<SystemRouterboardBios>("/system/routerboard/bios/print", "system.system-routerboard-bios"),
        entry::<NtpKey>("/system/ntp/key/print", "system.ntp-key"),
        entry::<ScriptEnvironment>("/system/script/environment/print", "system.script-environment"),
        entry::<Identity>("/system/identity/print", "system.identity"),
        entry::<Resource>("/system/resource/print", "system.resource"),
        entry::<Routerboard>("/system/routerboard/print", "system.routerboard"),
        entry::<Clock>("/system/clock/print", "system.clock"),
        entry::<HistoryEntry>("/system/history/print", "system.history-entry"),
        entry::<Health>("/system/health/print", "system.health"),
        entry::<Package>("/system/package/print", "system.package"),
        entry::<PackageUpdate>("/system/package/update/print", "system.package-update"),
        entry::<ResourceCpu>("/system/resource/cpu/print", "system.resource-cpu"),
        entry::<ResourceHardware>("/system/resource/hardware/print", "system.resource-hardware"),
        entry::<LoggingRule>("/system/logging/print", "system.logging-rule"),
        entry::<LoggingAction>("/system/logging/action/print", "system.logging-action"),
        entry::<NtpClient>("/system/ntp/client/print", "system.ntp-client"),
        entry::<NtpServer>("/system/ntp/server/print", "system.ntp-server"),
        entry::<RouterboardSettings>("/system/routerboard/settings/print", "system.routerboard-settings"),
        entry::<RouterboardResetButton>(
            "/system/routerboard/reset-button/print",
            "system.routerboard-reset-button",
        ),
        entry::<LogEntry>("/log/print", "system.log-entry"),
        entry::<DeviceMode>("/system/device-mode/print", "system.device-mode"),
        entry::<Led>("/system/leds/print", "system.led"),
        entry::<License>("/system/license/print", "system.license"),
        entry::<Note>("/system/note/print", "system.note"),
        entry::<UpgradeMirror>("/system/upgrade/mirror/print", "system.upgrade-mirror"),
        entry::<ResourceUsbSettings>("/system/resource/usb/settings/print", "system.resource-usb-settings"),
        entry::<ResourceIrq>("/system/resource/irq/print", "system.resource-irq"),
        entry::<ScriptJob>("/system/script/job/print", "system.script-job"),
        entry::<Script>("/system/script/print", "system.script"),
        entry::<Scheduler>("/system/scheduler/print", "system.scheduler"),
        entry::<Watchdog>("/system/watchdog/print", "system.watchdog"),
    ]
}
