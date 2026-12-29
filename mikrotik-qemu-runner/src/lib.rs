// SPDX-License-Identifier: MIT OR Apache-2.0

//! Rust-first local QEMU/CHR simulation harness for `rust-mikrotik`.
//!
//! This crate exposes CHR devices and scenarios as ordinary Rust objects. A
//! [`MikrotikD`] or [`Scenario`] owns its QEMU child processes, provides
//! localhost `RouterOS` API targets, and stops processes on drop.

mod cache;

mod validation;
use validation::validate_scenario;

mod paths;
use paths::prepare_state_dirs;
use paths::run_dir;
use paths::socket_dir;

mod bootstrap;
use bootstrap::bootstrap;
use bootstrap::wait_for_link_interfaces;

mod report;
use report::write_scenario_report;

mod launch;
use core::time::Duration;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use std::path::PathBuf;
use std::sync::atomic::AtomicU64;

pub(crate) use launch::spawn_mikrotikds;
use mikrotik_common::error_with_label;
use xshell::Shell;

mod assertion;
mod attribute_source;
mod binary_files;
mod binary_script;
mod bootstrap_files;
mod bootstrap_response;
mod catalog;
mod chr;
mod device_mode;
mod error;
mod history_replay;
mod interface_queues;
mod local_import;
mod local_logging;
mod local_resolution;
mod local_settings;
mod log_buffers;
mod loopback_ping;
mod manifest;
mod mikrotikd;
mod notifications;
mod owned_calls;
mod owned_disks;
mod ppp_server_monitors;
mod proxy_runtime;
mod qemu;
#[cfg(unix)]
mod qkd_runtime;
mod root_traps;
mod scenario;
mod script_jobs;
mod script_traps;
mod stream_sample;
mod virtual_mac;

/// Operations and observations for disposable CHR audit fixtures.
pub mod audit {
    pub use super::binary_files::BinaryFileAudit;
    pub use super::binary_files::BinaryFileCopyOutcome;
    pub use super::binary_files::audit_binary_files;
    pub use super::binary_script::audit_binary_script_environment;
    pub use super::cache::cache_catalog_images;
    pub use super::history_replay::audit_history_replay;
    pub use super::interface_queues::InterfaceQueueAudit;
    pub use super::interface_queues::audit_interface_queues;
    pub use super::local_import::LocalImportAudit;
    pub use super::local_import::audit_local_import;
    pub use super::local_logging::audit_local_logging;
    pub use super::local_resolution::audit_local_resolution;
    pub use super::local_settings::LocalSettingsAudit;
    pub use super::local_settings::audit_local_settings;
    pub use super::log_buffers::LogBufferAudit;
    pub use super::log_buffers::audit_log_buffers;
    pub use super::loopback_ping::LoopbackPingAudit;
    pub use super::loopback_ping::audit_loopback_ping;
    pub use super::notifications::InterfaceNotificationAudit;
    pub use super::notifications::audit_interface_notifications;
    pub use super::ppp_server_monitors::PppServerMonitorAudit;
    pub use super::ppp_server_monitors::audit_ppp_server_monitors;
    pub use super::proxy_runtime::ProxyResetOutcome;
    pub use super::proxy_runtime::ProxyRuntimeAudit;
    pub use super::proxy_runtime::SocksFaultAudit;
    pub use super::proxy_runtime::audit_isolated_socks_faults;
    pub use super::proxy_runtime::audit_proxy_runtime;
    #[cfg(unix)]
    pub use super::qkd_runtime::QkdCommandFailure;
    #[cfg(unix)]
    pub use super::qkd_runtime::QkdProviderObserver;
    #[cfg(unix)]
    pub use super::qkd_runtime::QkdTlsAudit;
    #[cfg(unix)]
    pub use super::qkd_runtime::audit_qkd_provider_tls;
    #[cfg(unix)]
    pub use super::qkd_runtime::audit_qkd_provider_tls_observed;
    #[cfg(unix)]
    pub use super::qkd_runtime::audit_qkd_tls;
    pub use super::root_traps::RootTrapCommand;
    pub use super::root_traps::audit_root_trap;
    pub use super::root_traps::audit_root_traps;
    pub use super::script_jobs::ScriptJobAudit;
    pub use super::script_jobs::audit_script_jobs;
    pub use super::script_traps::audit_script_traps;
    pub use super::virtual_mac::audit_virtual_mac_noops;
}

pub use assertion::ResponseExpectation;
pub use assertion::RouterTarget;
pub use attribute_source::RouterAttributeSource;
pub use bootstrap_response::BootstrapResponseAudit;
pub use catalog::ChrArch;
pub use catalog::DEFAULT_ROUTEROS_VERSION;
pub use catalog::ROUTEROS_VERSIONS;
pub use catalog::RouterOsChannel;
pub use catalog::RouterOsVersion;
pub use chr::MIKROTIK_ROUTEROS_DOWNLOAD_BASE_URL;
pub use error::Error;
pub use error::Result;
pub use mikrotikd::CommandAttribute;
pub use mikrotikd::DEFAULT_CPUS;
pub use mikrotikd::DEFAULT_ISOLATED_ETHERNET_PORTS;
pub use mikrotikd::DEFAULT_MEMORY_MIB;
pub use mikrotikd::DEFAULT_PASSWORD;
pub use mikrotikd::DEFAULT_USERNAME;
pub use mikrotikd::MAX_ISOLATED_ETHERNET_PORTS;
pub use mikrotikd::MikrotikD;
pub use mikrotikd::MikrotikDConfig;
pub use mikrotikd::RouterCommand;
pub use mikrotikd::TrafficGenerationActivation;
pub use owned_disks::DEFAULT_OWNED_DISK_BUS;
pub use owned_disks::DEFAULT_OWNED_DISKS;
pub use owned_disks::MAX_OWNED_DISK_SIZE_MIB;
pub use owned_disks::MAX_OWNED_DISKS;
pub use owned_disks::MIN_OWNED_DISK_SIZE_MIB;
pub use owned_disks::OwnedDiskBus;
pub use owned_disks::OwnedDiskSize;
pub use qemu::GuestProcessState;
pub use scenario::EthernetInterface;
pub use scenario::EthernetLink;
pub use scenario::Scenario;
pub use scenario::ScenarioConfig;
pub use stream_sample::RouterStreamSample;

/// Whether QEMU may use software emulation when acceleration is unavailable.
pub const DEFAULT_ALLOW_SOFTWARE_EMULATION: bool = true;

/// Distinguish short QEMU socket directories created in this process.
static SOCKET_DIR_SEQUENCE: AtomicU64 = AtomicU64::new(0);

use crate::qemu::RuntimeTarget;

/// Maximum concurrent catalog-image downloads.
const MAX_PARALLEL_CHR_DOWNLOADS: usize = 8;
/// Maximum time the central progress renderer waits before checking worker state.
const PROGRESS_REDRAW_INTERVAL: Duration = Duration::from_millis(50);

/// Root directory for cached CHR images and local runner runtime state.
const CACHE_DIR: &str = ".chr-cache";
/// Directory for per-invocation overlays, sockets, logs, and pid files.
const RUNS_DIR: &str = ".chr-cache/runs";
/// Maximum time to wait for API login after starting devices.
pub(crate) const DEFAULT_BOOT_TIMEOUT: Duration = Duration::from_secs(600);
/// Per-router serial console log filename suffix.
pub(crate) const SERIAL_LOG_SUFFIX: &str = ".serial.log";
/// Per-router QEMU command-line artifact filename suffix.
pub(crate) const QEMU_ARGS_SUFFIX: &str = ".qemu.args";
/// Per-router QEMU stderr log filename suffix.
pub(crate) const QEMU_LOG_SUFFIX: &str = ".qemu.log";
/// Per-router QEMU process id filename suffix.
pub(crate) const PID_FILE_SUFFIX: &str = ".pid";
/// Scenario summary report filename.
const SCENARIO_REPORT_FILENAME: &str = "scenario.csv";

/// Devices spawned together from configuration.
pub(crate) struct SpawnedMikrotiks {
    /// Per-run artifact directory.
    pub(crate) run_dir: PathBuf,
    /// Running devices.
    pub(crate) devices: Vec<MikrotikD>,
    /// Runtime socket directory removed after routers are dropped.
    pub(crate) socket_dir_guard: RuntimeSocketDir,
}

/// Router runtime inputs prepared before QEMU is spawned.
pub(crate) struct PreparedRouter {
    /// Router index in configuration order.
    pub(crate) index: usize,
    /// Router configuration.
    pub(crate) config: MikrotikDConfig,
    /// Host API port assigned to this router.
    pub(crate) api_port: u16,
    /// Host HTTP port forwarded to the guest's REST service.
    pub(crate) http_port: u16,
    /// Runtime target selected for this router.
    pub(crate) target: RuntimeTarget,
    /// QEMU system binary selected for this router.
    pub(crate) qemu_system: String,
    /// Per-run overlay image.
    pub(crate) overlay: PathBuf,
    /// Fresh blank disks retained across owned-guest power cycles.
    pub(crate) owned_disks: Vec<owned_disks::PreparedOwnedDisk>,
}

/// Inputs shared while spawning routers for one scenario run.
pub(crate) struct StartContext<'a> {
    /// QEMU system binary selected for the host architecture.
    pub(crate) qemu_system: &'a str,
    /// Runtime target selected for this router.
    pub(crate) target: RuntimeTarget,
    /// Per-run directory for overlays, logs, sockets, and firmware vars.
    pub(crate) run_dir: &'a Path,
    /// Short temporary directory for QEMU Unix sockets.
    pub(crate) socket_dir: &'a Path,
    /// Scenario links used to reserve hotpluggable `PCIe` slots.
    pub(crate) links: &'a [EthernetLink],
    /// Shell used to construct host commands.
    pub(crate) sh: &'a Shell,
}

/// Temporary QEMU socket directory removed after a simulation run.
#[derive(Debug)]
pub(crate) struct RuntimeSocketDir(PathBuf);

impl Drop for RuntimeSocketDir {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_dir_all(&self.0)
            && error.kind() != ErrorKind::NotFound
        {
            error_with_label!(
                "QEMU",
                "Failed to remove runtime socket directory {}: {error}",
                self.0.display()
            );
        }
    }
}

#[cfg(test)]
#[path = "../tests/support/router.rs"]
mod test_router;
#[cfg(test)]
mod tests;
