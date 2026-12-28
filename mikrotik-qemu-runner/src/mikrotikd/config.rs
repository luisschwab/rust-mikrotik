// SPDX-License-Identifier: MIT OR Apache-2.0

//! Guest resources and bootstrap configuration.

use super::RouterCommand;
use crate::DEFAULT_ALLOW_SOFTWARE_EMULATION;
use crate::DEFAULT_OWNED_DISK_BUS;
use crate::DEFAULT_OWNED_DISKS;
use crate::DEFAULT_ROUTEROS_VERSION;
use crate::OwnedDiskBus;
use crate::OwnedDiskSize;
use crate::RouterOsVersion;

/// Default CHR memory allocation in MiB.
pub const DEFAULT_MEMORY_MIB: u16 = 256;
/// Default CHR virtual CPU count.
pub const DEFAULT_CPUS: u8 = 1;
/// Default extra isolated Ethernet ports; ordinary scenarios retain only their declared NICs.
pub const DEFAULT_ISOLATED_ETHERNET_PORTS: u8 = 0;
/// Bound isolated ports to a small deterministic PCI layout.
pub const MAX_ISOLATED_ETHERNET_PORTS: u8 = 8;
/// Default CHR admin username.
pub const DEFAULT_USERNAME: &str = "admin";
/// Default CHR admin password before bootstrap.
pub const DEFAULT_PASSWORD: &str = "";

/// Whether startup should confirm traffic-generation permission on an owned CHR.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum TrafficGenerationActivation {
    /// Preserve the image's device-mode configuration.
    #[default]
    Preserve,
    /// Enable traffic generation, confirming the change with an owned power cycle.
    Enable,
}

/// Configuration for one CHR router VM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MikrotikDConfig {
    /// Stable router name.
    pub name: String,
    /// `RouterOS` version used for the CHR image.
    pub version: RouterOsVersion,
    /// Memory in MiB.
    pub(crate) memory_mib: u16,
    /// CPU count.
    pub(crate) cpus: u8,
    /// Allow software QEMU emulation when hardware acceleration is unavailable.
    pub allow_software_emulation: bool,
    /// Commands applied after first API login.
    pub bootstrap: Vec<RouterCommand>,
    /// Expose the guest serial console through a local Unix socket.
    pub serial_console: bool,
    /// Extra virtual Ethernet ports attached to private single-port QEMU hubs.
    pub(crate) isolated_ethernet_ports: u8,
    /// Capacities of fresh blank disks created separately from boot storage.
    pub(crate) owned_disks: Vec<OwnedDiskSize>,
    /// Emulated controller for the newly created blank disks.
    pub(crate) owned_disk_bus: OwnedDiskBus,
    /// Optional device-mode activation before bootstrap commands run.
    pub traffic_generation: TrafficGenerationActivation,
}

impl MikrotikDConfig {
    /// Return the configured vCPU count.
    #[must_use]
    pub const fn cpus(&self) -> u8 {
        self.cpus
    }

    /// Return the configured memory in MiB.
    #[must_use]
    pub const fn memory_mib(&self) -> u16 {
        self.memory_mib
    }

    /// Return the configured isolated ethernet ports.
    #[must_use]
    pub const fn isolated_ethernet_ports(&self) -> u8 {
        self.isolated_ethernet_ports
    }

    /// Return the configured owned disk bus.
    #[must_use]
    pub const fn owned_disk_bus(&self) -> OwnedDiskBus {
        self.owned_disk_bus
    }

    /// Return the configured owned disks.
    #[must_use]
    pub fn owned_disks(&self) -> &[OwnedDiskSize] {
        &self.owned_disks
    }

    /// Build a router config with QEMU runner defaults.
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            version: DEFAULT_ROUTEROS_VERSION,
            memory_mib: DEFAULT_MEMORY_MIB,
            cpus: DEFAULT_CPUS,
            allow_software_emulation: DEFAULT_ALLOW_SOFTWARE_EMULATION,
            bootstrap: Vec::new(),
            serial_console: false,
            isolated_ethernet_ports: DEFAULT_ISOLATED_ETHERNET_PORTS,
            owned_disks: DEFAULT_OWNED_DISKS.to_vec(),
            owned_disk_bus: DEFAULT_OWNED_DISK_BUS,
            traffic_generation: TrafficGenerationActivation::Preserve,
        }
    }

    /// Override the `RouterOS` version.
    #[must_use]
    pub const fn with_version(mut self, version: RouterOsVersion) -> Self {
        self.version = version;
        self
    }

    /// Override guest memory in MiB.
    #[must_use]
    pub const fn with_memory_mib(mut self, memory_mib: u16) -> Self {
        self.memory_mib = memory_mib;
        self
    }

    /// Override the guest virtual CPU count.
    #[must_use]
    pub const fn with_cpus(mut self, cpus: u8) -> Self {
        self.cpus = cpus;
        self
    }

    /// Allow or reject software QEMU emulation for single-VM spawns.
    #[must_use]
    pub const fn with_software_emulation(mut self, allow: bool) -> Self {
        self.allow_software_emulation = allow;
        self
    }

    /// Add isolated virtual ports after the management NIC in a scenario without links.
    /// Startup validates the bound against [`MAX_ISOLATED_ETHERNET_PORTS`].
    #[must_use]
    pub const fn with_isolated_ethernet_ports(mut self, count: u8) -> Self {
        self.isolated_ethernet_ports = count;
        self
    }

    /// Attach fresh blank media whose guest serials are `audit-data-0`, `audit-data-1`, and so on.
    #[must_use]
    pub fn with_owned_disks(mut self, disks: Vec<OwnedDiskSize>) -> Self {
        self.owned_disks = disks;
        self
    }

    /// Select the emulated controller for the fresh owned disks.
    #[must_use]
    pub const fn with_owned_disk_bus(mut self, bus: OwnedDiskBus) -> Self {
        self.owned_disk_bus = bus;
        self
    }

    /// Add one bootstrap command.
    #[must_use]
    pub fn with_bootstrap(mut self, command: RouterCommand) -> Self {
        self.bootstrap.push(command);
        self
    }

    /// Expose the guest serial console to local audit tools.
    #[must_use]
    pub const fn with_serial_console(mut self, enabled: bool) -> Self {
        self.serial_console = enabled;
        self
    }

    /// Request owned-guest device-mode confirmation before bootstrap.
    #[must_use]
    pub const fn with_traffic_generation(mut self, activation: TrafficGenerationActivation) -> Self {
        self.traffic_generation = activation;
        self
    }
}

impl Default for MikrotikDConfig {
    fn default() -> Self {
        Self::new("router")
    }
}
