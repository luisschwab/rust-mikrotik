// SPDX-License-Identifier: MIT OR Apache-2.0

//! Scenario configuration and lifecycle.

use core::fmt;
use core::num::NonZeroUsize;
use core::str::FromStr;
use std::path::Path;
use std::path::PathBuf;

use mikrotik_common::info_with_label;
use mikrotik_types::target::DeviceTarget;

use crate::DEFAULT_ALLOW_SOFTWARE_EMULATION;
use crate::Error;
use crate::MikrotikD;
use crate::MikrotikDConfig;
use crate::Result;
use crate::RuntimeSocketDir;
use crate::launch::bounded;
use crate::manifest;
use crate::spawn_mikrotikds;

/// One `RouterOS` Ethernet interface addressed by `RouterOS`' `etherN` naming.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct EthernetInterface {
    /// One-based `etherN` interface index.
    index: usize,
}

impl EthernetInterface {
    /// Build an Ethernet interface from a one-based `RouterOS` `etherN` index.
    ///
    /// # Errors
    ///
    /// Returns an error if `index` is zero.
    pub fn new(index: usize) -> Result<Self> {
        if index == 0 {
            return Err(Error::Config("Ethernet interface index cannot be zero".to_owned()));
        }
        Ok(Self { index })
    }

    /// Return the one-based `etherN` index.
    #[must_use]
    pub const fn index(self) -> usize {
        self.index
    }
}

impl fmt::Display for EthernetInterface {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ether{}", self.index)
    }
}

impl FromStr for EthernetInterface {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self> {
        let index = value
            .strip_prefix("ether")
            .and_then(|value| value.parse::<usize>().ok())
            .ok_or_else(|| Error::Config(format!("interface `{value}` must be named etherN")))?;
        Self::new(index)
    }
}

/// Configuration for a point-to-point Ethernet link between two devices.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EthernetLink {
    /// First endpoint.
    pub(crate) a: EthernetEndpoint,
    /// Second endpoint.
    pub(crate) b: EthernetEndpoint,
}

impl EthernetLink {
    /// Build a point-to-point Ethernet link between two configured `MikrotikD`s.
    #[must_use]
    pub fn new(
        a_device: &MikrotikDConfig,
        a_interface: EthernetInterface,
        b_device: &MikrotikDConfig,
        b_interface: EthernetInterface,
    ) -> Self {
        Self {
            a: EthernetEndpoint {
                router: a_device.name.clone(),
                interface: a_interface,
            },
            b: EthernetEndpoint {
                router: b_device.name.clone(),
                interface: b_interface,
            },
        }
    }
}

/// One Ethernet link endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EthernetEndpoint {
    /// Router name.
    pub(crate) router: String,
    /// Interface name.
    pub(crate) interface: EthernetInterface,
}

/// Configuration for a code-built scenario.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScenarioConfig {
    /// Human-readable scenario name.
    pub name: String,
    /// Allow software QEMU emulation when hardware acceleration is unavailable.
    pub allow_software_emulation: bool,
    /// Concurrency limit for startup stages and [`Scenario::try_for_each_device`].
    pub max_parallel_boots: NonZeroUsize,
    /// Devices in deterministic configuration order.
    pub devices: Vec<MikrotikDConfig>,
    /// Point-to-point Ethernet links.
    pub links: Vec<EthernetLink>,
}

impl ScenarioConfig {
    /// Build an empty scenario config.
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            allow_software_emulation: DEFAULT_ALLOW_SOFTWARE_EMULATION,
            max_parallel_boots: NonZeroUsize::MIN,
            devices: Vec::new(),
            links: Vec::new(),
        }
    }

    /// Read a scenario config from a TOML scenario manifest.
    ///
    /// # Errors
    ///
    /// Returns an error when the file cannot be read or the manifest is invalid.
    pub fn read(path: impl AsRef<Path>) -> Result<Self> {
        manifest::read_scenario_conf(path.as_ref())
    }

    /// Parse a scenario config from a TOML scenario manifest string.
    ///
    /// # Errors
    ///
    /// Returns an error when the manifest is invalid.
    pub fn parse(contents: &str) -> Result<Self> {
        manifest::parse_scenario_conf(contents)
    }

    /// Allow or reject software QEMU emulation.
    #[must_use]
    pub const fn with_software_emulation(mut self, allow: bool) -> Self {
        self.allow_software_emulation = allow;
        self
    }

    /// Limit concurrent startup and per-device work without limiting the number of running guests.
    #[must_use]
    pub const fn with_max_parallel_boots(mut self, limit: NonZeroUsize) -> Self {
        self.max_parallel_boots = limit;
        self
    }

    /// Add one `MikrotikD` config.
    #[must_use]
    pub fn with_device(mut self, device: &MikrotikDConfig) -> Self {
        self.devices.push(device.clone());
        self
    }

    /// Add a point-to-point Ethernet link.
    #[must_use]
    pub fn with_ethernet_link(mut self, link: EthernetLink) -> Self {
        self.links.push(link);
        self
    }
}

impl Default for ScenarioConfig {
    fn default() -> Self {
        Self::new("scenario").with_device(&MikrotikDConfig::default())
    }
}

/// One live simulated scenario.
#[derive(Debug)]
pub struct Scenario {
    /// Scenario name.
    name: String,
    /// Per-run artifact directory.
    run_dir: PathBuf,
    /// Reuse the configured concurrency budget for post-bootstrap operations.
    max_parallel_boots: NonZeroUsize,
    /// Running devices in configuration order.
    devices: Vec<MikrotikD>,
    /// Runtime socket directory removed after devices are dropped.
    _socket_dir_guard: RuntimeSocketDir,
}

impl Scenario {
    /// Spawn a code-built scenario and wait for router API readiness.
    ///
    /// # Errors
    ///
    /// Returns an error if configuration is invalid, required host tools are
    /// unavailable, image preparation fails, QEMU cannot start, bootstrap
    /// fails, or an API does not become ready.
    pub async fn spawn(config: &ScenarioConfig) -> Result<Self> {
        let spawned = spawn_mikrotikds(config).await?;
        Ok(Self {
            name: config.name.clone(),
            run_dir: spawned.run_dir,
            max_parallel_boots: config.max_parallel_boots,
            devices: spawned.devices,
            _socket_dir_guard: spawned.socket_dir_guard,
        })
    }

    /// Return the scenario name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Return the live devices in configuration order.
    #[must_use]
    pub fn devices(&self) -> &[MikrotikD] {
        &self.devices
    }

    /// Run one independent operation per device, up to the scenario's [`ScenarioConfig::max_parallel_boots`].
    ///
    /// Devices start in configuration order. A free slot is reused as soon as an operation finishes.
    /// Keep dependent commands together in the same operation.
    ///
    /// # Errors
    ///
    /// Returns the first observed error and drops the other in-flight operations. The scenario
    /// retains ownership of all guests. Operations must be safe to cancel.
    pub async fn try_for_each_device<'a, F>(&'a self, operation: impl FnMut(&'a MikrotikD) -> F) -> Result<()>
    where
        F: Future<Output = Result<()>>,
    {
        bounded(self.devices.iter().map(operation), self.max_parallel_boots).await?;
        Ok(())
    }

    /// Find a live device by name.
    #[must_use]
    pub fn device(&self, name: &str) -> Option<&MikrotikD> {
        self.devices.iter().find(|device| device.name() == name)
    }

    /// Borrow an owned guest by name for process-state checks or explicit shutdown.
    #[must_use]
    pub fn device_mut(&mut self, name: &str) -> Option<&mut MikrotikD> {
        self.devices.iter_mut().find(|device| device.name() == name)
    }

    /// Return all crawler targets in configuration order.
    #[must_use]
    pub fn targets(&self) -> Vec<DeviceTarget> {
        self.devices.iter().map(|device| device.target().clone()).collect()
    }

    /// Return the per-run artifact directory.
    #[must_use]
    pub fn run_dir(&self) -> &Path {
        &self.run_dir
    }

    /// Stop and reap every device immediately.
    pub fn shutdown(&mut self) {
        if !self.devices.is_empty() {
            info_with_label!(self.name.as_str(), "Stopping {} device process(es)", self.devices.len());
        }
        for device in &mut self.devices {
            device.shutdown();
        }
    }
}

impl Drop for Scenario {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::process;

    use super::*;

    #[test]
    fn ethernet_interfaces_validate_parse_and_display_routeros_names() {
        let interface = EthernetInterface::new(12).unwrap();
        assert_eq!(interface.index(), 12);
        assert_eq!(interface.to_string(), "ether12");
        assert_eq!("ether12".parse::<EthernetInterface>().unwrap(), interface);
        assert!(EthernetInterface::new(0).is_err());
        for invalid in ["", "ether", "ether0", "wlan1", "etherx"] {
            assert!(invalid.parse::<EthernetInterface>().is_err());
        }
    }

    #[test]
    fn ethernet_links_capture_both_named_endpoints() {
        let a = MikrotikDConfig::new("R01");
        let b = MikrotikDConfig::new("R02");
        let link = EthernetLink::new(
            &a,
            EthernetInterface::new(2).unwrap(),
            &b,
            EthernetInterface::new(3).unwrap(),
        );
        assert_eq!(link.a.router, "R01");
        assert_eq!(link.a.interface.index(), 2);
        assert_eq!(link.b.router, "R02");
        assert_eq!(link.b.interface.index(), 3);
    }

    #[test]
    fn scenario_configuration_builders_preserve_order_and_options() {
        let a = MikrotikDConfig::new("R01");
        let b = MikrotikDConfig::new("R02");
        let link = EthernetLink::new(
            &a,
            EthernetInterface::new(2).unwrap(),
            &b,
            EthernetInterface::new(2).unwrap(),
        );
        let config = ScenarioConfig::new("two")
            .with_software_emulation(false)
            .with_device(&a)
            .with_device(&b)
            .with_ethernet_link(link.clone());
        assert_eq!(config.name, "two");
        assert!(!config.allow_software_emulation);
        assert_eq!(config.devices, [a, b]);
        assert_eq!(config.links, [link]);

        let default = ScenarioConfig::default();
        assert_eq!(default.name, "scenario");
        assert_eq!(default.devices.len(), 1);
    }

    #[tokio::test]
    async fn empty_live_scenario_accessors_and_shutdown_are_noops() {
        let socket_dir = std::env::temp_dir().join(format!("mikrotik-qemu-scenario-test-{}", process::id()));
        if socket_dir.exists() {
            fs::remove_dir_all(&socket_dir).unwrap();
        }
        fs::create_dir(&socket_dir).unwrap();
        {
            let mut scenario = Scenario {
                name: "empty".to_owned(),
                run_dir: PathBuf::from("run"),
                max_parallel_boots: NonZeroUsize::MIN,
                devices: Vec::new(),
                _socket_dir_guard: RuntimeSocketDir(socket_dir.clone()),
            };
            assert_eq!(scenario.name(), "empty");
            assert!(scenario.devices().is_empty());
            scenario
                .try_for_each_device(|_| async { panic!("no guests to check") })
                .await
                .unwrap();
            assert!(scenario.device("missing").is_none());
            assert!(scenario.device_mut("missing").is_none());
            assert!(scenario.targets().is_empty());
            assert_eq!(scenario.run_dir(), Path::new("run"));
            scenario.shutdown();
        }
        assert!(!socket_dir.exists());
    }

    #[tokio::test]
    async fn spawn_rejects_invalid_configuration_before_preparing_qemu() {
        let invalid = ScenarioConfig::new("empty");
        assert!(Scenario::spawn(&invalid).await.is_err());
    }
}
