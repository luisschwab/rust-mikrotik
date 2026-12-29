// SPDX-License-Identifier: MIT OR Apache-2.0

//! TOML scenario manifest loading.

use core::num::NonZeroUsize;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde::Deserialize;

use crate::Error;
use crate::EthernetInterface;
use crate::EthernetLink;
use crate::MikrotikDConfig;
use crate::OwnedDiskBus;
use crate::OwnedDiskSize;
use crate::ResponseExpectation;
use crate::Result;
use crate::RouterAttributeSource;
use crate::RouterCommand;
use crate::RouterOsVersion;
use crate::RouterStreamSample;
use crate::RouterTarget;
use crate::ScenarioConfig;
use crate::TrafficGenerationActivation;

/// Load a scenario config from a TOML scenario manifest.
pub(crate) fn read_scenario_conf(path: &Path) -> Result<ScenarioConfig> {
    let contents = fs::read_to_string(path).map_err(|source| Error::io("read scenario manifest", path, source))?;
    match parse_scenario_conf(&contents) {
        Err(Error::Config(message)) => Err(Error::Config(format!(
            "scenario manifest {}: {message}",
            path.display()
        ))),
        result => result,
    }
}

/// Parse a scenario config from a TOML scenario manifest.
pub(crate) fn parse_scenario_conf(contents: &str) -> Result<ScenarioConfig> {
    let manifest = toml::from_str::<ScenarioManifest>(contents)
        .map_err(|error| Error::Config(format!("invalid scenario TOML: {}", error.message())))?;
    manifest.try_into_scenario_conf()
}

/// TOML shape for one QEMU runner scenario.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ScenarioManifest {
    /// Human-readable scenario name.
    name: String,
    /// Allow software QEMU emulation when hardware acceleration is unavailable.
    #[serde(default = "default_allow_software_emulation")]
    allow_software_emulation: bool,
    /// Override the sequential default only for independent bootstrap sequences.
    max_parallel_boots: Option<NonZeroUsize>,
    /// Reusable command lists, expanded in each device's declared profile order.
    #[serde(default)]
    bootstrap_profiles: BTreeMap<String, Vec<CommandManifest>>,
    /// Device manifests.
    #[serde(default, alias = "routers")]
    devices: Vec<DeviceManifest>,
    /// Link manifests.
    #[serde(default)]
    links: Vec<LinkManifest>,
}

impl ScenarioManifest {
    /// Convert the TOML shape into runner config.
    fn try_into_scenario_conf(self) -> Result<ScenarioConfig> {
        let devices = self
            .devices
            .into_iter()
            .map(|device| device.try_into_mikrotikd_conf(&self.bootstrap_profiles))
            .collect::<Result<Vec<_>>>()?;

        let mut scenario = ScenarioConfig::new(self.name).with_software_emulation(self.allow_software_emulation);
        if let Some(limit) = self.max_parallel_boots {
            scenario = scenario.with_max_parallel_boots(limit);
        }
        for device in &devices {
            scenario = scenario.with_device(device);
        }
        for link in self.links {
            scenario = scenario.with_ethernet_link(link.try_into_ethernet_link(&devices)?);
        }

        Ok(scenario)
    }
}

/// TOML shape for one `MikroTik` device.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceManifest {
    /// Stable device name.
    name: String,
    /// `RouterOS` version used for the CHR image.
    #[serde(default)]
    version: RouterOsVersion,
    /// Memory in MiB.
    #[serde(default = "default_memory_mib")]
    memory_mib: u16,
    /// CPU count.
    #[serde(default = "default_cpus")]
    cpus: u8,
    /// Extra virtual ports isolated from the host and other guests.
    #[serde(default = "default_isolated_ethernet_ports")]
    isolated_ethernet_ports: u8,
    /// Capacities of new blank guest media; existing host paths are never accepted.
    #[serde(default = "default_owned_disks")]
    owned_disks_mib: Vec<OwnedDiskSize>,
    /// Emulated controller for factory-created media.
    #[serde(default = "default_owned_disk_bus")]
    owned_disk_bus: OwnedDiskBus,
    /// Confirm traffic-generation device-mode permission on the owned overlay.
    #[serde(default)]
    activate_traffic_generation: bool,
    /// Named bootstrap profiles to apply before device-specific commands.
    #[serde(default)]
    profiles: Vec<String>,
    /// Bootstrap commands.
    #[serde(default)]
    bootstrap: Vec<CommandManifest>,
}

impl DeviceManifest {
    /// Convert the TOML shape into a device config.
    fn try_into_mikrotikd_conf(self, profiles: &BTreeMap<String, Vec<CommandManifest>>) -> Result<MikrotikDConfig> {
        let mut commands = Vec::new();
        for name in &self.profiles {
            let profile = profiles.get(name).ok_or_else(|| {
                Error::Config(format!(
                    "router `{}` references unknown bootstrap profile `{name}`",
                    self.name
                ))
            })?;
            for command in profile {
                commands.push(command.parse().map_err(|error| {
                    Error::Config(format!("router `{}` bootstrap profile `{name}`: {error}", self.name))
                })?);
            }
        }
        let mut config = MikrotikDConfig::new(self.name)
            .with_version(self.version)
            .with_memory_mib(self.memory_mib)
            .with_cpus(self.cpus)
            .with_isolated_ethernet_ports(self.isolated_ethernet_ports)
            .with_owned_disks(self.owned_disks_mib)
            .with_owned_disk_bus(self.owned_disk_bus)
            .with_traffic_generation(if self.activate_traffic_generation {
                TrafficGenerationActivation::Enable
            } else {
                TrafficGenerationActivation::Preserve
            });
        let bootstrap = self
            .bootstrap
            .iter()
            .map(CommandManifest::parse)
            .collect::<Result<Vec<_>>>()?;
        for command in commands.into_iter().chain(bootstrap) {
            config = config.with_bootstrap(command);
        }
        Ok(config)
    }
}

/// Bootstrap shorthand or a command with a required response assertion.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum CommandManifest {
    /// Existing command-string shorthand.
    Command(String),
    /// Command plus explicit postcondition.
    Structured(Box<StructuredCommand>),
}

/// A command and its response expectation in the scenario manifest.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StructuredCommand {
    /// API path and attributes, using the same syntax as command strings.
    command: String,
    /// Assertion applied to reply rows before the next command runs.
    #[serde(default)]
    expect: Option<ResponseExpectation>,
    /// Optional caller-bounded progress collection.
    #[serde(default)]
    sample: Option<RouterStreamSample>,
    /// Explicit attributes support values containing spaces without shell quoting.
    #[serde(default)]
    attributes: BTreeMap<String, String>,
    /// Optional row selector supplying an item ID for a mutation.
    #[serde(default)]
    target: Option<RouterTarget>,
    /// Runtime fields copied directly into command attributes.
    #[serde(default)]
    attribute_sources: Vec<RouterAttributeSource>,
}

impl CommandManifest {
    /// Parse and validate either supported bootstrap representation.
    fn parse(&self) -> Result<RouterCommand> {
        match self {
            Self::Command(command) => parse_router_command(command),
            Self::Structured(step) => {
                let mut command = parse_router_command(&step.command)?;
                for (key, value) in &step.attributes {
                    if key.is_empty() || command.attributes.iter().any(|attribute| &attribute.key == key) {
                        return Err(Error::Config(format!(
                            "{}: empty or duplicate structured attribute",
                            command.command
                        )));
                    }
                    command = command.with_attribute(key, value);
                }
                if let Some(target) = &step.target {
                    target.validate(&command.command)?;
                    command = command.with_target(target.clone());
                }
                for source in &step.attribute_sources {
                    command = command.with_attribute_source(source.clone());
                }
                command.validate_attribute_sources()?;
                if let Some(expectation) = &step.expect {
                    expectation.validate(&command.command)?;
                    command = command.with_expectation(expectation.clone());
                }
                if let Some(sample) = step.sample {
                    sample.validate(&command.command)?;
                    command = command.with_sample(sample);
                }
                Ok(command)
            }
        }
    }
}

/// TOML shape for one point-to-point Ethernet link.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LinkManifest {
    /// First endpoint as `device:interface`.
    a: String,
    /// Second endpoint as `device:interface`.
    b: String,
}

impl LinkManifest {
    /// Convert the TOML shape into a typed Ethernet link.
    fn try_into_ethernet_link(self, devices: &[MikrotikDConfig]) -> Result<EthernetLink> {
        let a = parse_endpoint(&self.a)?;
        let b = parse_endpoint(&self.b)?;
        let a_device = find_device(devices, a.device)?;
        let b_device = find_device(devices, b.device)?;
        Ok(EthernetLink::new(a_device, a.interface, b_device, b.interface))
    }
}

/// One parsed link endpoint.
#[derive(Debug, Clone, Copy)]
struct Endpoint<'a> {
    /// Device name.
    device: &'a str,
    /// Ethernet interface.
    interface: EthernetInterface,
}

/// Default device memory in MiB.
const fn default_memory_mib() -> u16 {
    crate::DEFAULT_MEMORY_MIB
}

/// Preserve existing scenario NIC allocation unless extra owned ports are requested.
const fn default_isolated_ethernet_ports() -> u8 {
    crate::DEFAULT_ISOLATED_ETHERNET_PORTS
}

/// Ordinary scenarios retain only the CHR boot overlay.
fn default_owned_disks() -> Vec<OwnedDiskSize> {
    crate::DEFAULT_OWNED_DISKS.to_vec()
}

/// Preserve the established layout for manifests that omit the controller.
const fn default_owned_disk_bus() -> OwnedDiskBus {
    crate::DEFAULT_OWNED_DISK_BUS
}

/// Default device CPU count.
const fn default_cpus() -> u8 {
    crate::DEFAULT_CPUS
}

/// Default software-emulation policy.
const fn default_allow_software_emulation() -> bool {
    crate::DEFAULT_ALLOW_SOFTWARE_EMULATION
}

/// Parse a `device:interface` endpoint string.
fn parse_endpoint(value: &str) -> Result<Endpoint<'_>> {
    let (device, interface) = value
        .split_once(':')
        .ok_or_else(|| Error::Config(format!("endpoint `{value}` must use device:interface")))?;
    Ok(Endpoint {
        device,
        interface: interface.parse()?,
    })
}

/// Find a named device config.
fn find_device<'a>(devices: &'a [MikrotikDConfig], name: &str) -> Result<&'a MikrotikDConfig> {
    devices
        .iter()
        .find(|device| device.name == name)
        .ok_or_else(|| Error::Config(format!("unknown device `{name}`")))
}

/// Parse a bootstrap command string into command path and attributes.
fn parse_router_command(value: &str) -> Result<RouterCommand> {
    let mut parts = value.split_whitespace();
    let command = parts
        .next()
        .ok_or_else(|| Error::Config("bootstrap command must not be empty".to_owned()))?;
    if !command.starts_with('/') {
        return Err(Error::Config(format!(
            "bootstrap command `{command}` must start with `/`"
        )));
    }

    let mut parsed = RouterCommand::new(command);
    for part in parts {
        let (key, value) = part
            .split_once('=')
            .map_or((part, None), |(key, value)| (key, Some(value)));
        if key.is_empty() {
            return Err(Error::Config(format!(
                "bootstrap command `{command}` has an empty attribute key"
            )));
        }
        parsed = match value {
            Some(value) => parsed.with_attribute(key, value),
            None => parsed.with_flag(key),
        };
    }

    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use std::process;

    use super::*;

    #[test]
    fn boot_limit_defaults_to_one_and_rejects_zero() {
        let manifest = "name = 'parallel'";
        assert_eq!(ScenarioConfig::parse(manifest).unwrap().max_parallel_boots.get(), 1);
        assert!(ScenarioConfig::parse(&format!("{manifest}\nmax_parallel_boots = 0")).is_err());
        let configured = ScenarioConfig::parse(&format!("{manifest}\nmax_parallel_boots = 3")).unwrap();
        assert_eq!(configured.max_parallel_boots.get(), 3);
    }

    #[test]
    fn parses_scenario_manifest_into_scenario_conf() {
        let scenario = parse_scenario_conf(include_str!("../scenarios/two-router.toml")).unwrap();

        assert_eq!(scenario.name, "two-router");
        assert!(scenario.allow_software_emulation);
        assert_eq!(scenario.devices.len(), 2);
        assert_eq!(scenario.devices[0].name, "R01");
        assert_eq!(scenario.devices[0].bootstrap[1].command, "/ip/address/add");
        assert_eq!(scenario.devices[0].bootstrap[1].attributes[1].key, "interface");
        assert_eq!(
            scenario.devices[0].bootstrap[1].attributes[1].value.as_deref(),
            Some("ether2")
        );
        assert_eq!(scenario.links.len(), 1);
    }

    #[test]
    fn manifest_preserves_requested_isolated_port_count() {
        let scenario =
            parse_scenario_conf("name = 'owned'\n[[routers]]\nname = 'owned'\nisolated_ethernet_ports = 2\n").unwrap();
        assert_eq!(scenario.devices[0].isolated_ethernet_ports, 2);
    }

    #[test]
    fn manifest_accepts_only_bounded_owned_disk_capacities() {
        let manifest = "name = 'owned'\n[[routers]]\nname = 'owned'\nowned_disks_mib = [64, 1024]\n";
        let scenario = parse_scenario_conf(manifest).unwrap();
        assert_eq!(
            scenario.devices[0]
                .owned_disks
                .iter()
                .map(|size| size.size_mib())
                .collect::<Vec<_>>(),
            [64, 1024]
        );
        for invalid in ["0", "63", "1025"] {
            assert!(parse_scenario_conf(&manifest.replace("64, 1024", invalid)).is_err());
        }
        let scenario = parse_scenario_conf(&manifest.replace("owned_disks_mib = [64, 1024]", "")).unwrap();
        assert!(scenario.devices[0].owned_disks.is_empty());
    }

    #[test]
    fn manifest_selects_only_known_owned_media_controllers() {
        let manifest = "name = 'owned'\n[[routers]]\nname = 'owned'\nowned_disks_mib = [64, 96]\n";
        assert_eq!(
            parse_scenario_conf(manifest).unwrap().devices[0].owned_disk_bus,
            OwnedDiskBus::Sata
        );
        let nvme = format!("{manifest}owned_disk_bus = 'nvme'\n");
        assert_eq!(
            parse_scenario_conf(&nvme).unwrap().devices[0].owned_disk_bus,
            OwnedDiskBus::Nvme
        );
        assert!(parse_scenario_conf(&nvme.replace("'nvme'", "'unknown'")).is_err());
    }

    #[test]
    fn manifest_uses_code_configuration_defaults() {
        let scenario = parse_scenario_conf(
            r#"
name = "defaults"

[[devices]]
name = "R01"
"#,
        )
        .expect("minimal scenario should parse");

        assert!(scenario.allow_software_emulation);
        assert_eq!(scenario.devices[0].version, crate::DEFAULT_ROUTEROS_VERSION);
        assert_eq!(scenario.devices[0].memory_mib, crate::DEFAULT_MEMORY_MIB);
        assert_eq!(scenario.devices[0].cpus, crate::DEFAULT_CPUS);
        assert_eq!(
            scenario.devices[0].isolated_ethernet_ports,
            crate::DEFAULT_ISOLATED_ETHERNET_PORTS
        );
        assert_eq!(
            scenario.devices[0].traffic_generation,
            TrafficGenerationActivation::Preserve
        );
        let enabled =
            parse_scenario_conf("name = 'activation'\n[[routers]]\nname = 'owned'\nactivate_traffic_generation = true")
                .unwrap();
        assert_eq!(
            enabled.devices[0].traffic_generation,
            TrafficGenerationActivation::Enable
        );
    }

    #[test]
    fn profiles_expand_in_declared_order_before_router_commands() {
        let scenario = parse_scenario_conf(
            r#"
name = "profiles"
[bootstrap_profiles]
base = ["/interface/bridge/add name=audit"]
address = ["/ip/address/add address=192.0.2.1/24 interface=audit"]
[[routers]]
name = "R01"
profiles = ["base", "address"]
bootstrap = ["/system/identity/set name=R01"]
[[routers]]
name = "R02"
profiles = ["base"]
"#,
        )
        .unwrap();
        let commands = &scenario.devices[0].bootstrap;
        assert_eq!(commands.len(), 3);
        assert_eq!(commands[0].command, "/interface/bridge/add");
        assert_eq!(commands[1].command, "/ip/address/add");
        assert_eq!(commands[2].command, "/system/identity/set");
        assert_eq!(scenario.devices[1].bootstrap.len(), 1);
        assert_eq!(scenario.devices[1].bootstrap[0], commands[0]);
    }

    #[test]
    fn profile_errors_identify_the_router_and_profile() {
        for definition in ["", "[bootstrap_profiles]\nmissing = [\"invalid\"]\n"] {
            let error = parse_scenario_conf(&format!(
                "name = \"profiles\"\n{definition}[[routers]]\nname = \"R01\"\nprofiles = [\"missing\"]\n"
            ))
            .unwrap_err()
            .to_string();
            assert!(error.contains("R01"));
            assert!(error.contains("missing"));
        }
    }

    #[test]
    fn checked_profile_commands_preserve_expectations_and_reject_invalid_assertions() {
        let manifest = r#"
name = "checked"
[bootstrap_profiles]
checks = [
  "/interface/bridge/add name=fixture",
  { command = "/interface/bridge/print", expect = { select = { name = "fixture" }, count = 1, fields = [".id"], values = { disabled = "false" } } },
]
[[routers]]
name = "R01"
profiles = ["checks"]
"#;
        let scenario = parse_scenario_conf(manifest).unwrap();
        assert!(scenario.devices[0].bootstrap[0].expectation.is_none());
        let expectation = scenario.devices[0].bootstrap[1].expectation.as_ref().unwrap();
        assert_eq!(expectation.count, 1);
        assert_eq!(expectation.select["name"], "fixture");
        assert_eq!(expectation.values["disabled"], "false");
        assert!(parse_scenario_conf(&manifest.replace("count = 1", "count = 0")).is_err());
        assert!(parse_scenario_conf(&manifest.replace("count = 1", "unknown = 1")).is_err());
    }

    #[test]
    fn structured_attributes_preserve_spaces_and_reject_duplicates() {
        let manifest = r#"
name = "script"
[[routers]]
name = "R01"
bootstrap = [{ command = "/system/script/add name=fixture", attributes = { source = ":delay 100ms" } }]
"#;
        let scenario = parse_scenario_conf(manifest).unwrap();
        let command = &scenario.devices[0].bootstrap[0];
        assert_eq!(command.attributes[1].value.as_deref(), Some(":delay 100ms"));
        assert!(command.expectation.is_none());
        assert!(parse_scenario_conf(&manifest.replace("source =", "name =")).is_err());
    }

    #[test]
    fn rejects_unknown_routeros_versions() {
        let error = parse_scenario_conf(
            r#"
name = "bad"

[[routers]]
name = "R01"
version = "1.2.3"
"#,
        )
        .unwrap_err();

        assert!(error.to_string().contains("unknown RouterOS version"));
    }

    #[test]
    fn reads_manifests_and_adds_the_source_path_to_configuration_errors() {
        let path = std::env::temp_dir().join(format!("mikrotik-qemu-manifest-{}.toml", process::id()));
        fs::write(&path, "name = \"read-test\"\n[[devices]]\nname = \"R01\"\n").unwrap();
        assert_eq!(read_scenario_conf(&path).unwrap().name, "read-test");

        fs::write(&path, "name = \"bad\"\nunknown = true\n").unwrap();
        let error = read_scenario_conf(&path).unwrap_err();
        assert!(error.to_string().contains(&path.display().to_string()));
        fs::remove_file(&path).unwrap();

        let error = read_scenario_conf(&path).unwrap_err();
        assert!(error.to_string().contains("read scenario manifest"));
    }

    #[test]
    fn endpoint_and_bootstrap_parsers_reject_malformed_input() {
        let devices = [MikrotikDConfig::new("R01")];
        assert!(parse_endpoint("R01").is_err());
        assert!(parse_endpoint("R01:not-an-interface").is_err());
        assert!(find_device(&devices, "missing").is_err());
        assert!(parse_router_command("").is_err());
        assert!(parse_router_command("system/identity/print").is_err());
        assert!(parse_router_command("/system/identity/set =value").is_err());

        let command = parse_router_command("/system/identity/set disabled name=router").unwrap();
        assert_eq!(command.command, "/system/identity/set");
        assert_eq!(command.attributes[0].key, "disabled");
        assert_eq!(command.attributes[0].value, None);
        assert_eq!(command.attributes[1].value.as_deref(), Some("router"));
    }

    #[test]
    fn manifests_reject_unknown_devices_and_invalid_endpoints() {
        for manifest in [
            "name = \"bad\"\n[[devices]]\nname = \"R01\"\n[[links]]\na = \"missing:ether1\"\nb = \"R01:ether1\"\n",
            "name = \"bad\"\n[[devices]]\nname = \"R01\"\n[[links]]\na = \"R01\"\nb = \"R01:ether1\"\n",
            "name = \"bad\"\n[[devices]]\nname = \"R01\"\nbootstrap = [\"invalid\"]\n",
        ] {
            assert!(parse_scenario_conf(manifest).is_err());
        }
    }
    #[test]
    fn runtime_attribute_sources_parse_without_embedding_generated_credentials() {
        let input = r#"
name = "runtime-source"
[[routers]]
name = "fixture"
bootstrap = [{ command = "/certificate/add-scep template=audit-otp-client", attribute_sources = [{ argument = "challenge-password", command = "/certificate/scep-server/otp/print", select = { used = "false" }, field = "password" }] }]
"#;
        let config = parse_scenario_conf(input).unwrap();
        let command = &config.devices[0].bootstrap[0];
        assert_eq!(command.attribute_sources.len(), 1);
        assert_eq!(command.attribute_sources[0].argument, "challenge-password");
        assert!(
            !command
                .attributes
                .iter()
                .any(|attribute| attribute.key == "challenge-password")
        );
        let duplicate = input.replace(
            "template=audit-otp-client",
            "template=audit-otp-client challenge-password=fixed",
        );
        assert!(parse_scenario_conf(&duplicate).is_err());
    }
}
