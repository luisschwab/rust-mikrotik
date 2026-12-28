// SPDX-License-Identifier: MIT OR Apache-2.0

//! Scenario and device validation before allocating resources.

use std::collections::BTreeSet;

use super::Error;
use super::MAX_ISOLATED_ETHERNET_PORTS;
use super::MAX_OWNED_DISKS;
use super::MikrotikD;
use super::MikrotikDConfig;
use super::Result;
use super::ScenarioConfig;
use super::TrafficGenerationActivation;
use super::owned_disks;
use super::scenario;

/// Validate scenario config before touching runtime state.
pub(super) fn validate_scenario(config: &ScenarioConfig) -> Result<()> {
    validate_runtime_name("scenario", &config.name)?;
    if config.devices.is_empty() {
        return Err(Error::Config("scenario must contain at least one device".to_owned()));
    }

    let mut names = BTreeSet::new();
    for router in &config.devices {
        validate_router(router)?;
        if !names.insert(router.name.clone()) {
            return Err(Error::Config(format!("duplicate router `{}`", router.name)));
        }
    }
    if !config.links.is_empty() && config.devices.iter().any(|router| router.isolated_ethernet_ports > 0) {
        return Err(Error::Config(
            "isolated Ethernet ports require a scenario without links to preserve NIC ordering".into(),
        ));
    }
    for link in &config.links {
        validate_link_endpoint(&link.a)?;
        validate_link_endpoint(&link.b)?;
        for endpoint in [&link.a, &link.b] {
            if config.devices.iter().any(|router| {
                router.name == endpoint.router
                    && owned_disks::overlaps_link_interface(
                        router.owned_disks.len(),
                        endpoint.interface.index(),
                        router.owned_disk_bus,
                    )
            }) {
                return Err(Error::Config(format!(
                    "router `{}` interface {} overlaps an owned disk PCI slot",
                    endpoint.router, endpoint.interface
                )));
            }
        }
        if !names.contains(&link.a.router) {
            return Err(Error::Config(format!(
                "link references unknown router `{}`",
                link.a.router
            )));
        }
        if !names.contains(&link.b.router) {
            return Err(Error::Config(format!(
                "link references unknown router `{}`",
                link.b.router
            )));
        }
        if link.a.router == link.b.router {
            return Err(Error::Config(format!(
                "link cannot connect router `{}` to itself",
                link.a.router
            )));
        }
    }
    Ok(())
}

/// Validate one router config.
pub(super) fn validate_router(router: &MikrotikDConfig) -> Result<()> {
    validate_runtime_name("router", &router.name)?;
    if router.traffic_generation == TrafficGenerationActivation::Enable && router.version.as_str().starts_with("6.") {
        return Err(Error::Config(format!(
            "router `{}` cannot activate traffic-generation device mode on RouterOS v6",
            router.name
        )));
    }
    if router.memory_mib == 0 {
        return Err(Error::Config(format!(
            "router `{}` memory_mib cannot be zero",
            router.name
        )));
    }
    if router.cpus == 0 {
        return Err(Error::Config(format!("router `{}` cpus cannot be zero", router.name)));
    }
    if router.owned_disks.len() > MAX_OWNED_DISKS {
        return Err(Error::Config(format!(
            "router `{}` exceeds the {MAX_OWNED_DISKS} owned disk bound",
            router.name
        )));
    }
    if router.isolated_ethernet_ports > MAX_ISOLATED_ETHERNET_PORTS {
        return Err(Error::Config(format!(
            "router `{}` exceeds the {MAX_ISOLATED_ETHERNET_PORTS} isolated Ethernet port bound",
            router.name
        )));
    }
    for command in &router.bootstrap {
        if let Some(expectation) = &command.expectation {
            expectation.validate(&command.command)?;
        }
        if let Some(target) = &command.target {
            target.validate(&command.command)?;
        }
        command.validate_attribute_sources()?;
        if let Some(sample) = command.sample {
            sample.validate(&command.command)?;
        }
        if command.command.trim().is_empty() {
            return Err(Error::Config(format!(
                "router `{}` contains an empty bootstrap command",
                router.name
            )));
        }
    }
    Ok(())
}

/// Validate a name that is used in artifact paths and QEMU identifiers.
pub(super) fn validate_runtime_name(kind: &str, name: &str) -> Result<()> {
    if name.is_empty() {
        return Err(Error::Config(format!("{kind} name cannot be empty")));
    }
    if matches!(name, "." | "..")
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(Error::Config(format!(
            "{kind} name `{name}` may only contain ASCII letters, numbers, dots, dashes, and underscores"
        )));
    }
    Ok(())
}

/// Validate one link endpoint.
pub(super) fn validate_link_endpoint(endpoint: &scenario::EthernetEndpoint) -> Result<()> {
    if endpoint.router.trim().is_empty() {
        return Err(Error::Config("link endpoint router cannot be empty".to_owned()));
    }
    MikrotikD::link_interface_index(endpoint);
    Ok(())
}
