// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reserve host ports and launch the scenario.

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::env;
use std::net::TcpListener;
use std::path::PathBuf;

use mikrotik_common::debug_with_label;
use mikrotik_common::info_with_label;
use xshell::Shell;

use super::DEFAULT_USERNAME;
use super::Error;
use super::EthernetLink;
use super::MikrotikD;
use super::MikrotikDConfig;
use super::PreparedRouter;
use super::Result;
use super::RuntimeSocketDir;
use super::ScenarioConfig;
use super::SpawnedMikrotiks;
use super::StartContext;
use super::TrafficGenerationActivation;
use super::bootstrap;
use super::device_mode;
use super::owned_disks;
use super::prepare_state_dirs;
use super::run_dir;
use super::socket_dir;
use super::validate_scenario;
use super::wait_for_link_interfaces;
use super::write_scenario_report;
use crate::catalog::ChrArch as RuntimeArch;
use crate::chr::ensure_chr_image;
use crate::qemu::RuntimeTarget;
use crate::qemu::create_overlay;
use crate::qemu::ensure_tool;
use crate::qemu::qemu_system_binary;

/// Reserved host service ports for routers in one simulated network run.
pub(super) struct PortAllocations {
    /// Router-name keyed port allocations.
    pub(super) ports: BTreeMap<String, ApiPortAllocation>,
}

impl PortAllocations {
    /// Release the temporary reservation and return the selected host port.
    pub(super) fn release(&mut self, router_name: &str) -> Result<u16> {
        let allocation = self
            .ports
            .get_mut(router_name)
            .ok_or_else(|| Error::Config(format!("missing host port allocation for `{router_name}`")))?;
        let port = allocation.port;
        drop(allocation.reservation.take());
        Ok(port)
    }
}

/// One reserved host service port.
pub(super) struct ApiPortAllocation {
    /// Host TCP port selected for QEMU API forwarding.
    pub(super) port: u16,
    /// Temporary listener that reserves the selected port until QEMU starts.
    pub(super) reservation: Option<TcpListener>,
}

/// Spawn a set of devices from config and wait for API readiness.
pub(crate) async fn spawn_mikrotikds(
    name: &str,
    allow_software_emulation: bool,
    routers_config: &[MikrotikDConfig],
    links: &[EthernetLink],
) -> Result<SpawnedMikrotiks> {
    let config = ScenarioConfig {
        name: name.to_owned(),
        allow_software_emulation,
        devices: routers_config.to_vec(),
        links: links.to_vec(),
    };
    validate_scenario(&config)?;

    let sh = Shell::new()?;
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    prepare_state_dirs(&root)?;
    ensure_tool(&sh, "qemu-img")?;

    let host_arch = RuntimeArch::host()?;
    let run_dir = run_dir(&root, &config.name)?;
    let socket_dir = socket_dir()?;
    let socket_dir_guard = RuntimeSocketDir(socket_dir.clone());
    let mut api_ports = allocate_host_ports(&config, "API")?;
    let mut http_ports = allocate_host_ports(&config, "HTTP")?;
    let mut prepared = Vec::new();

    for (index, router) in config.devices.iter().enumerate() {
        let api_port = api_ports.release(&router.name)?;
        let http_port = http_ports.release(&router.name)?;
        let version = router.version;
        let target = RuntimeTarget::detect(&sh, host_arch, version, config.allow_software_emulation)?;
        let qemu_system = qemu_system_binary(&sh, target.guest_arch)?;
        let base_image = ensure_chr_image(&root, version.as_str(), target.guest_arch, None)?;
        let overlay = run_dir.join(format!("{}.qcow2", router.name));
        debug_with_label!(router.name, "Creating overlay at {}", overlay.display());
        create_overlay(&sh, &base_image, &overlay)?;
        let owned_disks = owned_disks::prepare(&run_dir, &router.name, &router.owned_disks, &sh)?;
        prepared.push(PreparedRouter {
            index,
            config: router.clone(),
            api_port,
            http_port,
            target,
            qemu_system,
            overlay,
            owned_disks,
        });
    }
    write_scenario_report(&run_dir, &config, &prepared)?;

    let mut devices = Vec::new();
    let mut activated = BTreeSet::new();
    for router in &prepared {
        let start_context = StartContext {
            qemu_system: &router.qemu_system,
            target: router.target,
            run_dir: &run_dir,
            socket_dir: &socket_dir,
            links: &config.links,
            sh: &sh,
        };
        if !config.links.is_empty() && router.config.traffic_generation == TrafficGenerationActivation::Enable {
            // Confirm device mode before creating link sockets or changing any
            // guest's topology. The same prepared overlay is then booted normally.
            let isolated_context = StartContext {
                links: &[],
                ..start_context
            };
            let mut guest = MikrotikD::start(router, &isolated_context)?;
            MikrotikD::wait_for_client(guest.name(), guest.api_socket().port()).await?;
            if Box::pin(device_mode::activate_traffic_generation(&mut guest)).await? {
                activated.insert(router.config.name.clone());
            }
            guest.shutdown();
        }
        let mut device = MikrotikD::start(router, &start_context)?;
        device.traffic_generation_update_applied = activated.contains(device.name());
        devices.push(device);
    }

    let mut clients = BTreeMap::new();
    for router in &mut devices {
        let mut client = MikrotikD::wait_for_client(router.name(), router.api_socket().port()).await?;
        if config.links.is_empty() && router.config.traffic_generation == TrafficGenerationActivation::Enable {
            router.traffic_generation_update_applied =
                Box::pin(device_mode::activate_traffic_generation(router)).await?;
            client = router.client().await?;
        }
        clients.insert(router.name().to_owned(), client);
    }
    if !config.links.is_empty() {
        wait_for_link_interfaces(&config.links, &clients).await?;
    }
    let mut response_audits = bootstrap(&config.devices, &clients).await?;
    for device in &mut devices {
        device.bootstrap_response_audits = response_audits.remove(device.name()).unwrap_or_default();
    }
    Ok(SpawnedMikrotiks {
        run_dir,
        devices,
        socket_dir_guard,
    })
}

/// Allocate and reserve one host service port per router.
pub(super) fn allocate_host_ports(scenario: &ScenarioConfig, service: &str) -> Result<PortAllocations> {
    let mut ports = BTreeMap::new();

    for router in &scenario.devices {
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .map_err(|error| Error::Tool(format!("reserve dynamic {service} port for {}: {error}", router.name)))?;
        let port = listener
            .local_addr()
            .map_err(|error| Error::Tool(format!("read reserved {service} port for {}: {error}", router.name)))?
            .port();
        info_with_label!(router.name, "{service} localhost:{port} username={}", DEFAULT_USERNAME);
        ports.insert(
            router.name.clone(),
            ApiPortAllocation {
                port,
                reservation: Some(listener),
            },
        );
    }

    Ok(PortAllocations { ports })
}
