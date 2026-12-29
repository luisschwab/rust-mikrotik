// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reserve host ports and launch the scenario.

use core::future::poll_fn;
use core::num::NonZeroUsize;
use core::task::Poll;
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::env;
use std::net::TcpListener;
use std::path::Path;
use std::path::PathBuf;

use mikrotik_client::Client;
use mikrotik_common::debug_with_label;
use mikrotik_common::info_with_label;
use tokio::task::spawn_blocking;
use xshell::Shell;

use super::DEFAULT_USERNAME;
use super::Error;
use super::EthernetLink;
use super::MikrotikD;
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

/// Poll a rolling window locally so cancellation drops every guest before the socket directory.
/// Preserve input order even when later jobs finish first.
pub(super) async fn bounded<T>(
    jobs: impl Iterator<Item = impl Future<Output = Result<T>>>,
    limit: NonZeroUsize,
) -> Result<Vec<T>> {
    let mut pending = jobs.enumerate();
    let mut active = Vec::new();
    let mut complete = Vec::new();
    loop {
        while active.len() < limit.get() {
            let Some((index, job)) = pending.next() else { break };
            active.push((index, Box::pin(job)));
        }
        if active.is_empty() {
            break;
        }
        let (slot, result) = poll_fn(|cx| {
            for (slot, (_, job)) in active.iter_mut().enumerate() {
                if let Poll::Ready(result) = job.as_mut().poll(cx) {
                    return Poll::Ready((slot, result));
                }
            }
            Poll::Pending
        })
        .await;
        let (index, _) = active.swap_remove(slot);
        complete.push((index, result?));
    }
    complete.sort_unstable_by_key(|(index, _)| *index);
    Ok(complete.into_iter().map(|(_, item)| item).collect())
}

/// Spawn a set of devices from config and wait for API readiness.
pub(crate) async fn spawn_mikrotikds(config: &ScenarioConfig) -> Result<SpawnedMikrotiks> {
    validate_scenario(config)?;
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    prepare_state_dirs(&root)?;
    ensure_tool(&Shell::new()?, "qemu-img")?;
    let run_dir = run_dir(&root, &config.name)?;
    let socket_dir_guard = RuntimeSocketDir(socket_dir()?);
    let mut api_ports = allocate_host_ports(config, "API")?;
    let mut http_ports = allocate_host_ports(config, "HTTP")?;
    let prepared = prepare(config, &root, &run_dir, &api_ports, &http_ports).await?;
    write_scenario_report(&run_dir, config, &prepared)?;

    let start = |router: &PreparedRouter, links: &[EthernetLink]| {
        api_ports.release(&router.config.name)?;
        http_ports.release(&router.config.name)?;
        MikrotikD::start(
            router,
            &StartContext {
                qemu_system: &router.qemu_system,
                target: router.target,
                run_dir: &run_dir,
                socket_dir: &socket_dir_guard.0,
                links,
                sh: &Shell::new()?,
            },
        )
    };
    let (mut devices, clients) = boot(config, &prepared, start).await?;
    if !config.links.is_empty() {
        wait_for_link_interfaces(&config.links, &clients).await?;
    }
    let mut response_audits = bootstrap(&config.devices, &clients, config.max_parallel_boots).await?;
    for device in &mut devices {
        device.bootstrap_response_audits = response_audits.remove(device.name()).unwrap_or_default();
    }
    Ok(SpawnedMikrotiks {
        run_dir,
        devices,
        socket_dir_guard,
    })
}

/// Prepare each cache entry once, even if several routers share a release.
async fn prepare(
    config: &ScenarioConfig,
    root: &Path,
    run_dir: &Path,
    api: &PortAllocations,
    http: &PortAllocations,
) -> Result<Vec<PreparedRouter>> {
    let host = RuntimeArch::host()?;
    let allow = config.allow_software_emulation;
    let versions = config.devices.iter().map(|r| r.version).collect::<BTreeSet<_>>();
    let images = bounded(
        versions.into_iter().map(|version| async move {
            let root = root.to_owned();
            spawn_blocking(move || {
                let sh = Shell::new()?;
                let target = RuntimeTarget::detect(&sh, host, version, allow)?;
                let binary = qemu_system_binary(&sh, target.guest_arch)?;
                let image = ensure_chr_image(&root, version.as_str(), target.guest_arch, None)?;
                Ok((version, (target, binary, image)))
            })
            .await
            .map_err(|e| Error::Tool(format!("prepare CHR image: {e}")))?
        }),
        config.max_parallel_boots,
    )
    .await?
    .into_iter()
    .collect::<BTreeMap<_, _>>();

    bounded(
        config.devices.iter().enumerate().map(|(index, router)| {
            let (target, qemu_system, image) = images[&router.version].clone();
            let api_port = api.ports[&router.name].port;
            let http_port = http.ports[&router.name].port;
            let config = router.clone();
            let dir = run_dir.to_owned();
            async move {
                spawn_blocking(move || {
                    let sh = Shell::new()?;
                    let overlay = dir.join(format!("{}.qcow2", config.name));
                    debug_with_label!(config.name, "Creating overlay at {}", overlay.display());
                    create_overlay(&sh, &image, &overlay)?;
                    let owned_disks = owned_disks::prepare(&dir, &config.name, &config.owned_disks, &sh)?;
                    Ok(PreparedRouter {
                        index,
                        config,
                        api_port,
                        http_port,
                        target,
                        qemu_system,
                        overlay,
                        owned_disks,
                    })
                })
                .await
                .map_err(|e| Error::Tool(format!("prepare router disks: {e}")))?
            }
        }),
        config.max_parallel_boots,
    )
    .await
}

/// Finish isolated power cycles before creating any link sockets. Each normal boot
/// holds its slot through API login, including any unlinked device-mode update.
async fn boot(
    config: &ScenarioConfig,
    prepared: &[PreparedRouter],
    mut start: impl FnMut(&PreparedRouter, &[EthernetLink]) -> Result<MikrotikD>,
) -> Result<(Vec<MikrotikD>, BTreeMap<String, Client>)> {
    let linked = !config.links.is_empty();
    let needs_activation =
        |router: &PreparedRouter| router.config.traffic_generation == TrafficGenerationActivation::Enable;
    let isolated = prepared.iter().filter(|r| linked && needs_activation(r)).map(|router| {
        let guest = start(router, &[]);
        async move {
            let mut guest = guest?;
            MikrotikD::wait_for_client(guest.name(), guest.api_socket().port()).await?;
            let applied = Box::pin(device_mode::activate_traffic_generation(&mut guest)).await?;
            guest.shutdown();
            Ok((router.index, applied))
        }
    });
    let activated = bounded(isolated, config.max_parallel_boots)
        .await?
        .into_iter()
        .collect::<BTreeMap<_, _>>();
    let launches = prepared.iter().map(|router| {
        let guest = start(router, &config.links);
        let applied = activated.get(&router.index).copied().unwrap_or_default();
        async move {
            let mut device = guest?;
            let mut client = MikrotikD::wait_for_client(device.name(), device.api_socket().port()).await?;
            device.traffic_generation_update_applied = applied;
            if !linked && needs_activation(router) {
                device.traffic_generation_update_applied =
                    Box::pin(device_mode::activate_traffic_generation(&mut device)).await?;
                client = device.client().await?;
            }
            let name = device.name().to_owned();
            Ok((device, (name, client)))
        }
    });
    Ok(bounded(launches, config.max_parallel_boots).await?.into_iter().unzip())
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

#[cfg(test)]
mod tests {
    use core::cell::Cell;
    use core::future::pending;
    use core::pin::pin;
    use core::task::Context;
    use core::task::Waker;
    use std::rc::Rc;

    use tokio::sync::oneshot;
    use tokio::task::yield_now;

    use super::*;

    #[test]
    fn readiness_refills_free_slots_and_preserves_manifest_order() {
        let (tx0, rx0) = oneshot::channel();
        let (tx1, rx1) = oneshot::channel();
        let (tx2, rx2) = oneshot::channel();
        let started = Cell::new(0);
        let jobs = [rx0, rx1, rx2].into_iter().map(|ready| {
            started.set(started.get() + 1);
            async move { Ok(ready.await.unwrap()) }
        });
        let mut launch = pin!(bounded(jobs, NonZeroUsize::new(2).unwrap()));
        let mut context = Context::from_waker(Waker::noop());
        assert!(launch.as_mut().poll(&mut context).is_pending());
        assert_eq!(started.get(), 2);
        tx1.send(1).unwrap();
        assert!(launch.as_mut().poll(&mut context).is_pending());
        assert_eq!(started.get(), 3);
        tx2.send(2).unwrap();
        tx0.send(0).unwrap();
        let Poll::Ready(Ok(order)) = launch.as_mut().poll(&mut context) else {
            panic!("all guests reported ready");
        };
        assert_eq!(order, [0, 1, 2]);
    }

    #[tokio::test]
    async fn stress_checks_share_the_manifest_limit_and_visit_each_router_once() {
        let config = ScenarioConfig::parse(include_str!("../scenarios/version-stress-test.toml")).unwrap();
        let active = Cell::new(0);
        let peak = Cell::new(0);
        let checks = config.devices.iter().map(|device| async {
            active.set(active.get() + 1);
            peak.set(peak.get().max(active.get()));
            yield_now().await;
            active.set(active.get() - 1);
            Ok(device.name.as_str())
        });
        let checked = bounded(checks, config.max_parallel_boots).await.unwrap();
        assert_eq!(peak.get(), config.max_parallel_boots.get().min(config.devices.len()));
        assert_eq!(active.get(), 0);
        assert!(
            checked
                .into_iter()
                .eq(config.devices.iter().map(|device| device.name.as_str()))
        );
    }

    #[tokio::test]
    async fn startup_failure_releases_ready_and_pending_guests_without_starting_the_rest() {
        let guard = Rc::new(());
        let jobs = (0..4).map(|index| {
            let guest = Rc::clone(&guard);
            async move {
                match index {
                    0 => Ok(guest),
                    1 => pending().await,
                    2 => Err(Error::Tool("login failed".into())),
                    _ => panic!("started a guest after failure"),
                }
            }
        });
        let result = bounded(jobs, NonZeroUsize::new(2).unwrap()).await;
        assert!(matches!(result, Err(Error::Tool(message)) if message == "login failed"));
        assert_eq!(Rc::strong_count(&guard), 1);
    }
}
