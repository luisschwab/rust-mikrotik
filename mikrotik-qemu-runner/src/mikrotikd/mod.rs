// SPDX-License-Identifier: MIT OR Apache-2.0

//! Running `MikrotikD` device lifecycle.
mod config;
pub use config::DEFAULT_CPUS;
pub use config::DEFAULT_ISOLATED_ETHERNET_PORTS;
pub use config::DEFAULT_MEMORY_MIB;
pub use config::DEFAULT_PASSWORD;
pub use config::DEFAULT_USERNAME;
pub use config::MAX_ISOLATED_ETHERNET_PORTS;
pub use config::MikrotikDConfig;
pub use config::TrafficGenerationActivation;

mod command;
use core::net::Ipv4Addr;
use core::net::SocketAddr;
use core::time::Duration;
use std::fs;
use std::path::Path;
use std::path::PathBuf;
use std::process::Stdio;

pub use command::CommandAttribute;
pub use command::RouterCommand;
use mikrotik_client::Client;
use mikrotik_client::ClientBuilder;
use mikrotik_client::Protocol;
use mikrotik_common::info_with_label;
use mikrotik_types::target::Credentials;
use mikrotik_types::target::DeviceTarget;
use tokio::time::Instant;
use tokio::time::sleep;

use crate::BootstrapResponseAudit;
use crate::DEFAULT_BOOT_TIMEOUT;
use crate::Error;
use crate::EthernetLink;
use crate::GuestProcessState;
use crate::PID_FILE_SUFFIX;
use crate::PreparedRouter;
use crate::QEMU_ARGS_SUFFIX;
use crate::QEMU_LOG_SUFFIX;
use crate::Result;
use crate::SERIAL_LOG_SUFFIX;
use crate::ScenarioConfig;
use crate::StartContext;
use crate::qemu::QemuVm;
use crate::qemu::append_accelerator_args;
use crate::qemu::append_disk_args;
#[cfg(test)]
use crate::qemu::target_for_port;
use crate::scenario::EthernetEndpoint;
use crate::spawn_mikrotikds;

/// One live simulated router VM.
#[derive(Debug)]
pub struct MikrotikD {
    /// Router config used to start this VM.
    pub(crate) config: MikrotikDConfig,
    /// Guest-visible address of the local host in the owned user network.
    management_host: Ipv4Addr,
    /// Inner running QEMU VM.
    pub(crate) inner: QemuVm,
    /// Optional socket connected to the guest serial console.
    serial_socket: Option<PathBuf>,
    /// Validated bootstrap reply shapes, retaining field names only.
    pub(crate) bootstrap_response_audits: Vec<BootstrapResponseAudit>,
    /// An update call was confirmed by a power cycle and typed device-mode readback.
    pub(crate) traffic_generation_update_applied: bool,
}

impl MikrotikD {
    /// Spawn a single router VM and wait for API readiness.
    ///
    /// # Errors
    ///
    /// Returns an error if configuration is invalid, required host tools are
    /// unavailable, image preparation fails, QEMU cannot start, bootstrap
    /// fails, or the API does not become ready.
    pub async fn spawn(config: &MikrotikDConfig) -> Result<Self> {
        let crate::SpawnedMikrotiks {
            mut devices,
            socket_dir_guard,
            ..
        } = spawn_mikrotikds(
            &ScenarioConfig::new(&config.name)
                .with_software_emulation(config.allow_software_emulation)
                .with_device(config),
        )
        .await?;
        let mut device = devices
            .pop()
            .ok_or_else(|| Error::Tool("single-device spawn returned no device".to_owned()))?;
        device.inner.set_socket_dir_guard(socket_dir_guard);
        Ok(device)
    }

    /// Spawn one QEMU process for a router using the prepared overlay image.
    pub(crate) fn start(router: &PreparedRouter, context: &StartContext<'_>) -> Result<Self> {
        let router_name = &router.config.name;
        let serial_log_path = router_artifact_path(context.run_dir, router_name, SERIAL_LOG_SUFFIX);
        let qemu_args_path = router_artifact_path(context.run_dir, router_name, QEMU_ARGS_SUFFIX);
        let qemu_log_path = router_artifact_path(context.run_dir, router_name, QEMU_LOG_SUFFIX);
        let pid_file_path = router_artifact_path(context.run_dir, router_name, PID_FILE_SUFFIX);
        let serial_socket = router
            .config
            .serial_console
            .then(|| context.socket_dir.join(format!("{router_name}-serial.sock")));
        let mut args = vec![
            "-name".to_owned(),
            router_name.clone(),
            "-m".to_owned(),
            router.config.memory_mib.to_string(),
            "-smp".to_owned(),
            router.config.cpus.to_string(),
            "-display".to_owned(),
            "none".to_owned(),
            "-monitor".to_owned(),
            "none".to_owned(),
            "-pidfile".to_owned(),
            pid_file_path.display().to_string(),
        ];

        if let Some(socket) = &serial_socket {
            args.extend([
                "-chardev".to_owned(),
                format!("socket,id=serial_socket,path={},server=on,wait=off", socket.display()),
                "-chardev".to_owned(),
                format!("file,id=serial_log,path={}", serial_log_path.display()),
                "-chardev".to_owned(),
                "hub,id=serial_hub,chardevs.0=serial_socket,chardevs.1=serial_log".to_owned(),
                "-serial".to_owned(),
                "chardev:serial_hub".to_owned(),
            ]);
        } else {
            args.extend(["-serial".to_owned(), format!("file:{}", serial_log_path.display())]);
        }

        append_accelerator_args(&mut args, context.target);
        append_disk_args(
            &mut args,
            context.target,
            &router.overlay,
            router_name,
            context.run_dir,
            context.sh,
        )?;

        crate::owned_disks::append_args(&mut args, &router.owned_disks, router.config.owned_disk_bus);
        let mgmt_network = Self::management_network(router.index)?;
        let hostfwd = format!("hostfwd=tcp:127.0.0.1:{}-:8728", router.api_port);
        let http_hostfwd = format!("hostfwd=tcp:127.0.0.1:{}-:80", router.http_port);
        args.extend([
            "-netdev".to_owned(),
            format!(
                "user,id=mgmt,net={}/24,host={},dhcpstart={},{},{}",
                mgmt_network.network, mgmt_network.host, mgmt_network.dhcp_start, hostfwd, http_hostfwd
            ),
            "-device".to_owned(),
            format!("virtio-net-pci,netdev=mgmt,mac={},addr=0x2", Self::mac(router.index, 0)),
        ]);
        Self::append_isolated_args(&mut args, router, context);
        for (link_index, link) in context.links.iter().enumerate() {
            if link.a.router == *router_name || link.b.router == *router_name {
                Self::append_link_args(&mut args, router, context, link_index, link);
            }
        }

        fs::write(&qemu_args_path, format!("{} {}\n", context.qemu_system, args.join(" ")))
            .map_err(|source| Error::io("write QEMU argument artifact", &qemu_args_path, source))?;

        info_with_label!(
            router_name,
            "Starting with {} ({}) on API localhost:{}",
            context.qemu_system,
            context.target.accelerator_name(),
            router.api_port
        );
        let mut command = context.sh.cmd(context.qemu_system).args(&args).to_command();
        let qemu_log =
            fs::File::create(&qemu_log_path).map_err(|source| Error::io("create QEMU log", &qemu_log_path, source))?;
        command.stdout(Stdio::null()).stderr(Stdio::from(qemu_log));

        let child = command
            .spawn()
            .map_err(|error| Error::Tool(format!("start {router_name} with {}: {error}", context.qemu_system)))?;
        let mut inner = QemuVm::new(
            router.config.name.clone(),
            router.api_port,
            router.http_port,
            context.run_dir.to_owned(),
            child,
        );
        if context.links.is_empty() {
            inner.set_launch_command(command);
        }

        Ok(Self {
            config: router.config.clone(),
            management_host: mgmt_network.host,
            inner,
            serial_socket,
            bootstrap_response_audits: Vec::new(),
            traffic_generation_update_applied: false,
        })
    }

    /// Field-name evidence for stateful commands executed during bootstrap.
    #[must_use]
    pub fn bootstrap_response_audits(&self) -> &[BootstrapResponseAudit] {
        &self.bootstrap_response_audits
    }

    /// Whether this run executed and confirmed a traffic-generation mode update.
    /// Already enabled images return false because no update was executed.
    #[must_use]
    pub const fn traffic_generation_update_applied(&self) -> bool {
        self.traffic_generation_update_applied
    }

    /// Return the router name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.config.name
    }

    /// Return the host socket forwarded to the `RouterOS` API service.
    #[must_use]
    pub const fn api_socket(&self) -> SocketAddr {
        self.inner.api_socket()
    }

    /// Return the guest-visible local host address for owned upstream fixtures.
    #[must_use]
    pub const fn management_host(&self) -> Ipv4Addr {
        self.management_host
    }

    /// Return the host socket forwarded to this router's HTTP/REST service.
    #[must_use]
    pub const fn http_socket(&self) -> SocketAddr {
        self.inner.http_socket()
    }

    /// Return a client target for this simulated router.
    #[must_use]
    pub fn target(&self) -> &DeviceTarget {
        self.inner.target()
    }

    /// Open a fresh `RouterOS` API client for this router.
    ///
    /// # Errors
    ///
    /// Returns an error if the client cannot connect or authenticate.
    pub async fn client(&self) -> Result<Client> {
        Ok(Client::connect(Self::client_config(self.name(), self.api_socket().port())).await?)
    }

    /// Return the per-run artifact directory.
    #[must_use]
    pub fn run_dir(&self) -> &Path {
        self.inner.run_dir()
    }

    /// Return the optional local serial console socket.
    #[must_use]
    pub fn serial_socket(&self) -> Option<&Path> {
        self.serial_socket.as_deref()
    }

    /// Poll the owned QEMU process without stopping the guest.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if the host cannot inspect the child process.
    pub fn process_state(&mut self) -> Result<GuestProcessState> {
        self.inner.process_state()
    }

    /// Stop and reap this router immediately.
    pub fn shutdown(&mut self) {
        self.inner.shutdown();
    }

    /// Power cycle an isolated owned guest and wait for API readiness.
    ///
    /// This restarts the same overlay, forwarded ports, and runtime directory
    /// without replaying bootstrap commands. It provides the host power-off
    /// confirmation needed for `RouterOS` device-mode changes. Existing API
    /// connections become invalid; obtain a new client after this returns.
    /// Linked guests are rejected before their process is stopped.
    ///
    /// # Errors
    ///
    /// Returns an error for linked guests, process relaunch failures, or failure
    /// to reconnect. A reconnect failure leaves the owned restarted process
    /// available for inspection and normal cleanup.
    pub async fn power_cycle(&mut self) -> Result<()> {
        self.inner.power_cycle()?;
        self.wait_for_client().await?;
        Ok(())
    }

    /// Build a crawler target for a forwarded localhost API port.
    #[cfg(test)]
    pub(crate) fn target_for_port(api_port: u16) -> DeviceTarget {
        target_for_port(api_port)
    }

    /// Wait until one router accepts API login and return a connected client.
    pub(crate) async fn wait_for_client(&mut self) -> Result<Client> {
        let api_port = self.api_socket().port();
        let config = Self::client_config(self.name(), api_port);
        let start = Instant::now();
        info_with_label!(
            self.name(),
            "Waiting for API readiness at localhost:{api_port}, this may take a while..."
        );

        // Keep one login retry budget while checking whether QEMU can still accept connections.
        let login = Client::connect(config);
        tokio::pin!(login);
        loop {
            match self.process_state()? {
                GuestProcessState::Running => {}
                GuestProcessState::Exited(status) => {
                    let log = router_artifact_path(self.run_dir(), self.name(), QEMU_LOG_SUFFIX);
                    let detail = fs::read_to_string(&log).map_or_else(
                        |error| format!("cannot read QEMU log: {error}"),
                        |text| text.lines().last().unwrap_or("empty QEMU log").to_owned(),
                    );
                    return Err(Error::Tool(format!(
                        "router {}: QEMU exited before API login ({status}): {detail} (see {})",
                        self.name(),
                        log.display()
                    )));
                }
                GuestProcessState::Stopped => {
                    return Err(Error::Tool(format!("router {} stopped before API login", self.name())));
                }
            }
            tokio::select! {
                result = &mut login => {
                    let elapsed = start.elapsed().as_secs();
                    let router_name = self.name();
                    let client = result.map_err(|error| Error::Tool(format!(
                        "router {router_name} did not accept API login on localhost:{api_port} after {elapsed} seconds: {error}"
                    )))?;
                    info_with_label!(router_name, "API ready on localhost:{api_port} after {elapsed} seconds");
                    return Ok(client);
                }
                () = sleep(Duration::from_millis(250)) => {}
            }
        }
    }

    /// Convert a linked `etherN` endpoint into a deterministic NIC index.
    pub(crate) const fn link_interface_index(endpoint: &EthernetEndpoint) -> usize {
        endpoint.interface.index()
    }

    /// Build a localhost API client configuration for a forwarded router port.
    fn client_config(router_name: &str, api_port: u16) -> ClientBuilder {
        ClientBuilder::new(
            "127.0.0.1",
            Protocol::Api,
            Credentials {
                username: DEFAULT_USERNAME.to_owned(),
                password: Some(DEFAULT_PASSWORD.to_owned()),
            },
        )
        .with_port(api_port)
        .with_log_label(router_name)
        .with_connect_retry_timeout(DEFAULT_BOOT_TIMEOUT)
        .with_connect_attempt_timeout(Duration::from_secs(1))
        .with_connect_retry_max_delay(Duration::from_secs(1))
    }

    /// Return a stable per-router management subnet for QEMU user networking.
    fn management_network(router_index: usize) -> Result<ManagementNetwork> {
        let subnet = u8::try_from(router_index + 1)
            .map_err(|_| Error::Config("too many routers for management subnet allocation".to_owned()))?;
        if subnet == 255 {
            return Err(Error::Config(
                "too many routers for management subnet allocation".to_owned(),
            ));
        }

        Ok(ManagementNetwork {
            network: Ipv4Addr::new(10, 64, subnet, 0),
            host: Ipv4Addr::new(10, 64, subnet, 2),
            dhcp_start: Ipv4Addr::new(10, 64, subnet, 100),
        })
    }

    /// Append QEMU arguments for one point-to-point link NIC.
    fn append_link_args(
        args: &mut Vec<String>,
        router: &PreparedRouter,
        context: &StartContext<'_>,
        link_index: usize,
        link: &EthernetLink,
    ) {
        let router_name = &router.config.name;
        let endpoint = if link.a.router == *router_name {
            &link.a
        } else {
            &link.b
        };
        let nic_index = Self::link_interface_index(endpoint);
        let socket_path = context.socket_dir.join(format!("link-{link_index}.sock"));
        let netdev_id = format!("link{link_index}");
        let is_listener = link.a.router == *router_name;
        let connection_options = if is_listener {
            "server=on"
        } else {
            "server=off,reconnect-ms=1000"
        };

        args.extend([
            "-netdev".to_owned(),
            format!(
                "stream,id={netdev_id},{connection_options},addr.type=unix,addr.path={}",
                socket_path.display()
            ),
        ]);
        Self::append_nic_args(
            args,
            router,
            context,
            nic_index,
            &netdev_id,
            &Self::link_bus_id(link_index),
            link_index + 1,
        );
    }

    /// Each extra NIC has one private hub, with no host or guest peer attached.
    fn append_isolated_args(args: &mut Vec<String>, router: &PreparedRouter, context: &StartContext<'_>) {
        for offset in 0..usize::from(router.config.isolated_ethernet_ports) {
            let nic_index = offset + 1;
            let netdev_id = format!("isolated{nic_index}");
            let bus_id = format!("isolated-bus{nic_index}");
            args.extend(["-netdev".into(), format!("hubport,id={netdev_id},hubid={nic_index}")]);
            Self::append_nic_args(args, router, context, nic_index, &netdev_id, &bus_id, nic_index);
        }
    }

    /// Keep linked and isolated NICs on the same architecture-specific PCI layout.
    fn append_nic_args(
        args: &mut Vec<String>,
        router: &PreparedRouter,
        context: &StartContext<'_>,
        nic_index: usize,
        netdev_id: &str,
        bus_id: &str,
        chassis: usize,
    ) {
        match context.target.guest_arch {
            crate::catalog::ChrArch::X86_64 => args.extend([
                "-device".to_owned(),
                format!(
                    "virtio-net-pci,netdev={netdev_id},mac={},addr=0x{:x}",
                    Self::mac(router.index, nic_index),
                    nic_index + 2
                ),
            ]),
            crate::catalog::ChrArch::Aarch64 => args.extend([
                "-device".to_owned(),
                format!(
                    "pcie-root-port,id={bus_id},chassis={chassis},slot={},addr=0x{:x}",
                    nic_index + 2,
                    nic_index + 2
                ),
                "-device".to_owned(),
                format!(
                    "virtio-net-pci,bus={bus_id},netdev={netdev_id},mac={}",
                    Self::mac(router.index, nic_index)
                ),
            ]),
        }
    }

    /// Derive a deterministic locally administered MAC address.
    fn mac(router_index: usize, nic_index: usize) -> String {
        format!(
            "02:52:{:02x}:{:02x}:{:02x}:{:02x}",
            (router_index >> 8) & 0xff,
            router_index & 0xff,
            (nic_index >> 8) & 0xff,
            nic_index & 0xff
        )
    }

    /// QEMU bus ID reserved for one scenario link endpoint.
    fn link_bus_id(link_index: usize) -> String {
        format!("link{link_index}bus")
    }
}

/// One isolated QEMU user-mode management network.
struct ManagementNetwork {
    /// Network address assigned to QEMU SLIRP.
    network: Ipv4Addr,
    /// Explicit address through which the guest accesses local host services.
    host: Ipv4Addr,
    /// First DHCP lease address used before persistent management config exists.
    dhcp_start: Ipv4Addr,
}

/// Return the path for one per-router run artifact.
fn router_artifact_path(run_dir: &Path, router_name: &str, suffix: &str) -> PathBuf {
    run_dir.join(format!("{router_name}{suffix}"))
}

impl Drop for MikrotikD {
    fn drop(&mut self) {
        info_with_label!(self.name(), "Dropping...");
        self.shutdown();
        info_with_label!(self.name(), "Dropped");
    }
}

#[cfg(test)]
mod tests;
