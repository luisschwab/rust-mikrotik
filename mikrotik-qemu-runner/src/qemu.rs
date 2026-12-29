// SPDX-License-Identifier: MIT OR Apache-2.0

//! QEMU host probing and argument construction.

use core::net::SocketAddr;
use std::fs::OpenOptions;
use std::path::Path;
use std::path::PathBuf;
use std::process::Child;
use std::process::Command;
use std::process::ExitStatus;

use mikrotik_common::error_with_label;
use mikrotik_types::target::Credentials;
use mikrotik_types::target::DeviceTarget;
use xshell::Shell;
use xshell::cmd;

use crate::DEFAULT_PASSWORD;
use crate::DEFAULT_USERNAME;
use crate::RuntimeSocketDir;
use crate::catalog::ChrArch;
use crate::catalog::RouterOsVersion;
use crate::catalog::guest_arch;
use crate::error::Error;
use crate::error::Result;

/// Host process state of an owned CHR virtual machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuestProcessState {
    /// The QEMU process has not exited.
    Running,
    /// QEMU exited; the status distinguishes a clean shutdown from a crash.
    Exited(ExitStatus),
    /// The runner already stopped and reaped this process.
    Stopped,
}

/// Owned running QEMU VM device.
#[derive(Debug)]
pub(crate) struct QemuVm {
    /// Router name used for diagnostics.
    name: String,
    /// Host socket forwarded to the `RouterOS` API service.
    api_socket: SocketAddr,
    /// Host socket forwarded to the `RouterOS` HTTP/REST service.
    http_socket: SocketAddr,
    /// Client target for this VM.
    target: DeviceTarget,
    /// Per-run artifact directory.
    run_dir: PathBuf,
    /// Runtime socket directory removed after this router is dropped.
    socket_dir_guard: Option<RuntimeSocketDir>,
    /// Owned QEMU child process.
    child: Option<Child>,
    /// Original launch command, retained only for isolated guests that can be
    /// restarted without disturbing another VM's link sockets.
    launch_command: Option<Command>,
}

impl QemuVm {
    /// Build a running QEMU VM wrapper.
    pub(crate) fn new(name: String, api_port: u16, http_port: u16, run_dir: PathBuf, child: Child) -> Self {
        Self {
            name,
            api_socket: SocketAddr::from(([127, 0, 0, 1], api_port)),
            http_socket: SocketAddr::from(([127, 0, 0, 1], http_port)),
            target: target_for_port(api_port),
            run_dir,
            socket_dir_guard: None,
            child: Some(child),
            launch_command: None,
        }
    }

    /// Attach a runtime socket directory guard to this VM.
    pub(crate) fn set_socket_dir_guard(&mut self, socket_dir_guard: RuntimeSocketDir) {
        self.socket_dir_guard = Some(socket_dir_guard);
    }

    /// Retain the original isolated-guest command, including its overlay and ports.
    pub(crate) fn set_launch_command(&mut self, command: Command) {
        self.launch_command = Some(command);
    }

    /// Stop and reap the owned process, then start the same isolated guest.
    /// Device-mode confirmation requires a host power cycle, rather than a
    /// `RouterOS` reboot command. Validate support before stopping the guest.
    pub(crate) fn power_cycle(&mut self) -> Result<()> {
        let mut command = self.launch_command.take().ok_or_else(|| {
            Error::Tool(format!(
                "{} cannot power cycle: only isolated guests support relaunch",
                self.name
            ))
        })?;
        self.shutdown();
        let child = command.spawn();
        self.launch_command = Some(command);
        self.child = Some(child.map_err(|source| Error::Io {
            operation: "relaunch isolated QEMU guest",
            path: None,
            source,
        })?);
        Ok(())
    }

    /// Return the forwarded API socket.
    pub(crate) const fn api_socket(&self) -> SocketAddr {
        self.api_socket
    }

    /// Return the forwarded HTTP/REST socket.
    pub(crate) const fn http_socket(&self) -> SocketAddr {
        self.http_socket
    }

    /// Return the client target.
    pub(crate) fn target(&self) -> &DeviceTarget {
        &self.target
    }

    /// Return the per-run artifact directory.
    pub(crate) fn run_dir(&self) -> &Path {
        &self.run_dir
    }

    /// Poll the owned process without sending a signal or waiting for it to exit.
    pub(crate) fn process_state(&mut self) -> Result<GuestProcessState> {
        let Some(child) = self.child.as_mut() else {
            return Ok(GuestProcessState::Stopped);
        };
        child
            .try_wait()
            .map(|status| status.map_or(GuestProcessState::Running, GuestProcessState::Exited))
            .map_err(|source| Error::Io {
                operation: "poll QEMU process state",
                path: None,
                source,
            })
    }

    /// Stop and reap the QEMU process.
    pub(crate) fn shutdown(&mut self) {
        let Some(mut child) = self.child.take() else {
            return;
        };

        if let Err(error) = child.kill() {
            error_with_label!(self.name, "Failed to stop: {error}");
        }
        if let Err(error) = child.wait() {
            error_with_label!(self.name, "Failed to reap: {error}");
        }
    }
}

impl Drop for QemuVm {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Build a crawler target for a forwarded localhost API port.
pub(crate) fn target_for_port(api_port: u16) -> DeviceTarget {
    DeviceTarget::new(
        SocketAddr::from(([127, 0, 0, 1], api_port)),
        Credentials::new(DEFAULT_USERNAME, Some(DEFAULT_PASSWORD.to_owned())),
    )
}

/// Runtime execution profile selected for one router.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RuntimeTarget {
    /// CHR architecture matching the host.
    host_arch: ChrArch,
    /// CHR architecture selected for the guest image.
    pub(crate) guest_arch: ChrArch,
    /// QEMU acceleration mode selected for this host.
    accelerator: Accelerator,
}

impl RuntimeTarget {
    /// Detect guest architecture and acceleration mode for one `RouterOS` version.
    pub(crate) fn detect(
        sh: &Shell,
        host_arch: ChrArch,
        version: RouterOsVersion,
        allow_software: bool,
    ) -> Result<Self> {
        let guest_arch = guest_arch(host_arch, version)?;
        let accelerator = Accelerator::detect(sh, host_arch, guest_arch, allow_software)?;
        Ok(Self {
            host_arch,
            guest_arch,
            accelerator,
        })
    }

    /// Return the host architecture used to choose this target.
    pub(crate) const fn host_arch(self) -> ChrArch {
        self.host_arch
    }

    /// Return the selected QEMU acceleration mode name.
    pub(crate) const fn accelerator_name(self) -> &'static str {
        self.accelerator.name()
    }
}

/// QEMU acceleration mode selected for this host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Accelerator {
    /// macOS Hypervisor.framework acceleration.
    Hvf,
    /// Linux KVM acceleration.
    Kvm,
    /// QEMU TCG software emulation.
    Software,
}

impl Accelerator {
    /// Return a stable diagnostic name for this accelerator.
    const fn name(self) -> &'static str {
        match self {
            Self::Hvf => "hvf",
            Self::Kvm => "kvm",
            Self::Software => "tcg",
        }
    }

    /// Select a host acceleration mode or fail if software fallback is disallowed.
    fn detect(sh: &Shell, host_arch: ChrArch, guest_arch: ChrArch, allow_software: bool) -> Result<Self> {
        if host_arch != guest_arch {
            return Ok(Self::Software);
        }
        if cfg!(target_os = "macos") && guest_arch == ChrArch::Aarch64 {
            if allow_software {
                return Ok(Self::Software);
            }
            return Err(Error::Tool(
                "aarch64 CHR does not boot reliably with macOS HVF; enable software emulation to use TCG".to_owned(),
            ));
        }
        if cfg!(target_os = "macos") && host_hvf_available(sh) {
            return Ok(Self::Hvf);
        }
        if cfg!(target_os = "linux") && host_kvm_available() {
            return Ok(Self::Kvm);
        }
        if allow_software {
            Ok(Self::Software)
        } else {
            Err(Error::Tool(
                "hardware acceleration is unavailable; enable software emulation to use TCG".to_owned(),
            ))
        }
    }
}

/// Return whether Linux KVM is present and accessible to this process.
fn host_kvm_available() -> bool {
    OpenOptions::new().read(true).write(true).open("/dev/kvm").is_ok()
}

/// Return whether macOS Hypervisor.framework is available.
fn host_hvf_available(sh: &Shell) -> bool {
    sh.cmd("sysctl")
        .args(["-n", "kern.hv_support"])
        .read()
        .is_ok_and(|value| value.trim() == "1")
}

/// Find a usable QEMU system binary for the selected CHR architecture in `PATH`.
pub(crate) fn qemu_system_binary(sh: &Shell, arch: ChrArch) -> Result<String> {
    let candidates: &[&str] = match arch {
        ChrArch::X86_64 => &["qemu-system-x86_64", "qemu-system-amd64"],
        ChrArch::Aarch64 => &["qemu-system-aarch64"],
    };
    for candidate in candidates {
        if tool_exists(sh, candidate) {
            return Ok((*candidate).to_owned());
        }
    }
    Err(Error::Tool(format!(
        "missing QEMU system binary for {arch:?} in PATH: tried {}",
        candidates.join(", ")
    )))
}

/// Require a host tool to be available in `PATH`.
pub(crate) fn ensure_tool(sh: &Shell, tool: &str) -> Result<()> {
    if tool_exists(sh, tool) {
        Ok(())
    } else {
        Err(Error::Tool(format!("missing `{tool}` in PATH")))
    }
}

/// Return whether a host tool can be executed with `--version`.
fn tool_exists(sh: &Shell, tool: &str) -> bool {
    sh.cmd(tool).arg("--version").ignore_status().run().is_ok()
}

/// Create a qcow2 overlay backed by the cached CHR raw image.
pub(crate) fn create_overlay(sh: &Shell, base_image: &Path, overlay: &Path) -> Result<()> {
    cmd!(sh, "qemu-img create -f qcow2 -F raw -b {base_image} {overlay}")
        .run()
        .map_err(|error| Error::Tool(format!("create qcow2 overlay {}: {error}", overlay.display())))
}

/// Append QEMU acceleration arguments.
pub(crate) fn append_accelerator_args(args: &mut Vec<String>, target: RuntimeTarget) {
    match target.accelerator {
        Accelerator::Hvf => args.extend(["-accel".to_owned(), "hvf".to_owned()]),
        Accelerator::Kvm => args.extend(["-accel".to_owned(), "kvm".to_owned()]),
        Accelerator::Software => {
            let value = if target.host_arch == target.guest_arch {
                "tcg"
            } else {
                "tcg,tb-size=256"
            };
            args.extend(["-accel".to_owned(), value.to_owned()]);
        }
    }
}

/// Append architecture-specific QEMU machine and disk arguments.
pub(crate) fn append_disk_args(
    args: &mut Vec<String>,
    target: RuntimeTarget,
    overlay: &Path,
    router_name: &str,
    run_dir: &Path,
    sh: &Shell,
) -> Result<()> {
    match target.guest_arch {
        ChrArch::X86_64 => {
            args.extend([
                "-M".to_owned(),
                "q35".to_owned(),
                "-drive".to_owned(),
                format!("file={},if=virtio,format=qcow2", overlay.display()),
            ]);
        }
        ChrArch::Aarch64 => {
            let firmware = aarch64_firmware_paths()?;
            let vars = run_dir.join(format!("{router_name}.vars.fd"));
            sh.copy_file(&firmware.vars, &vars).map_err(|error| {
                Error::Tool(format!(
                    "copy aarch64 firmware vars from {} to {}: {error}",
                    firmware.vars.display(),
                    vars.display()
                ))
            })?;
            args.extend([
                "-M".to_owned(),
                "virt,acpi=on".to_owned(),
                "-cpu".to_owned(),
                match target.accelerator {
                    Accelerator::Hvf => "host".to_owned(),
                    Accelerator::Kvm | Accelerator::Software => "cortex-a710".to_owned(),
                },
                "-drive".to_owned(),
                format!(
                    "if=pflash,format=raw,readonly=on,unit=0,file={}",
                    firmware.code.display()
                ),
                "-drive".to_owned(),
                format!("if=pflash,format=raw,unit=1,file={}", vars.display()),
                "-drive".to_owned(),
                format!("file={},format=qcow2,if=none,id=drive0", overlay.display()),
                "-device".to_owned(),
                "virtio-blk-pci,drive=drive0,addr=0x1".to_owned(),
            ]);
        }
    }
    Ok(())
}

/// aarch64 UEFI firmware files required by QEMU.
struct Aarch64Firmware {
    /// Read-only code pflash.
    code: PathBuf,
    /// Writable vars pflash template.
    vars: PathBuf,
}

/// Locate aarch64 EDK2 firmware paths for common QEMU installations.
fn aarch64_firmware_paths() -> Result<Aarch64Firmware> {
    for (code, vars) in [
        (
            "/opt/homebrew/share/qemu/edk2-aarch64-code.fd",
            "/opt/homebrew/share/qemu/edk2-arm-vars.fd",
        ),
        (
            "/usr/local/share/qemu/edk2-aarch64-code.fd",
            "/usr/local/share/qemu/edk2-arm-vars.fd",
        ),
        ("/usr/share/AAVMF/AAVMF_CODE.fd", "/usr/share/AAVMF/AAVMF_VARS.fd"),
    ] {
        let code = PathBuf::from(code);
        let vars = PathBuf::from(vars);
        if code.exists() && vars.exists() {
            return Ok(Aarch64Firmware { code, vars });
        }
    }
    Err(Error::Tool("missing aarch64 EDK2 firmware files for QEMU".to_owned()))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::process::Command;

    use super::*;

    fn target(host_arch: ChrArch, guest_arch: ChrArch, accelerator: Accelerator) -> RuntimeTarget {
        RuntimeTarget {
            host_arch,
            guest_arch,
            accelerator,
        }
    }

    #[test]
    fn target_for_port_uses_localhost_and_default_credentials() {
        let target = target_for_port(18_728);
        assert_eq!(target.address.to_string(), "127.0.0.1:18728");
        assert_eq!(target.credentials.username, DEFAULT_USERNAME);
        assert_eq!(target.credentials.password.as_deref(), Some(DEFAULT_PASSWORD));
    }

    #[test]
    fn runtime_target_reports_architecture_and_accelerator_names() {
        for (accelerator, name) in [
            (Accelerator::Hvf, "hvf"),
            (Accelerator::Kvm, "kvm"),
            (Accelerator::Software, "tcg"),
        ] {
            let target = target(ChrArch::X86_64, ChrArch::X86_64, accelerator);
            assert_eq!(target.host_arch(), ChrArch::X86_64);
            assert_eq!(target.accelerator_name(), name);
        }
    }

    #[test]
    fn accelerator_arguments_distinguish_hardware_native_and_cross_arch_tcg() {
        let mut args = Vec::new();
        append_accelerator_args(&mut args, target(ChrArch::X86_64, ChrArch::X86_64, Accelerator::Hvf));
        assert_eq!(args, ["-accel", "hvf"]);

        let mut args = Vec::new();
        append_accelerator_args(&mut args, target(ChrArch::X86_64, ChrArch::X86_64, Accelerator::Kvm));
        assert_eq!(args, ["-accel", "kvm"]);

        let mut args = Vec::new();
        append_accelerator_args(
            &mut args,
            target(ChrArch::X86_64, ChrArch::X86_64, Accelerator::Software),
        );
        assert_eq!(args, ["-accel", "tcg"]);

        let mut args = Vec::new();
        append_accelerator_args(
            &mut args,
            target(ChrArch::Aarch64, ChrArch::X86_64, Accelerator::Software),
        );
        assert_eq!(args, ["-accel", "tcg,tb-size=256"]);
    }

    #[test]
    fn cross_arch_runtime_detection_always_selects_software_emulation() {
        let shell = Shell::new().unwrap();
        let runtime = RuntimeTarget::detect(&shell, ChrArch::Aarch64, RouterOsVersion::V6_49_19, false).unwrap();
        assert_eq!(runtime.guest_arch, ChrArch::X86_64);
        assert_eq!(runtime.accelerator_name(), "tcg");
    }

    #[test]
    fn x86_disk_arguments_use_a_q35_virtio_drive() {
        let mut args = Vec::new();
        append_disk_args(
            &mut args,
            target(ChrArch::X86_64, ChrArch::X86_64, Accelerator::Software),
            Path::new("router.qcow2"),
            "R01",
            Path::new("run"),
            &Shell::new().unwrap(),
        )
        .unwrap();
        assert_eq!(args[0..2], ["-M", "q35"]);
        assert!(args.iter().any(|arg| arg == "file=router.qcow2,if=virtio,format=qcow2"));
    }

    #[test]
    fn host_tool_probe_accepts_existing_and_rejects_missing_commands() {
        let shell = Shell::new().unwrap();
        assert!(ensure_tool(&shell, "sh").is_ok());
        assert!(ensure_tool(&shell, "definitely-not-a-real-command").is_err());
        let _ = host_kvm_available();
        let _ = host_hvf_available(&shell);
        let _ = aarch64_firmware_paths();

        let mut isolated = Shell::new().unwrap();
        isolated.set_var("PATH", "/definitely/not/a/tool/directory");
        assert!(qemu_system_binary(&isolated, ChrArch::X86_64).is_err());
        assert!(qemu_system_binary(&isolated, ChrArch::Aarch64).is_err());
    }

    #[test]
    fn installed_qemu_tools_create_an_overlay_and_resolve_system_binaries() {
        let shell = Shell::new().unwrap();
        if ensure_tool(&shell, "qemu-img").is_err() {
            return;
        }
        assert!(qemu_system_binary(&shell, ChrArch::X86_64).is_ok());
        assert!(qemu_system_binary(&shell, ChrArch::Aarch64).is_ok());

        let root = std::env::temp_dir().join(format!("mikrotik-qemu-overlay-test-{}", std::process::id()));
        if root.exists() {
            fs::remove_dir_all(&root).unwrap();
        }
        fs::create_dir_all(&root).unwrap();
        let base = root.join("base.img");
        let overlay = root.join("overlay.qcow2");
        fs::write(&base, [0; 512]).unwrap();
        create_overlay(&shell, &base, &overlay).unwrap();
        assert!(overlay.exists());
        assert!(create_overlay(&shell, &base, &root.join("missing/overlay.qcow2")).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn native_aarch64_detection_and_firmware_arguments_cover_host_constraints() {
        let shell = Shell::new().unwrap();
        if cfg!(target_os = "macos") {
            assert!(RuntimeTarget::detect(&shell, ChrArch::Aarch64, RouterOsVersion::V7_23_1, false).is_err());
            let runtime = RuntimeTarget::detect(&shell, ChrArch::Aarch64, RouterOsVersion::V7_23_1, true).unwrap();
            assert_eq!(runtime.accelerator_name(), "tcg");
        }

        let Ok(firmware) = aarch64_firmware_paths() else {
            return;
        };
        assert!(firmware.code.exists());
        assert!(firmware.vars.exists());
        let root = std::env::temp_dir().join(format!("mikrotik-qemu-firmware-test-{}", std::process::id()));
        if root.exists() {
            fs::remove_dir_all(&root).unwrap();
        }
        fs::create_dir_all(&root).unwrap();
        let mut args = Vec::new();
        append_disk_args(
            &mut args,
            target(ChrArch::Aarch64, ChrArch::Aarch64, Accelerator::Software),
            Path::new("router.qcow2"),
            "R01",
            &root,
            &shell,
        )
        .unwrap();
        assert!(args.iter().any(|arg| arg == "virt,acpi=on"));
        assert!(args.iter().any(|arg| arg == "cortex-a710"));
        assert!(root.join("R01.vars.fd").exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn process_state_preserves_clean_and_failed_exit_statuses() {
        for code in [0, 7] {
            let mut child = Command::new("sh")
                .args(["-c", &format!("exit {code}")])
                .spawn()
                .unwrap();
            let status = child.wait().unwrap();
            let mut vm = QemuVm::new("audit".to_owned(), 18_728, 18_080, PathBuf::from("run"), child);
            assert_eq!(vm.process_state().unwrap(), GuestProcessState::Exited(status));
            assert_eq!(status.success(), code == 0);
            assert_eq!(vm.process_state().unwrap(), GuestProcessState::Exited(status));
        }
    }

    #[test]
    fn isolated_power_cycle_reaps_the_old_child_and_preserves_runtime_identity() {
        let mut command = Command::new("sleep");
        command.arg("60");
        let child = command.spawn().unwrap();
        let original_pid = child.id();
        let mut vm = QemuVm::new("audit".to_owned(), 18_728, 18_080, PathBuf::from("run"), child);
        vm.set_launch_command(command);
        let target = vm.target().clone();
        vm.power_cycle().unwrap();
        assert_ne!(vm.child.as_ref().unwrap().id(), original_pid);
        assert_eq!(vm.process_state().unwrap(), GuestProcessState::Running);
        assert_eq!(vm.target(), &target);
        assert_eq!(vm.run_dir(), Path::new("run"));
        vm.shutdown();
        assert_eq!(vm.process_state().unwrap(), GuestProcessState::Stopped);
    }

    #[test]
    fn unsupported_power_cycle_leaves_the_running_guest_alive() {
        let child = Command::new("sleep").arg("60").spawn().unwrap();
        let pid = child.id();
        let mut vm = QemuVm::new("audit".to_owned(), 18_728, 18_080, PathBuf::from("run"), child);
        let error = vm.power_cycle().unwrap_err();
        assert!(error.to_string().contains("only isolated guests"));
        assert_eq!(vm.child.as_ref().unwrap().id(), pid);
        assert_eq!(vm.process_state().unwrap(), GuestProcessState::Running);
        vm.shutdown();
    }

    #[test]
    fn failed_power_cycle_relaunch_keeps_no_unowned_process() {
        let child = Command::new("sleep").arg("60").spawn().unwrap();
        let mut vm = QemuVm::new("audit".to_owned(), 18_728, 18_080, PathBuf::from("run"), child);
        vm.set_launch_command(Command::new("/nonexistent/chr-power-cycle-test"));
        assert!(vm.power_cycle().is_err());
        assert_eq!(vm.process_state().unwrap(), GuestProcessState::Stopped);
        vm.shutdown();
    }

    #[test]
    fn qemu_vm_accessors_and_shutdown_manage_the_child_process() {
        let child = Command::new("sh").args(["-c", "sleep 60"]).spawn().unwrap();
        let socket_dir = std::env::temp_dir().join(format!("mikrotik-qemu-vm-test-{}", child.id()));
        fs::create_dir(&socket_dir).unwrap();
        let mut vm = QemuVm::new("R01".to_owned(), 18_728, 18_080, PathBuf::from("run"), child);
        vm.set_socket_dir_guard(RuntimeSocketDir(socket_dir.clone()));
        assert_eq!(vm.api_socket().to_string(), "127.0.0.1:18728");
        assert_eq!(vm.target().address, vm.api_socket());
        assert_eq!(vm.run_dir(), Path::new("run"));
        assert_eq!(vm.process_state().unwrap(), GuestProcessState::Running);
        vm.shutdown();
        assert_eq!(vm.process_state().unwrap(), GuestProcessState::Stopped);
        vm.shutdown();
        drop(vm);
        assert!(!socket_dir.exists());
    }
}
