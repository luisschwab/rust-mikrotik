// SPDX-License-Identifier: MIT OR Apache-2.0

//! Fresh blank VM disks are separate from the CHR boot overlay and user-supplied files.
mod bus;

use std::fs::OpenOptions;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;
use std::path::PathBuf;

pub use bus::DEFAULT_OWNED_DISK_BUS;
pub use bus::OwnedDiskBus;
use serde::Deserialize;
use serde::Serialize;
use xshell::Shell;
use xshell::cmd;

use crate::Error;
use crate::Result;

/// Minimum blank disk capacity; 64 MiB permits small filesystem fixtures.
pub const MIN_OWNED_DISK_SIZE_MIB: u16 = 64;
/// Bound disposable disk capacities to limit accidental test allocations.
pub const MAX_OWNED_DISK_SIZE_MIB: u16 = 1024;
/// Bound extra devices independently of the CHR boot disk.
pub const MAX_OWNED_DISKS: usize = 4;
/// Ordinary scenarios attach no additional media.
pub const DEFAULT_OWNED_DISKS: &[OwnedDiskSize] = &[];

/// Leave the boot disk and management/fixture NIC slots below 16 available.
const OWNED_DISK_CONTROLLER_PCI_SLOT: usize = 16;

/// Linked NICs use slot `etherN + 1`; reject a collision before creating media.
pub(crate) fn overlaps_link_interface(disk_count: usize, interface: usize, bus: OwnedDiskBus) -> bool {
    let controllers = if bus == OwnedDiskBus::Sata {
        usize::from(disk_count > 0)
    } else {
        disk_count
    };
    disk_count > 0
        && interface.checked_add(1).is_none_or(|slot| {
            slot >= OWNED_DISK_CONTROLLER_PCI_SLOT && slot < OWNED_DISK_CONTROLLER_PCI_SLOT.saturating_add(controllers)
        })
}

/// Validated capacity of a newly created blank disk, in MiB.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "u16", into = "u16")]
pub struct OwnedDiskSize(u16);
impl OwnedDiskSize {
    /// Construct a bounded blank-disk capacity.
    ///
    /// # Errors
    /// Returns a configuration error outside the documented capacity bounds.
    pub fn new(size_mib: u16) -> Result<Self> {
        if !(MIN_OWNED_DISK_SIZE_MIB..=MAX_OWNED_DISK_SIZE_MIB).contains(&size_mib) {
            return Err(Error::Config(format!(
                "owned disk capacity must be {MIN_OWNED_DISK_SIZE_MIB}..={MAX_OWNED_DISK_SIZE_MIB} MiB"
            )));
        }
        Ok(Self(size_mib))
    }

    /// Return the validated capacity in MiB.
    #[must_use]
    pub const fn size_mib(self) -> u16 {
        self.0
    }
}
impl TryFrom<u16> for OwnedDiskSize {
    type Error = Error;
    fn try_from(size_mib: u16) -> Result<Self> {
        Self::new(size_mib)
    }
}
impl From<OwnedDiskSize> for u16 {
    fn from(size: OwnedDiskSize) -> Self {
        size.size_mib()
    }
}

/// Only the fresh-media factory can supply paths attached as owned disks.
pub(crate) struct PreparedOwnedDisk {
    /// Disk created inside this invocation's unique run directory.
    path: PathBuf,
    /// Stable guest-visible serial for selecting owned media instead of boot storage.
    serial: String,
    /// Unique QEMU block device identifier within one guest.
    drive_id: String,
}

/// Reserve each new file atomically; never open or reuse an existing image.
pub(crate) fn prepare(
    run_dir: &Path,
    router: &str,
    sizes: &[OwnedDiskSize],
    shell: &Shell,
) -> Result<Vec<PreparedOwnedDisk>> {
    let mut disks = Vec::new();
    for (index, size) in sizes.iter().enumerate() {
        let path = run_dir.join(format!("{router}.owned-data-{index}.qcow2"));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600);
        let reserved = options
            .open(&path)
            .map_err(|source| Error::io("reserve owned blank disk", &path, source))?;
        drop(reserved);
        let capacity = format!("{}M", size.size_mib());
        cmd!(shell, "qemu-img create -f qcow2 {path} {capacity}")
            .run()
            .map_err(|error| Error::Tool(format!("create owned blank disk {}: {error}", path.display())))?;
        disks.push(PreparedOwnedDisk {
            path,
            serial: format!("audit-data-{index}"),
            drive_id: format!("owned_data_{index}"),
        });
    }
    Ok(disks)
}

/// Reboots attach the same prepared media; this function cannot create or replace files.
pub(crate) fn append_args(args: &mut Vec<String>, disks: &[PreparedOwnedDisk], bus: OwnedDiskBus) {
    if disks.is_empty() {
        return;
    }
    // Blank media must not displace the sole virtio CHR boot disk in firmware ordering.
    args.extend(["-global".into(), "virtio-blk-pci.bootindex=0".into()]);
    if bus == OwnedDiskBus::Sata {
        args.extend([
            "-device".into(),
            format!("ich9-ahci,id=owned_ahci,addr=0x{OWNED_DISK_CONTROLLER_PCI_SLOT:x}"),
        ]);
    }
    for (index, disk) in disks.iter().enumerate() {
        args.extend([
            "-drive".into(),
            // Forward guest trim only into the freshly reserved, private qcow2 image.
            format!(
                "file={},format=qcow2,if=none,discard=unmap,id={}",
                disk.path.display(),
                disk.drive_id
            ),
            "-device".into(),
            match bus {
                OwnedDiskBus::Sata => format!(
                    "ide-hd,discard_granularity=512,drive={},serial={},bus=owned_ahci.{index}",
                    disk.drive_id, disk.serial
                ),
                OwnedDiskBus::Nvme => format!(
                    "nvme,drive={},serial={},addr=0x{:x}",
                    disk.drive_id,
                    disk.serial,
                    OWNED_DISK_CONTROLLER_PCI_SLOT + index
                ),
            },
        ]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capacity_bounds_apply_to_rust_and_manifest_values() {
        for size in [MIN_OWNED_DISK_SIZE_MIB, MAX_OWNED_DISK_SIZE_MIB] {
            assert_eq!(OwnedDiskSize::new(size).unwrap().size_mib(), size);
        }
        for size in [0, MIN_OWNED_DISK_SIZE_MIB - 1, MAX_OWNED_DISK_SIZE_MIB + 1] {
            assert!(OwnedDiskSize::new(size).is_err());
            assert!(serde_json::from_str::<OwnedDiskSize>(&size.to_string()).is_err());
        }
    }

    #[test]
    fn disk_slots_do_not_overlap_management_or_isolated_nics() {
        for interface in 1..=usize::from(crate::MAX_ISOLATED_ETHERNET_PORTS) + 1 {
            assert!(!overlaps_link_interface(MAX_OWNED_DISKS, interface, OwnedDiskBus::Sata));
        }
        assert!(!overlaps_link_interface(0, 15, OwnedDiskBus::Sata));
        assert!(overlaps_link_interface(1, 15, OwnedDiskBus::Sata));
        assert!(!overlaps_link_interface(1, 16, OwnedDiskBus::Sata));
        assert!(overlaps_link_interface(MAX_OWNED_DISKS, 15, OwnedDiskBus::Sata));
        assert!(!overlaps_link_interface(MAX_OWNED_DISKS, 18, OwnedDiskBus::Sata));
        assert!(!overlaps_link_interface(MAX_OWNED_DISKS, 19, OwnedDiskBus::Sata));
    }

    #[test]
    fn additional_media_preserves_boot_arguments_and_has_distinct_serials() {
        let original = vec!["-drive".into(), "file=boot.qcow2,if=virtio".into()];
        let disks: Vec<_> = (0..2)
            .map(|index| PreparedOwnedDisk {
                path: PathBuf::from(format!("owned-{index}.qcow2")),
                serial: format!("audit-data-{index}"),
                drive_id: format!("owned_data_{index}"),
            })
            .collect();
        let mut first = original.clone();
        append_args(&mut first, &disks, OwnedDiskBus::Sata);
        assert_eq!(&first[..original.len()], original);
        assert!(first.iter().any(|argument| argument.contains("serial=audit-data-0")));
        assert!(first.iter().any(|argument| argument.contains("serial=audit-data-1")));
        assert!(
            first
                .iter()
                .any(|argument| argument.ends_with("serial=audit-data-0,bus=owned_ahci.0"))
        );
        assert!(
            first
                .iter()
                .any(|argument| argument.ends_with("serial=audit-data-1,bus=owned_ahci.1"))
        );
        assert!(
            first
                .iter()
                .filter(|argument| argument.contains("owned-"))
                .all(|argument| !argument.contains("boot.qcow2"))
        );
        let mut reboot = original;
        append_args(&mut reboot, &disks, OwnedDiskBus::Sata);
        assert_eq!(first, reboot);
        assert!(first.iter().any(|argument| argument == "virtio-blk-pci.bootindex=0"));
        assert_eq!(
            first
                .iter()
                .filter(|argument| argument.contains("discard=unmap"))
                .count(),
            2
        );
        assert_eq!(
            first
                .iter()
                .filter(|argument| argument.starts_with("ide-hd,discard_granularity=512,"))
                .count(),
            2
        );
    }

    #[test]
    fn nvme_media_uses_distinct_controllers_without_displacing_the_boot_disk() {
        let disks: Vec<_> = (0..MAX_OWNED_DISKS)
            .map(|index| PreparedOwnedDisk {
                path: PathBuf::from(format!("owned-{index}.qcow2")),
                serial: format!("audit-data-{index}"),
                drive_id: format!("owned_data_{index}"),
            })
            .collect();
        let original = vec!["-drive".into(), "file=boot.qcow2,if=virtio".into()];
        let mut args = original.clone();
        append_args(&mut args, &disks, OwnedDiskBus::Nvme);
        assert_eq!(&args[..original.len()], original);
        assert!(args.iter().any(|arg| arg == "virtio-blk-pci.bootindex=0"));
        assert!(!args.iter().any(|arg| arg.contains("owned_ahci")));
        for index in 0..MAX_OWNED_DISKS {
            assert!(args.iter().any(|arg| arg
                == &format!(
                    "nvme,drive=owned_data_{index},serial=audit-data-{index},addr=0x{:x}",
                    OWNED_DISK_CONTROLLER_PCI_SLOT + index
                )));
            assert!(overlaps_link_interface(MAX_OWNED_DISKS, 15 + index, OwnedDiskBus::Nvme));
        }
        for interface in [1, 2, 14, 19] {
            assert!(!overlaps_link_interface(MAX_OWNED_DISKS, interface, OwnedDiskBus::Nvme));
        }
        assert!(!overlaps_link_interface(0, 15, OwnedDiskBus::Nvme));
    }

    #[test]
    fn existing_media_is_rejected_without_overwriting_it() {
        let directory = std::env::temp_dir().join(format!("chr-owned-disk-reservation-{}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("owned.owned-data-0.qcow2");
        let sentinel = b"existing media must survive";
        std::fs::write(&path, sentinel).unwrap();
        let shell = Shell::new().unwrap();
        let result = prepare(&directory, "owned", &[OwnedDiskSize::new(64).unwrap()], &shell);
        assert!(result.is_err());
        assert_eq!(std::fs::read(&path).unwrap(), sentinel);
        std::fs::remove_dir_all(directory).unwrap();
    }
}
