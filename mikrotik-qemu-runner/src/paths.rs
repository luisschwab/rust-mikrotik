// SPDX-License-Identifier: MIT OR Apache-2.0

//! Per-run state and socket directory allocation.

use std::env;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use std::path::PathBuf;
use std::process::id;
use std::sync::atomic::Ordering;
use std::time::SystemTime;
use std::time::UNIX_EPOCH;

use super::CACHE_DIR;
use super::Error;
use super::RUNS_DIR;
use super::Result;
use super::SOCKET_DIR_SEQUENCE;
use crate::chr::IMAGES_DIR;

/// Create persistent image and per-run state directories.
pub(super) fn prepare_state_dirs(root: &Path) -> Result<()> {
    for path in [root.join(CACHE_DIR), root.join(IMAGES_DIR), root.join(RUNS_DIR)] {
        fs::create_dir_all(&path).map_err(|source| Error::io("create QEMU runner state directory", path, source))?;
    }
    Ok(())
}

/// Create and return a unique run directory for this scenario invocation.
pub(super) fn run_dir(root: &Path, scenario_name: &str) -> Result<PathBuf> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| Error::Tool(format!("read system time for run directory: {error}")))?;
    let timestamp = format!("{}-{:09}", elapsed.as_secs(), elapsed.subsec_nanos());
    for collision in 0..100_u8 {
        let suffix = if collision == 0 {
            String::new()
        } else {
            format!("-{collision}")
        };
        let path = root.join(RUNS_DIR).join(format!("{timestamp}-{scenario_name}{suffix}"));
        match fs::create_dir(&path) {
            Ok(()) => return Ok(path),
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
            Err(source) => return Err(Error::io("create scenario run directory", path, source)),
        }
    }
    Err(Error::Tool(format!(
        "could not create a unique timestamped run directory for scenario `{scenario_name}`"
    )))
}

/// Create a unique, short path for QEMU Unix sockets without touching another run.
pub(super) fn socket_dir() -> Result<PathBuf> {
    // Unix socket paths have a small fixed limit (104 bytes on macOS). A PID
    // and sequence fit under the host temp directory, while create_dir's
    // atomic failure on collision protects concurrent processes and stale runs.
    for _ in 0..1_000 {
        let sequence = SOCKET_DIR_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let path = env::temp_dir().join(format!("mqr-{:x}-{sequence:x}", id()));
        match fs::create_dir(&path) {
            Ok(()) => return Ok(path),
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
            Err(source) => return Err(Error::io("create QEMU socket directory", &path, source)),
        }
    }
    Err(Error::Tool(
        "could not allocate a unique QEMU socket directory".to_owned(),
    ))
}
