// SPDX-License-Identifier: MIT OR Apache-2.0

//! Populate the local cache with every CHR image used by the version catalog.

use std::io;

use mikrotik_common::logging::init_tracing;
use mikrotik_qemu_runner::Result;
use tracing::Level;

fn main() -> Result<()> {
    init_tracing(Level::INFO).map_err(io::Error::other)?;
    mikrotik_qemu_runner::audit::cache_catalog_images()
}
