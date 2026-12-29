// SPDX-License-Identifier: MIT OR Apache-2.0

//! Inspect multiple legacy property grammars per owned local CHR boot.

use std::env::args_os;
use std::error::Error;
use std::io;

use mikrotik_audit::schema_audit::inspect_serial_unset_grammars;
use mikrotik_qemu_runner::ScenarioConfig;
use serde_json::json;

/// Run one bounded local console inspection without remote host access.
fn main() -> Result<(), Box<dyn Error>> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(run())
}

/// The explicit manifest and literal menu paths are positional arguments.
async fn run() -> Result<(), Box<dyn Error>> {
    let mut arguments = args_os().skip(1);
    let manifest = arguments.next().ok_or_else(|| {
        io::Error::other("usage: inspect_serial_unset_grammar <single-guest.toml> </menu> [</menu> ...]")
    })?;
    let menus = arguments
        .map(|path| {
            path.into_string()
                .map_err(|_| io::Error::other("console menu paths must be UTF-8"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let config = ScenarioConfig::read(manifest)?;
    let grammar = inspect_serial_unset_grammars(&config, menus).await?;
    println!(
        "{}",
        json!({"router_os_version": config.devices[0].version.as_str(), "unset_completions": grammar})
    );
    Ok(())
}
