// SPDX-License-Identifier: MIT OR Apache-2.0

//! Write the per-run scenario report.

use std::fs;
use std::path::Path;

use super::Error;
use super::PreparedRouter;
use super::Result;
use super::SCENARIO_REPORT_FILENAME;
use super::ScenarioConfig;

/// Write the planned scenario/runtime target report before QEMU starts.
pub(super) fn write_scenario_report(run_dir: &Path, config: &ScenarioConfig, routers: &[PreparedRouter]) -> Result<()> {
    let mut lines = vec![
        "scenario,routers,links,index,router,version,host_arch,guest_arch,accelerator,qemu_system,api_port,http_port,bootstrap_commands".to_owned(),
    ];

    for router in routers {
        lines.push(
            [
                csv_field(&config.name),
                config.devices.len().to_string(),
                config.links.len().to_string(),
                router.index.to_string(),
                csv_field(&router.config.name),
                csv_field(router.config.version.as_str()),
                format!("{:?}", router.target.host_arch()),
                format!("{:?}", router.target.guest_arch),
                csv_field(router.target.accelerator_name()),
                csv_field(&router.qemu_system),
                router.api_port.to_string(),
                router.http_port.to_string(),
                router.config.bootstrap.len().to_string(),
            ]
            .join(","),
        );
    }

    let path = run_dir.join(SCENARIO_REPORT_FILENAME);
    fs::write(&path, format!("{}\n", lines.join("\n")))
        .map_err(|source| Error::io("write scenario report", path, source))?;
    Ok(())
}

/// Escape a value for the CSV report format.
pub(super) fn csv_field(value: &str) -> String {
    if value.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_owned()
    }
}
