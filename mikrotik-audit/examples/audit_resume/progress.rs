// SPDX-License-Identifier: MIT OR Apache-2.0

//! Refresh only the generated portion of the checked-in coverage report.

use std::fs;
use std::io;
use std::path::Path;

use mikrotik_audit::schema_audit::checkpoint::atomic_write;
use mikrotik_qemu_runner::ROUTEROS_VERSIONS;

use super::matrix::Counts;
use super::matrix::Plan;

/// Start of the generated Markdown block.
const START: &str = "<!-- chr-progress:start -->";
/// End of the generated Markdown block.
const END: &str = "<!-- chr-progress:end -->";

/// Format counts in groups of three digits for the Markdown table.
fn number(value: usize) -> String {
    if value < 1000 {
        return value.to_string();
    }
    format!("{},{:03}", number(value / 1000), value % 1000)
}

/// Align version labels left and numeric cells right in the Markdown source.
fn row(label: &str, counts: Option<&Counts>) -> String {
    let [verified, unavailable, open, missing, total, resolved] = match counts {
        Some(counts) => [
            number(counts.verified),
            number(counts.unavailable),
            number(counts.open),
            number(counts.missing),
            number(counts.total),
            counts.percent(),
        ],
        None => ["—", "—", "—", "—", "—", "Pending"].map(String::from),
    };
    format!(
        "| {label:<9} | {verified:>8} | {unavailable:>11} | {open:>7} | {missing:>7} | {total:>7} | {resolved:>8} |"
    )
}

/// Keep catalog order, including releases that have no denominator yet.
pub(super) fn render(plan: &Plan, original: &str) -> io::Result<String> {
    let invalid = || io::Error::other("expected one CHR progress block");
    let (before, rest) = original.split_once(START).ok_or_else(invalid)?;
    let (block, after) = rest.split_once(END).ok_or_else(invalid)?;
    if before.contains(END) || block.contains(START) || after.contains(START) || after.contains(END) {
        return Err(invalid());
    }
    let mut lines = vec![
        format!(
            "**CHR command coverage is {} resolved across {} of {} releases.**",
            plan.counts.percent(),
            plan.inventories,
            ROUTEROS_VERSIONS.len()
        ),
        String::new(),
        "| RouterOS  | Verified | Unavailable |    Open | Missing |   Total | Resolved |".into(),
        "| :-------- | -------: | ----------: | ------: | ------: | ------: | -------: |".into(),
    ];
    for release in ROUTEROS_VERSIONS {
        let version = release.as_str();
        lines.push(row(version, plan.by_version.get(version)));
    }
    lines.push(row("**Total**", Some(&plan.counts)));
    Ok(format!("{before}{START}\n\n{}\n\n{END}{after}", lines.join("\n")))
}

/// Leave timestamps unchanged when the saved report is already current.
pub(super) fn update(plan: &Plan) -> io::Result<()> {
    let path = Path::new("doc/CHR_COVERAGE_PROGRESS.md");
    let original = fs::read_to_string(path)?;
    let updated = render(plan, &original)?;
    if original != updated {
        atomic_write(path, updated.as_bytes())?;
    }
    Ok(())
}
