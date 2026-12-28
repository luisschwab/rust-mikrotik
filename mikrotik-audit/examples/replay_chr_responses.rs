// SPDX-License-Identifier: MIT OR Apache-2.0

//! Offline strict replay of sanitized CHR response captures.

use std::error::Error;
use std::io;
use std::path::PathBuf;

use argh::FromArgs;
use mikrotik_audit::schema_audit::checkpoint::atomic_write;
use mikrotik_audit::schema_audit::replay::read_captures;
use mikrotik_audit::schema_audit::replay::replay;

/// Replay response models without booting QEMU or crediting command execution.
#[derive(FromArgs)]
struct Args {
    /// sanitized JSON array or JSONL capture corpus
    #[argh(option)]
    input: PathBuf,
    /// offline diagnostics JSON destination
    #[argh(option)]
    output: PathBuf,
}

/// Replay the full corpus and write diagnostics before returning failure.
fn main() -> Result<(), Box<dyn Error>> {
    let args: Args = argh::from_env();
    let captures = read_captures(&args.input)?;
    if captures.is_empty() {
        return Err(io::Error::other("capture corpus is empty").into());
    }
    let report = replay(&captures);
    atomic_write(&args.output, &serde_json::to_vec_pretty(&report)?)?;
    println!(
        "{} rows passed; {} failures; {} synthetic fields",
        report.passed_rows,
        report.failures.len(),
        report.synthetic_fields.len()
    );
    if !report.failures.is_empty() {
        return Err(io::Error::other("offline response mismatches; see diagnostics").into());
    }
    Ok(())
}
