// SPDX-License-Identifier: MIT OR Apache-2.0

//! Refresh saved native field metadata using strict capture replay, without execution credit.

use std::error::Error;
use std::fs;
use std::io;
use std::path::PathBuf;

use argh::FromArgs;
use mikrotik_audit::schema_audit::SchemaAuditReport;
use mikrotik_audit::schema_audit::checkpoint::atomic_write;
use mikrotik_audit::schema_audit::replay::ReconciledFields;
use mikrotik_audit::schema_audit::replay::ReplayReport;
use mikrotik_audit::schema_audit::replay::read_captures;
use mikrotik_audit::schema_audit::replay::reconcile_fields;
use mikrotik_audit::schema_audit::replay::replay;
use serde::Serialize;

/// Reconcile only field metadata and preserve every saved command execution state.
#[derive(FromArgs)]
struct Args {
    /// original native schema report, retained unchanged
    #[argh(option)]
    report: PathBuf,
    /// original sanitized native capture corpus
    #[argh(option)]
    captures: PathBuf,
    /// refreshed schema report destination
    #[argh(option)]
    output: PathBuf,
    /// replay failures, synthetic fields, and retired field-mismatch ledger
    #[argh(option)]
    diagnostics: PathBuf,
}

/// Field names and replay outcomes retain partial failures alongside repairs.
#[derive(Serialize)]
struct Diagnostics {
    /// Source native report.
    report: PathBuf,
    /// Source native captures.
    captures: PathBuf,
    /// Strict passing and failing rows, including synthetic-field markers.
    replay: ReplayReport,
    /// Exact version/command/model field mismatches that were repaired.
    reconciled_fields: Vec<ReconciledFields>,
}

/// Save partial evidence before reporting any remaining replay mismatch.
fn main() -> Result<(), Box<dyn Error>> {
    let args: Args = argh::from_env();
    if args.output == args.report
        || args.output == args.captures
        || args.diagnostics == args.report
        || args.diagnostics == args.captures
        || args.output == args.diagnostics
    {
        return Err(io::Error::other("sources and destinations must be distinct").into());
    }
    let mut report: SchemaAuditReport = serde_json::from_slice(&fs::read(&args.report)?)?;
    let captures = read_captures(&args.captures)?;
    if captures.is_empty() {
        return Err(io::Error::other("capture corpus is empty").into());
    }
    let replay = replay(&captures);
    let reconciled_fields = reconcile_fields(&mut report, &replay);
    let failures = replay.failures.len();
    let diagnostics = Diagnostics {
        report: args.report,
        captures: args.captures,
        replay,
        reconciled_fields,
    };
    atomic_write(&args.diagnostics, &serde_json::to_vec_pretty(&diagnostics)?)?;
    atomic_write(&args.output, &serde_json::to_vec_pretty(&report)?)?;
    println!(
        "{} field observations reconciled; {failures} replay failures; no execution states changed",
        diagnostics.reconciled_fields.len()
    );
    if failures > 0 {
        return Err(io::Error::other("partial replay mismatches remain; see diagnostics").into());
    }
    Ok(())
}
