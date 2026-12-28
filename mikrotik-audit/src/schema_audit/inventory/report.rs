// SPDX-License-Identifier: MIT OR Apache-2.0

//! Command-surface coverage reports; raw response values are never retained.

use std::collections::BTreeSet;

use serde::Deserialize;
use serde::Serialize;

/// How much of this version's console tree was discovered locally.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DiscoveryStatus {
    /// The exposed tree was traversed without errors or limits.
    Complete,
    /// A complete command tree from a prior audit of the exact catalog version was reused.
    Reused,
    /// Neither API inspection nor local console help yielded a command tree.
    Unsupported,
    /// An inspection failed or traversal reached a configured bound.
    Incomplete,
}

/// How a command path entered the inventory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CommandOrigin {
    /// Reported by this guest's API inspection or local serial console help.
    Discovered,
    /// A known typed endpoint or a path discovered on another version.
    Candidate,
    /// Explicitly configured by the scenario bootstrap.
    Fixture,
}

/// How a command was exercised in this run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CommandExercise {
    /// Successful metadata requests used to discover the command tree.
    Inspected {
        /// Number of successful metadata API calls.
        requests: usize,
    },
    /// Successful fixture calls; proves only those particular argument combinations.
    Bootstrap {
        /// Number of successfully applied fixture calls.
        calls: usize,
    },
    /// A read command completed, possibly with zero rows.
    Read {
        /// Number of reply records or nonempty scalar completion sentences.
        rows: usize,
    },
    /// A bounded stream was sampled and cancelled or completed.
    Sampled {
        /// Number of observed stream records.
        rows: usize,
    },
    /// A mutation succeeded against a disposable fixture row.
    ProbedMutation {
        /// Whether a follow-up print confirmed the row's expected state.
        assertions: usize,
    },
    /// An expected negative response was checked against explicit command metadata and unchanged fixture rows.
    CheckedRejection {
        /// Number of checked grammar, trap, and unchanged-state postconditions.
        assertions: usize,
    },
    /// Accepted command with an explicitly verified lack of state changes, distinct from a mutation.
    CheckedNoOp {
        /// Number of checked completion, scalar, and unchanged-row postconditions.
        assertions: usize,
    },
    /// The attempted read failed; it supplies no successful field evidence.
    Failed(CommandFailure),
    /// A command or its parent directory was explicitly rejected by this guest's binary API.
    Unavailable(CommandFailure),
    /// A terminal editor action exposed by console discovery, with no finite
    /// binary API response or configuration value to assert.
    ConsoleOnly,
    /// Requires arguments, live state, hardware, or a separate lifecycle fixture.
    NeedsFixture(FixtureRequirement),
}

/// Why a discovered command cannot be exercised by an automatic finite read probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FixtureRequirement {
    /// A collection must contain a row before an item-specific read is possible.
    PopulatedRow,
    /// A readable property or other required argument could not be inferred.
    Arguments,
    /// Mutation needs a deliberate configuration, dependency and assertion.
    Configuration,
    /// Reboot, reset, formatting or installation needs a separate disposable lifecycle.
    Lifecycle,
    /// Needs controlled network peers or generated traffic.
    PeerOrTraffic,
    /// Console interaction or bounded streaming arguments are required.
    InteractiveOrStreaming,
    /// Hardware-specific command with no portable CHR fixture.
    Hardware,
}

/// Structured failure category for metadata and raw endpoint probes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CommandFailureKind {
    /// Command deadline exceeded.
    Timeout,
    /// Login was rejected.
    Authentication,
    /// Insufficient privileges.
    Permission,
    /// Menu or command is unavailable.
    Unsupported,
    /// Network or binary API protocol failure.
    Transport,
    /// Metadata does not match the discovery model.
    Decoding,
    /// A getter completed without returning a scalar `ret` value.
    MissingScalar,
    /// A getter returned a different wire rendering from `print`.
    ValueMismatch,
    /// Other `RouterOS` trap or fatal response.
    Trap,
    /// Discovery stopped at its traversal bound.
    TraversalLimit,
}

/// Outcome of one named `get` property probe; values are never serialized.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PropertyProbeFailure {
    /// Property requested with `value-name`.
    pub property: String,
    /// Failure category, including missing or differently rendered scalar data.
    pub kind: CommandFailureKind,
}

/// One writable argument that could not be reapplied to a configured fixture row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArgumentProbeFailure {
    /// `RouterOS` argument name, without its value.
    pub argument: String,
    /// Failure category from the call or its read-back assertion.
    pub kind: CommandFailureKind,
}

/// One exact command or inspection request that failed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandFailure {
    /// API command; inspection requests also identify their path and request kind.
    pub command: String,
    /// Failure category.
    pub kind: CommandFailureKind,
    /// Diagnostic without raw response rows.
    pub message: String,
}

/// Discovery and execution evidence for one command path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandCoverage {
    /// Absolute binary API command path.
    pub command: String,
    /// Local discovery versus a borrowed or fixture path.
    pub origin: CommandOrigin,
    /// Successfully applied scenario calls, retained even when a read probe also ran.
    #[serde(default)]
    pub bootstrap_calls: usize,
    /// Successful scenario assertions on this exact command's response.
    /// A configured call without an assertion supplies no value postcondition.
    #[serde(default)]
    pub assertions: usize,
    /// Command arguments exposed by API inspection or serial console help.
    pub arguments: BTreeSet<String>,
    /// Readable property candidates from the menu's `get,value-name` syntax.
    pub readable_properties: BTreeSet<String>,
    /// Fields that the local CLI advertises for `unset value-name`.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub unsettable_properties: BTreeSet<String>,
    /// Rust response model, if the snapshot collector has one.
    #[serde(
        default,
        deserialize_with = "crate::schema_audit::model_paths::optional",
        serialize_with = "crate::schema_audit::model_paths::write_optional"
    )]
    pub model: Option<String>,
    /// Field names declared by that model's deserializer, including aliases.
    pub modeled_fields: BTreeSet<String>,
    /// Field names actually returned by the raw read probe.
    pub observed_fields: BTreeSet<String>,
    /// Properties whose `get` call returned a scalar, irrespective of rendering.
    #[serde(default)]
    pub returned_properties: BTreeSet<String>,
    /// Properties whose `get` call returned the value printed for the same row.
    #[serde(default)]
    pub verified_properties: BTreeSet<String>,
    /// Writable arguments verified through readback or explicit fixture-state postconditions.
    #[serde(default)]
    pub verified_arguments: BTreeSet<String>,
    /// Arguments explicitly rejected as unknown while the selected fixture and peers remained unchanged.
    /// These establish negative API contracts, not accepted writable configuration.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub rejected_arguments: BTreeSet<String>,
    /// Arguments that could not be reapplied or verified on a configured row.
    #[serde(default)]
    pub argument_failures: Vec<ArgumentProbeFailure>,
    /// Advertised properties that could not be verified on a populated row.
    #[serde(default)]
    pub property_failures: Vec<PropertyProbeFailure>,
    /// Candidate readable properties absent from the response model; requires review.
    pub unmodeled_properties: BTreeSet<String>,
    /// Model fields not returned in this guest's read probe, including unused aliases.
    pub unobserved_model_fields: BTreeSet<String>,
    /// Exact evidence, including unsuccessful and unattempted commands.
    pub exercise: CommandExercise,
}

/// One disposable guest's command and response-field coverage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandInventory {
    /// Router identity from the scenario manifest.
    pub router: String,
    /// Guest version.
    pub router_os_version: String,
    /// Completeness of local metadata discovery, independently of exercise coverage.
    pub discovery: DiscoveryStatus,
    /// Metadata failures that prevent an exhaustive local inventory.
    pub discovery_failures: Vec<CommandFailure>,
    /// Command entries sorted by absolute path.
    pub commands: Vec<CommandCoverage>,
}
