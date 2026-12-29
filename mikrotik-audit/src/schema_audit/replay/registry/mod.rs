// SPDX-License-Identifier: MIT OR Apache-2.0

//! Endpoint/model registry from the concrete response model documentation.
#![allow(
    clippy::too_many_lines,
    reason = "Section registrations are declarative endpoint/type tables with no control flow"
)]
mod interface;
mod ip;
mod queue;
mod routing;
mod service;
mod snmp;
mod system;
mod tool;
mod user;
use core::any::type_name;
use std::collections::HashMap;
use std::sync::LazyLock;

use mikrotik_common::row::Row;
use serde::de::DeserializeOwned;

use super::DecodedFields;
/// Strict concrete-model decoder shared by capture registration and replay.
type Decoder = fn(&Row) -> Result<DecodedFields, String>;

/// Each persisted identifier is explicit and independent of private Rust module paths.
struct Entry {
    /// Exact command on the wire.
    command: &'static str,
    /// Concrete in-memory type used by the decoder.
    model: &'static str,
    /// Stable spelling used in saved evidence.
    id: &'static str,
    /// Strict decoder for this concrete type.
    decode: Decoder,
}

/// Couple the type name to its decoder at registration time.
fn entry<T: DeserializeOwned>(command: &'static str, id: &'static str) -> Entry {
    Entry {
        command,
        model: type_name::<T>(),
        id,
        decode: super::decode::<T>,
    }
}

/// Index exact pairs without losing ambiguous command-only matches.
#[derive(Default)]
struct Registry {
    /// Commands can return several different concrete models.
    commands: HashMap<&'static str, Vec<Entry>>,
    /// Runtime type to stable identifier.
    ids: HashMap<&'static str, &'static str>,
    /// Stable identifier to runtime type.
    models: HashMap<&'static str, &'static str>,
}

/// Shared lookup tables initialized once per process.
static REGISTRY: LazyLock<Registry> = LazyLock::new(|| {
    let mut entries = Vec::new();
    entries.extend(interface::entries());
    entries.extend(ip::entries());
    entries.extend(queue::entries());
    entries.extend(routing::entries());
    entries.extend(service::entries());
    entries.extend(snmp::entries());
    entries.extend(system::entries());
    entries.extend(tool::entries());
    entries.extend(user::entries());
    let mut registry = Registry::default();
    for item in entries {
        registry.ids.insert(item.model, item.id);
        registry.models.insert(item.id, item.model);
        registry.commands.entry(item.command).or_default().push(item);
    }
    registry
});

/// Persist registered models by stable ID, preserving unknown names for diagnostics.
pub(in crate::schema_audit) fn persisted(model: &str) -> &str {
    REGISTRY.ids.get(model).copied().unwrap_or(model)
}

/// Resolve stable IDs before historical Rust path migration.
pub(in crate::schema_audit) fn resolve(id: &str) -> Option<&'static str> {
    REGISTRY.models.get(id).copied()
}

/// Match only concrete models belonging to the specified endpoint.
fn candidates(command: &str) -> &[Entry] {
    REGISTRY.commands.get(command).map_or(&[], Vec::as_slice)
}

/// Require an exact registered command/model pair before writing a capture.
pub(super) fn known(command: &str, model: &str) -> bool {
    candidates(command).iter().any(|entry| entry.model == model)
}

/// Select an unambiguous concrete decoder without allocating a temporary list.
pub(super) fn decode(command: &str, model: &str, row: &Row) -> Result<DecodedFields, String> {
    let mut matches = candidates(command)
        .iter()
        .filter(|item| model.is_empty() || item.model == model);
    match (matches.next(), matches.next()) {
        (Some(entry), None) => (entry.decode)(row),
        (None, _) => Err(format!("unknown endpoint/model: {command} {model}")),
        _ => Err(format!("ambiguous endpoint {command}; specify its concrete model")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stable_model_ids_round_trip_for_every_registration() {
        for item in REGISTRY.commands.values().flatten() {
            assert_eq!(persisted(item.model), item.id);
            assert_eq!(resolve(item.id), Some(item.model));
            assert!(known(item.command, item.model));
        }
        assert!(resolve("unknown.address").is_none());
    }
}
