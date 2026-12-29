// SPDX-License-Identifier: MIT OR Apache-2.0

//! Store identical evidence once, with the exact releases that produced it.
//! Expand before comparing baselines so every regression check remains release-specific.

use core::mem;
use std::collections::BTreeMap;

use serde::Deserialize;
use serde::Deserializer;
use serde::Serialize;
use serde::Serializer;
use serde::de::Error as _;
use serde::ser::Error as _;

use super::SchemaFieldObservation;
use super::command_baseline::CommandEvidence;

/// The complete row, with its version removed, is the grouping key. New evidence
/// fields therefore participate in equality without a separate list of keys.
pub(super) trait BaselineRow: Clone + Ord {
    /// Release stored in the group's version list during serialization.
    fn version(&mut self) -> &mut String;
}

impl BaselineRow for CommandEvidence {
    fn version(&mut self) -> &mut String {
        &mut self.router_os_version
    }
}

impl BaselineRow for SchemaFieldObservation {
    fn version(&mut self) -> &mut String {
        &mut self.router_os_version
    }
}

/// Exact releases that share one command or field observation.
#[derive(Serialize, Deserialize)]
struct Group<T> {
    /// Releases listed independently of the current catalog.
    versions: Vec<String>,
    /// All evidence except the release identifier.
    #[serde(flatten)]
    evidence: T,
}

/// Group matching rows in deterministic command and release order.
pub(super) fn serialize<S: Serializer, T: BaselineRow + Serialize>(
    rows: &[T],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    let mut groups = BTreeMap::<T, Vec<String>>::new();
    for mut row in rows.iter().cloned() {
        let version = mem::take(row.version());
        if version.is_empty() {
            return Err(S::Error::custom("missing baseline release"));
        }
        groups.entry(row).or_default().push(version);
    }
    serializer.collect_seq(groups.into_iter().map(|(evidence, mut versions)| {
        versions.sort_unstable();
        Group { versions, evidence }
    }))
}

/// Restore the version-first ordering used by baseline comparisons.
pub(super) fn deserialize<'de, D: Deserializer<'de>, T: BaselineRow + Deserialize<'de>>(
    deserializer: D,
) -> Result<Vec<T>, D::Error> {
    let groups = Vec::<Group<T>>::deserialize(deserializer)?;
    let mut rows = Vec::new();
    for Group { versions, mut evidence } in groups {
        if versions.is_empty() || versions.iter().any(String::is_empty) || !evidence.version().is_empty() {
            return Err(D::Error::custom("expected explicit baseline releases in versions"));
        }
        for version in versions {
            let mut row = evidence.clone();
            *row.version() = version;
            rows.push(row);
        }
    }
    rows.sort_unstable();
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::super::CommandEvidenceBaseline;
    use super::super::SchemaFieldBaseline;

    #[test]
    fn only_identical_evidence_shares_releases() {
        let source = json!({
            "format": 4,
            "entries": [
                {"versions": ["7.24.5", "6.49.22"], "command": "/ip/address/get",
                 "returned_properties": ["address"], "verified_properties": [], "kinds": ["FiniteRead"]},
                {"versions": ["7.20.7"], "command": "/ip/address/get",
                 "returned_properties": ["address"], "verified_properties": ["address"], "kinds": ["FiniteRead"]}
            ]
        });
        let baseline: CommandEvidenceBaseline = serde_json::from_value(source).unwrap();
        assert_eq!(baseline.entries.len(), 3);
        assert_eq!(baseline.entries[1].router_os_version, "7.20.7");
        assert!(baseline.entries[1].verified_properties.contains("address"));
        assert!(baseline.entries[0].verified_properties.is_empty());
        assert!(baseline.entries[2].verified_properties.is_empty());

        let saved = serde_json::to_value(&baseline).unwrap();
        assert_eq!(saved["entries"].as_array().unwrap().len(), 2);
        assert_eq!(saved["entries"][0]["versions"], json!(["6.49.22", "7.24.5"]));
        assert_eq!(
            serde_json::from_value::<CommandEvidenceBaseline>(saved).unwrap(),
            baseline
        );
    }

    #[test]
    fn field_groups_require_explicit_releases() {
        let mut source = json!({
            "format": 2,
            "observations": [
                {"versions": ["6.49.22", "7.24.5"], "command": "/ip/address/print",
                 "model": "ip.address", "fields": ["address"]}
            ]
        });
        let baseline: SchemaFieldBaseline = serde_json::from_value(source.clone()).unwrap();
        assert_eq!(baseline.observations.len(), 2);
        assert_eq!(serde_json::to_value(&baseline).unwrap(), source);
        for invalid in [json!([]), json!([""]), json!(null)] {
            source["observations"][0]["versions"] = invalid;
            assert!(serde_json::from_value::<SchemaFieldBaseline>(source.clone()).is_err());
        }
    }
}
