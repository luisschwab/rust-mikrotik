// SPDX-License-Identifier: MIT OR Apache-2.0

//! Require actual response rows for modeled menus populated by bootstrap.

use std::collections::BTreeSet;

use mikrotik_client::commands::PrintCommand;
use mikrotik_qemu_runner::MikrotikDConfig;
use serde::Deserialize;
use serde::Serialize;

use super::SchemaAuditReport;

/// Why a configured endpoint could not validate its response model.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum SchemaCoverageFailureKind {
    /// The print succeeded but returned no rows.
    Empty,
    /// No successfully decoded response was recorded (including endpoint failures).
    Unavailable,
}

/// Missing response evidence for a modeled menu explicitly configured by a fixture.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SchemaCoverageFailure {
    /// Version of the configured guest.
    pub router_os_version: String,
    /// Exact print command whose rows are required.
    pub command: String,
    /// Whether the endpoint was empty or unavailable.
    pub kind: SchemaCoverageFailureKind,
}

impl SchemaAuditReport {
    /// Merge a second typed collection after a configured endpoint failed to
    /// return rows. A successful retry supplies evidence; an unchanged gap is
    /// recomputed instead of retaining a stale first-attempt failure.
    pub(super) fn merge_configured_retry(&mut self, retry: Self, config: &MikrotikDConfig) {
        self.coverage_failures.clear();
        self.merge(retry);
        self.check_configured_endpoints(config);
    }

    /// Check each modeled menu that the bootstrap explicitly adds to or modifies.
    ///
    /// Hardware-only and unconfigured dynamic menus are not required. A missing
    /// optional menu is a failure here when its configuration just succeeded:
    /// silently accepting it would let the fixture claim untested type coverage.
    pub(super) fn check_configured_endpoints(&mut self, config: &MikrotikDConfig) {
        let known = PrintCommand::all()
            .into_iter()
            .map(PrintCommand::as_path)
            .collect::<BTreeSet<_>>();
        let configured = config
            .bootstrap
            .iter()
            .filter_map(|command| {
                command
                    .command
                    .strip_suffix("/add")
                    .or_else(|| command.command.strip_suffix("/set"))
            })
            .map(|menu| format!("{menu}/print"))
            .filter(|command| known.contains(command.as_str()))
            .collect::<BTreeSet<_>>();
        let version = config.version.as_str();
        for command in configured {
            let observation = self
                .observations
                .iter()
                .find(|observation| observation.router_os_version == version && observation.command == command);
            let kind = match observation {
                Some(observation) if !observation.observed_fields.is_empty() => continue,
                Some(_) => SchemaCoverageFailureKind::Empty,
                None => SchemaCoverageFailureKind::Unavailable,
            };
            self.coverage_failures.push(SchemaCoverageFailure {
                router_os_version: version.to_owned(),
                command,
                kind,
            });
        }
        self.coverage_failures.sort();
        self.coverage_failures.dedup();
    }
}

#[cfg(test)]
mod tests {
    use mikrotik_qemu_runner::RouterCommand;

    use super::*;
    use crate::schema_audit::SchemaObservation;

    #[test]
    fn configured_menus_require_nonempty_evidence_for_the_same_version() {
        let config = MikrotikDConfig::new("audit")
            .with_bootstrap(RouterCommand::new("/interface/bridge/add"))
            .with_bootstrap(RouterCommand::new("/interface/bridge/add"))
            .with_bootstrap(RouterCommand::new("/ip/dns/set"))
            .with_bootstrap(RouterCommand::new("/ip/arp/add"))
            // Newly modeled queue rows must also supply field evidence.
            .with_bootstrap(RouterCommand::new("/queue/simple/add"));
        let mut report = SchemaAuditReport {
            observations: vec![
                SchemaObservation {
                    router_os_version: config.version.as_str().to_owned(),
                    command: "/interface/bridge/print".to_owned(),
                    model: "Bridge".to_owned(),
                    observed_fields: BTreeSet::from(["name".to_owned()]),
                    ignored_fields: BTreeSet::new(),
                    modeled_fields: BTreeSet::new(),
                },
                SchemaObservation {
                    router_os_version: config.version.as_str().to_owned(),
                    command: "/ip/dns/print".to_owned(),
                    model: "Dns".to_owned(),
                    observed_fields: BTreeSet::new(),
                    ignored_fields: BTreeSet::new(),
                    modeled_fields: BTreeSet::new(),
                },
                SchemaObservation {
                    router_os_version: "6.49.10".to_owned(),
                    command: "/ip/arp/print".to_owned(),
                    model: "ArpEntry".to_owned(),
                    observed_fields: BTreeSet::from(["address".to_owned()]),
                    ignored_fields: BTreeSet::new(),
                    modeled_fields: BTreeSet::new(),
                },
            ],
            ..SchemaAuditReport::default()
        };
        report.check_configured_endpoints(&config);
        assert!(!report.is_clean());
        assert_eq!(report.coverage_failures.len(), 3);
        assert_eq!(report.coverage_failures[0].command, "/ip/arp/print");
        assert_eq!(report.coverage_failures[0].kind, SchemaCoverageFailureKind::Unavailable);
        assert_eq!(report.coverage_failures[1].command, "/ip/dns/print");
        assert_eq!(report.coverage_failures[1].kind, SchemaCoverageFailureKind::Empty);
        assert_eq!(report.coverage_failures[2].command, "/queue/simple/print");
        assert_eq!(report.coverage_failures[2].kind, SchemaCoverageFailureKind::Unavailable);
        assert!(report.format_problems().contains("/ip/dns/print"));
        report.merge(report.clone());
        assert_eq!(report.coverage_failures.len(), 3);
    }

    #[test]
    fn removed_rows_still_require_typed_evidence_from_before_removal() {
        let config = MikrotikDConfig::new("audit")
            .with_bootstrap(RouterCommand::new("/interface/ovpn-client/add"))
            .with_bootstrap(RouterCommand::new("/interface/ovpn-client/remove"));
        let observation = SchemaObservation {
            router_os_version: config.version.as_str().to_owned(),
            command: "/interface/ovpn-client/print".to_owned(),
            model: "OvpnClientInterface".to_owned(),
            observed_fields: BTreeSet::new(),
            ignored_fields: BTreeSet::new(),
            modeled_fields: BTreeSet::from(["name".to_owned(), "disabled".to_owned()]),
        };
        let mut final_snapshot = SchemaAuditReport {
            observations: vec![observation.clone()],
            ..SchemaAuditReport::default()
        };
        final_snapshot.check_configured_endpoints(&config);
        assert_eq!(
            final_snapshot.coverage_failures[0].kind,
            SchemaCoverageFailureKind::Empty
        );
        let mut intermediate = observation;
        intermediate.observed_fields = BTreeSet::from(["name".to_owned(), "disabled".to_owned()]);
        final_snapshot.merge_configured_retry(
            SchemaAuditReport {
                observations: vec![intermediate],
                ..SchemaAuditReport::default()
            },
            &config,
        );
        assert!(final_snapshot.is_clean());
        assert_eq!(final_snapshot.observations[0].observed_fields.len(), 2);
    }

    #[test]
    fn retry_can_recover_a_transient_configured_read_without_erasing_evidence() {
        let config = MikrotikDConfig::new("audit").with_bootstrap(RouterCommand::new("/ip/ssh/set"));
        let mut report = SchemaAuditReport::default();
        report.check_configured_endpoints(&config);
        assert_eq!(report.coverage_failures.len(), 1);
        report.merge_configured_retry(SchemaAuditReport::default(), &config);
        assert_eq!(report.coverage_failures.len(), 1);

        let retry = SchemaAuditReport {
            observations: vec![SchemaObservation {
                router_os_version: config.version.as_str().to_owned(),
                command: "/ip/ssh/print".to_owned(),
                model: "Ssh".to_owned(),
                observed_fields: BTreeSet::from(["strong-crypto".to_owned()]),
                ignored_fields: BTreeSet::new(),
                modeled_fields: BTreeSet::from(["strong-crypto".to_owned()]),
            }],
            ..SchemaAuditReport::default()
        };
        report.merge_configured_retry(retry, &config);
        assert!(report.coverage_failures.is_empty());
        assert!(report.is_clean());
    }
}
