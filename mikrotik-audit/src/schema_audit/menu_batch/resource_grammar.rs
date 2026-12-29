// SPDX-License-Identifier: MIT OR Apache-2.0

//! Release-local property grammar, distinguishing empty help from missing observations.

use std::collections::BTreeSet;

/// Explicit serial help result for one resource menu.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum SerialUnsetGrammar {
    /// This menu was not inspected for the current operation plan.
    #[default]
    Unknown,
    /// The advertised value-name grammar has no legal property alternatives.
    Empty,
    /// Nonempty grammar with a modeled property that has a transition fixture.
    Property(&'static str),
    /// Nonempty grammar without one of this contract's modeled properties.
    Unmodeled,
}
impl SerialUnsetGrammar {
    /// Select only properties actually advertised on this exact release.
    pub(super) fn observed(properties: &BTreeSet<String>, candidates: &[&'static str]) -> Self {
        // A CLI rejection can leave completion at the parent menu. Its verbs
        // must never become evidence that a similarly named property exists.
        if ["print", "get", "set"].iter().all(|verb| properties.contains(*verb)) {
            return Self::Unmodeled;
        }
        if properties.is_empty() {
            Self::Empty
        } else {
            candidates
                .iter()
                .find(|property| properties.contains(**property))
                .map_or(Self::Unmodeled, |property| Self::Property(property))
        }
    }
    /// Return a modeled writable property without conflating unknown and empty help.
    pub(super) const fn property(self) -> Option<&'static str> {
        match self {
            Self::Property(property) => Some(property),
            _ => None,
        }
    }
}
#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde::Deserialize;

    use super::*;

    #[test]
    fn native_legacy_completions_advertise_each_cleared_field() {
        #[derive(Deserialize)]
        struct Capture {
            router_os_version: String,
            unset_completions: BTreeMap<String, BTreeSet<String>>,
        }
        let capture: Capture =
            serde_json::from_str(include_str!("../../../tests/fixtures/chr-legacy-clearing-grammar.json")).unwrap();
        assert_eq!(capture.router_os_version, "6.49.20");
        for (menu, field) in [
            ("/routing/bgp/peer", "max-prefix-limit"),
            ("/ip/route/vrf", "export-route-targets"),
            ("/interface/vpls/bgp-vpls", "export-route-targets"),
            ("/interface/vpls/cisco-bgp-vpls", "export-route-targets"),
            ("/routing/filter", "prefix"),
            ("/routing/prefix-lists", "prefix-length"),
            ("/ip/upnp/interfaces", "forced-ip"),
            ("/caps-man/access-list", "vlan-id"),
            ("/caps-man/interface", "channel.frequency"),
            ("/tool/traffic-generator/raw-packet-template", "port"),
            ("/tool/traffic-generator/stream", "port"),
        ] {
            assert_eq!(
                SerialUnsetGrammar::observed(&capture.unset_completions[menu], &[field]).property(),
                Some(field)
            );
        }
        assert!(matches!(
            SerialUnsetGrammar::observed(&capture.unset_completions["/caps-man/provisioning"], &["comment"]),
            SerialUnsetGrammar::Unmodeled
        ));
    }
    #[test]
    fn parent_menu_completion_cannot_advertise_an_unset_property() {
        let verbs = BTreeSet::from(["print".into(), "get".into(), "set".into(), "comment".into()]);
        assert!(matches!(
            SerialUnsetGrammar::observed(&verbs, &["comment"]),
            SerialUnsetGrammar::Unmodeled
        ));
    }
    #[test]
    fn observed_empty_help_is_distinct_from_unknown_or_unmodeled_properties() {
        let empty = BTreeSet::new();
        assert!(matches!(SerialUnsetGrammar::default(), SerialUnsetGrammar::Unknown));
        assert!(matches!(
            SerialUnsetGrammar::observed(&empty, &["affinity-exclude"]),
            SerialUnsetGrammar::Empty
        ));
        let properties = BTreeSet::from(["affinity-exclude".into()]);
        assert_eq!(
            SerialUnsetGrammar::observed(&properties, &["affinity-exclude"]).property(),
            Some("affinity-exclude")
        );
        assert!(matches!(
            SerialUnsetGrammar::observed(&properties, &["comment"]),
            SerialUnsetGrammar::Unmodeled
        ));
    }
}
