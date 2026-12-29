// SPDX-License-Identifier: MIT OR Apache-2.0

//! Compare documented domain values rather than requiring identical wire rendering.

use mikrotik_types::primitives::RouterOsDuration;

use crate::schema_audit::scalar_wire::bfd_milliseconds_match;
use crate::schema_audit::scalar_wire::vpls_id_matches;

/// SCEP prints compact durations but getters return clock-formatted durations.
/// Normalize only fields declared as durations in these endpoint models; parsing
/// arbitrary strings as durations could conceal mismatches in other domains.
pub(super) fn matches_print(command: &str, property: &str, printed: &str, scalar: &str) -> bool {
    if command == "/routing/bfd/interface/get" && matches!(property, "interval" | "min-rx") {
        return bfd_milliseconds_match(scalar, printed);
    }
    if vpls_id_matches(command, property, scalar, printed) {
        return true;
    }
    if printed == scalar {
        return true;
    }
    if !matches!(
        (command, property),
        ("/certificate/scep-server/get", "request-lifetime")
            | ("/certificate/scep-server/ra/get", "ra-transaction-lifetime")
    ) {
        return false;
    }
    match (printed.parse::<RouterOsDuration>(), scalar.parse::<RouterOsDuration>()) {
        (Ok(printed), Ok(scalar)) => printed == scalar,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vpls_signaling_ids_compare_only_on_the_captured_getter() {
        assert!(matches_print(
            "/interface/vpls/get",
            "vpls-id",
            "64512:22",
            "384w00:22:00"
        ));
        assert!(!matches_print(
            "/interface/vpls/get",
            "vpls-id",
            "64512:22",
            "384w00:23:00"
        ));
        assert!(!matches_print(
            "/interface/vpls/get",
            "comment",
            "64512:22",
            "384w00:22:00"
        ));
        assert!(!matches_print(
            "/interface/bridge/get",
            "vpls-id",
            "64512:22",
            "384w00:22:00"
        ));
    }

    #[test]
    fn captured_scep_durations_compare_by_typed_value() {
        let command = "/certificate/scep-server/ra/get";
        let property = "ra-transaction-lifetime";
        assert!(matches_print(command, property, "2h", "02:00:00"));
        assert!(matches_print(command, property, "3h", "03:00:00"));
        assert!(matches_print(
            "/certificate/scep-server/get",
            "request-lifetime",
            "25m",
            "00:25:00"
        ));
        assert!(!matches_print(command, property, "2h", "03:00:00"));
        assert!(!matches_print(command, property, "2h", "malformed"));
        assert!(!matches_print(command, property, "never", "infinity"));
        assert!(!matches_print("/system/identity/get", "name", "2h", "02:00:00"));
        assert!(!matches_print(command, "ca-identity", "2h", "02:00:00"));
        assert!(matches_print(command, "ca-identity", "Exact Case", "Exact Case"));
        assert!(!matches_print(command, "ca-identity", "Exact Case", "exact case"));
    }
}
