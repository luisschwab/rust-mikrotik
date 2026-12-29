// SPDX-License-Identifier: MIT OR Apache-2.0

//! Endpoint-local numeric encodings verified from native scalar captures.

use core::time::Duration;

use mikrotik_types::api::routing::BfdInterval;
use mikrotik_types::primitives::RouterOsDuration;
use mikrotik_types::primitives::ip::IpPrefix;

/// ND prefix lists use semicolons in scalar replies and commas in print rows.
/// This conversion applies only to the observed PREF64 getter, preserving list order.
pub(super) fn nd_prefix_list_matches(command: &str, property: &str, scalar: &str, printed: &str) -> bool {
    if command != "/ipv6/nd/get" || property != "pref64" || printed.is_empty() {
        return false;
    }
    let parse = |value: &str, delimiter| {
        value
            .split(delimiter)
            .map(|value| {
                let prefix = value.parse::<IpPrefix>().ok()?;
                prefix
                    .address()
                    .is_ipv6()
                    .then_some((prefix.address(), prefix.prefix_length()))
            })
            .collect::<Option<Vec<_>>>()
    };
    parse(scalar, ';')
        .zip(parse(printed, ','))
        .is_some_and(|(scalar, printed)| scalar == printed)
}

/// Legacy BFD prints decimal seconds but its getters return integer milliseconds.
pub(super) fn bfd_milliseconds_match(scalar: &str, printed: &str) -> bool {
    scalar
        .parse::<u64>()
        .ok()
        .zip(printed.parse::<BfdInterval>().ok())
        .is_some_and(|(milliseconds, printed)| Duration::from_millis(milliseconds) == printed.as_duration())
}

/// VPLS getters interpret a numeric signaling ID as hours and minutes.
/// Keep this conversion confined to the captured VPLS property, never general strings.
pub(super) fn vpls_id_matches(command: &str, property: &str, scalar: &str, printed: &str) -> bool {
    if command != "/interface/vpls/get" || property != "vpls-id" {
        return false;
    }
    if scalar == printed {
        return true;
    }
    printed
        .split_once(':')
        .and_then(|(administrator, assigned)| administrator.parse::<u32>().ok().zip(assigned.parse::<u32>().ok()))
        .zip(scalar.parse::<RouterOsDuration>().ok())
        .is_some_and(|((administrator, assigned), scalar)| {
            scalar.as_duration() == Duration::from_secs(u64::from(administrator) * 3600 + u64::from(assigned) * 60)
        })
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;

    use super::*;

    #[test]
    fn native_nd_prefix_lists_preserve_order_and_confine_scalar_delimiters() {
        let captures: Vec<serde_json::Value> =
            serde_json::from_str(include_str!("../../tests/fixtures/chr-nd-pref64-scalars.json")).unwrap();
        assert_eq!(captures.len(), 2);
        let capture = &captures[0];
        assert!(capture["as_string"].is_null());
        let scalar = capture["completion"]["ret"].as_str().unwrap();
        let printed = capture["printed"].as_str().unwrap();
        assert!(nd_prefix_list_matches("/ipv6/nd/get", "pref64", scalar, printed));
        assert_eq!(captures[1]["completion"]["ret"], capture["printed"]);
        for (command, property, scalar, printed) in [
            ("/ipv6/nd/set", "pref64", scalar, printed),
            ("/ipv6/nd/get", "dns", scalar, printed),
            ("/ipv6/nd/get", "pref64", "2001:db8:64::/64;64:ff9b::/96", printed),
            ("/ipv6/nd/get", "pref64", "64:ff9b::/64;2001:db8:64::/64", printed),
            ("/ipv6/nd/get", "pref64", "192.0.2.0/24", "192.0.2.0/24"),
            ("/ipv6/nd/get", "pref64", "", ""),
            ("/ipv6/nd/get", "pref64", "64:ff9b::/96;", "64:ff9b::/96,"),
        ] {
            assert!(!nd_prefix_list_matches(command, property, scalar, printed));
        }
    }

    #[derive(Deserialize)]
    struct Capture {
        property: String,
        scalar: String,
        printed: String,
    }

    #[test]
    fn native_vpls_id_clock_rendering_is_confined_to_its_getter() {
        assert!(vpls_id_matches(
            "/interface/vpls/get",
            "vpls-id",
            "384w00:22:00",
            "64512:22"
        ));
        for (command, property, scalar, printed) in [
            ("/interface/vpls/get", "vpls-id", "384w00:23:00", "64512:22"),
            ("/interface/vpls/get", "vpls-id", "384w00:22:01", "64512:22"),
            ("/interface/vpls/get", "comment", "384w00:22:00", "64512:22"),
            ("/interface/vpls/set", "vpls-id", "384w00:22:00", "64512:22"),
            ("/interface/vpls/get", "vpls-id", "384w00:22:00", "invalid:22"),
        ] {
            assert!(!vpls_id_matches(command, property, scalar, printed));
        }
    }

    #[test]
    fn native_bfd_getters_preserve_the_exact_fractional_interval() {
        let captures: Vec<Capture> =
            serde_json::from_str(include_str!("../../tests/fixtures/chr-bfd-interval-scalars.json")).unwrap();
        assert_eq!(captures.len(), 2);
        for capture in captures {
            assert!(matches!(capture.property.as_str(), "interval" | "min-rx"));
            assert!(bfd_milliseconds_match(&capture.scalar, &capture.printed));
            assert!(!bfd_milliseconds_match("201", &capture.printed));
            assert!(!bfd_milliseconds_match(&capture.scalar, "0.201"));
        }
        assert!(!bfd_milliseconds_match("NaN", "0.2"));
        assert!(!bfd_milliseconds_match("200", "NaN"));
        assert!(!bfd_milliseconds_match("1", "1"));
        assert!(bfd_milliseconds_match("1000", "1"));
    }
}
