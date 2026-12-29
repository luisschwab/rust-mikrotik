// SPDX-License-Identifier: MIT OR Apache-2.0

//! Validate typed ND advertisement properties used by the owned software fixture.

use core::time::Duration;

use mikrotik_types::Row;
use mikrotik_types::api::ip::Ipv6NdPrefix;
use mikrotik_types::deserialize;

#[test]
fn nd_prefix_uses_validated_addresses_booleans_and_lifetimes() {
    let row = Row::from([
        ("prefix".into(), "2001:db8:54::/64".into()),
        ("interface".into(), "ether2".into()),
        ("autonomous".into(), "true".into()),
        ("on-link".into(), "false".into()),
        ("valid-lifetime".into(), "1h".into()),
        ("preferred-lifetime".into(), "30m".into()),
    ]);
    let decoded = deserialize::<Ipv6NdPrefix>(&row).unwrap();
    assert_eq!(decoded.prefix.unwrap().prefix_length(), 64);
    assert_eq!(decoded.interface.unwrap().as_str(), "ether2");
    assert_eq!(decoded.autonomous, Some(true));
    assert_eq!(decoded.on_link, Some(false));
    assert_eq!(decoded.valid_lifetime.unwrap().as_duration(), Duration::from_secs(3600));
    assert_eq!(
        decoded.preferred_lifetime.unwrap().as_duration(),
        Duration::from_secs(1800)
    );
    for (field, invalid) in [
        ("prefix", "2001:db8::/129"),
        ("valid-lifetime", "yesterday"),
        ("autonomous", "maybe"),
        ("on-link", "maybe"),
    ] {
        assert!(deserialize::<Ipv6NdPrefix>(&Row::from([(field.into(), invalid.into())])).is_err());
    }
}
