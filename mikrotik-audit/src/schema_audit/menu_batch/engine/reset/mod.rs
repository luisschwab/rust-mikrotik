// SPDX-License-Identifier: MIT OR Apache-2.0

//! Assert release-specific reset defaults while preserving owned fixture identity.
mod wifi;
use mikrotik_common::row::Row;

use super::Context;
use super::find;
use super::matches_fields;
use super::operations::change;
use super::wire_matches;
use crate::schema_audit::inventory::CommandFailure;
use crate::schema_audit::menu_batch::MenuFamily;

/// Reset only an owned row, retaining required fields and checking an actual transition.
pub(super) async fn exercise(context: &mut Context<'_>, owned: &[String]) -> Result<(), CommandFailure> {
    if context.family == MenuFamily::WifiInterface {
        return wifi::exercise(context, owned).await;
    }
    let id = &owned[0];
    let mut preserved = vec![("numbers", id.clone())];
    preserved.extend(context.attributes(0));
    // Older v7 reset traps when name is included, even with a valid owned ID.
    // Omitting the argument is safe only if typed readback preserves that name.
    if omits_bridge_name(context.family, context.version) || context.family == MenuFamily::ScriptEnvironment {
        preserved.retain(|(field, _)| *field != "name");
    }
    // This first call establishes the release's reset defaults and also probes
    // availability before setters for a command absent on older releases.
    context.call("reset", &preserved).await?;
    let baseline = context.read().await?;
    if !matches_fields(context.family, &baseline, id, &context.attributes(0)) {
        return Err(context.mismatch("reset", "initial reset did not retain the owned fixture identity"));
    }
    let (field, nondefault) = nondefault_field(context, owned, &baseline)?;
    let default = find(&baseline, id).and_then(|row| row.get(field)).cloned();
    if default
        .as_ref()
        .is_some_and(|value| wire_matches(field, value, &nondefault))
    {
        return Err(context.mismatch(
            "reset",
            "reset fixture equals the default and cannot prove a transition",
        ));
    }
    change(context, id, &[(field, nondefault)]).await?;
    context.call("reset", &preserved).await?;
    let after = context.read().await?;
    let restored = find(&after, id).is_some_and(|row| match (&default, row.get(field)) {
        (Some(default), Some(actual)) => wire_matches(field, actual, default),
        (None, actual) => actual.is_none_or(String::is_empty),
        (Some(default), None) => default.is_empty(),
    });
    if !restored {
        return Err(context.mismatch("reset", "nondefault field did not return to its reset default"));
    }
    if !matches_fields(context.family, &after, id, &context.attributes(0))
        || !matches_fields(context.family, &after, &owned[1], &context.attributes(1))
    {
        return Err(context.mismatch("reset", "reset changed fixture identity or its independent peer row"));
    }
    context.mutation("reset", 3, preserved.iter().map(|(field, _)| *field));
    Ok(())
}

/// Select an actual nondefault writable property while retaining constructor identity.
fn nondefault_field(
    context: &Context<'_>,
    owned: &[String],
    baseline: &[Row],
) -> Result<(&'static str, String), CommandFailure> {
    let change = match context.family {
        MenuFamily::KeymatProvider => ("hkdf-hash", "sha512".into()),
        MenuFamily::IpsecModeConfig => ("connection-mark", "audit-batch-reset-mark".into()),
        MenuFamily::Tftp => ("req-filename", "audit-batch-reset-file".into()),
        MenuFamily::Radius => ("timeout", "900ms".into()),
        // V6 preserves path cost during reset; the explicit comment override has a real readback.
        MenuFamily::BridgeMstOverride if context.version.starts_with("6.") => {
            ("comment", "audit-batch-reset-mst".into())
        }
        MenuFamily::BridgeMstOverride => ("internal-path-cost", "33334".into()),
        MenuFamily::OvpnServerConfiguration => ("max-mtu", "1401".into()),
        MenuFamily::RoutingFantasy => ("count", "3".into()),
        MenuFamily::Gmp => ("groups", "239.1.2.41".into()),
        MenuFamily::ReverseProxy => ("port", "14051".into()),
        MenuFamily::RoutingRule => ("src-address", "198.19.9.0/24".into()),
        MenuFamily::BridgeMsti => ("vlan-mapping", "200".into()),
        MenuFamily::Macsec | MenuFamily::User => ("comment", "audit-batch-reset-change.invalid".into()),
        MenuFamily::Packing => ("aggregated-size", "1600".into()),
        MenuFamily::NtpClientServer => ("address", "192.0.2.125".into()),
        MenuFamily::GraphingInterface => ("allow-address", "192.0.2.128/25".into()),
        MenuFamily::UserGroup => ("policy", "read,test,api".into()),
        MenuFamily::GraphingQueue => ("allow-address", "192.0.2.128/25".into()),
        MenuFamily::LoggingAction => ("memory-lines", "48".into()),
        MenuFamily::Ipv6Nd => ("ra-lifetime", "15m".into()),
        MenuFamily::OspfInterfaceTemplate => ("interfaces", "all".into()),
        MenuFamily::OspfRange => (context.selector(), "203.0.113.0/24".into()),
        MenuFamily::OspfStaticNeighbor => ("address", "192.0.2.211%ether2".into()),
        MenuFamily::LegacyOspfNbmaNeighbor => ("address", "192.0.2.211".into()),
        MenuFamily::LegacyOspfNetwork | MenuFamily::LegacyRipNetwork => ("network", "203.0.113.0/24".into()),
        MenuFamily::RipStaticNeighbor => ("address", "192.0.2.211".into()),
        MenuFamily::PimBsrCandidate | MenuFamily::PimRpCandidate => ("address", "192.0.2.211%ether2".into()),
        MenuFamily::ScriptEnvironment => ("value", "audit-reset-value".into()),
        MenuFamily::Bridge => ("pvid", "2".into()),
        MenuFamily::SerialRemoteAccess => (
            "protocol",
            if context.legacy_serial_access() {
                "raw"
            } else {
                "tcp-server"
            }
            .into(),
        ),
        MenuFamily::MplsTeInterface => ("bandwidth", "3000000".into()),
        MenuFamily::MplsTeTunnel | MenuFamily::LegacyTeInterface => ("to-address", "192.0.2.211".into()),
        MenuFamily::RomonPort => ("cost", "300".into()),
        MenuFamily::SpecialLogin | MenuFamily::SystemConsole => ("channel", "3".into()),
        MenuFamily::MplsLdpNeighbor => ("transport", "192.0.2.211".into()),
        MenuFamily::LegacyMplsLocalBinding => ("label", "expl-null".into()),
        MenuFamily::MplsLocalMapping | MenuFamily::MplsRemoteMapping | MenuFamily::LegacyMplsRemoteBinding => {
            ("label", "3000".into())
        }
        MenuFamily::MplsInterface => ("mpls-mtu", "1700".into()),
        MenuFamily::MplsLdpInterface => ("hello-interval", "20s".into()),
        MenuFamily::MplsAcceptFilter | MenuFamily::MplsAdvertiseFilter => ("prefix", "203.0.113.0/24".into()),
        MenuFamily::MplsMangle => ("exp", "4".into()),
        MenuFamily::MplsTePath | MenuFamily::LegacyTePath => ("use-cspf", "no".into()),
        MenuFamily::TmpfsDisk => ("tmpfs-max-size", "32000000".into()),
        MenuFamily::Dot1xServer => ("auth-timeout", "2m".into()),
        MenuFamily::ScepRa => ("ra-transaction-lifetime", "3h".into()),
        MenuFamily::CertificateTemplate => ("days-valid", "2".into()),
        MenuFamily::RipInterfaceTemplate | MenuFamily::PimInterfaceTemplate => ("interfaces", "all".into()),
        MenuFamily::PimStaticRp => ("group", "239.2.0.0/16".into()),
        MenuFamily::Rpki => ("port", "3334".into()),
        MenuFamily::NtpKey => ("key-val", "audit-public-reset-key".into()),
        MenuFamily::RipKey => ("key-id", "99".into()),
        MenuFamily::NdPrefix => ("valid-lifetime", "2h".into()),
        MenuFamily::SocksAccess => ("src-address", "192.0.2.254/32".into()),
        family if family.is_ppp_server() => ("user", "audit-batch-other-user".into()),
        family if family.is_ppp_client() => ("max-mtu", "1400".into()),
        family if family.is_interface() => ("mtu", "1400".into()),
        MenuFamily::IpPool => {
            let peer = find(baseline, &owned[1])
                .and_then(|row| row.get("name"))
                .ok_or_else(|| context.mismatch("reset", "owned fallback pool is absent"))?;
            ("next-pool", peer.clone())
        }
        // Reset accepts overrides as well as defaults. Restore the explicit
        // ownership selector, rather than assuming comments are reset: bridge
        // reset deliberately preserves its existing comment on the head release.
        family => (family.selector(), "audit-batch-reset-change.invalid".into()),
    };
    Ok(change)
}

/// Select the reset argument dialect used by older v7 interface menus.
fn omits_bridge_name(family: MenuFamily, version: &str) -> bool {
    ((family == MenuFamily::Bridge || family.is_ppp_server())
        || family.is_interface()
        || family.is_ppp_client()
        || family == MenuFamily::WifiInterface
        || family == MenuFamily::Macsec)
        && version.starts_with("7.")
        && version
            .split('.')
            .nth(1)
            .and_then(|minor| minor.parse::<u8>().ok())
            .is_some_and(|minor| minor < 24)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bridge_reset_name_dialect_is_limited_to_older_v7() {
        for version in ["7.20.7", "7.23", "7.23.7"] {
            assert!(omits_bridge_name(MenuFamily::Bridge, version));
            assert!(!omits_bridge_name(MenuFamily::IpPool, version));
            assert!(omits_bridge_name(MenuFamily::Vlan, version));
            assert!(omits_bridge_name(MenuFamily::Macsec, version));
        }
        for version in ["6.49.22", "7.24", "7.24.5", "7.25", "unknown"] {
            assert!(!omits_bridge_name(MenuFamily::Bridge, version));
            assert!(!omits_bridge_name(MenuFamily::Macsec, version));
        }
    }
}
