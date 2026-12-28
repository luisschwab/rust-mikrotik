// SPDX-License-Identifier: MIT OR Apache-2.0

//! Menu family changes.

use super::MenuFamily;
use super::rows;
use super::software;

impl MenuFamily {
    /// Multiple independent changes share one checked print readback.
    pub(in crate::schema_audit::menu_batch) fn changes(self) -> Vec<(&'static str, String)> {
        if let Some(changes) = rows::changes(self) {
            return changes;
        }
        if self == Self::IpPool {
            vec![("ranges", "192.0.2.100-192.0.2.101".into())]
        } else if self == Self::NdPrefix {
            // V6 discards comments; a nondefault lifetime still proves an actual set transition.
            vec![
                ("preferred-lifetime", "20m".into()),
                ("comment", "audit-batch-changed".into()),
            ]
        } else if software::dude::matches(self) {
            software::dude::changes(self)
        } else if self == Self::NtpKey {
            vec![("key-val", "audit-public-changed-key".into())]
        } else if self == Self::ScriptEnvironment {
            vec![("value", "audit-changed".into())]
        } else if let Some(changes) = software::ospf::changes(self) {
            changes
        } else if let Some(changes) = software::community_lists::changes(self) {
            changes
        } else if let Some(changes) = software::routing::changes(self) {
            changes
        } else if self == Self::ScepRa {
            vec![
                ("ca-identity", "audit-ca.invalid".into()),
                ("ra-transaction-lifetime", "2h".into()),
            ]
        } else if matches!(self, Self::SpecialLogin | Self::SystemConsole) {
            vec![("channel", "2".into()), ("disabled", "no".into())]
        } else if self == Self::SerialRemoteAccess {
            vec![("protocol", "raw".into()), ("disabled", "no".into())]
        } else if self == Self::MplsTeInterface {
            vec![("bandwidth", "2000000".into()), ("disabled", "no".into())]
        } else if matches!(self, Self::MplsTeTunnel | Self::LegacyTeInterface) {
            vec![("to-address", "192.0.2.210".into()), ("disabled", "no".into())]
        } else if self == Self::MplsLdpNeighbor {
            vec![("transport", "192.0.2.210".into()), ("disabled", "no".into())]
        } else if self == Self::LegacyMplsLocalBinding {
            vec![("label", "impl-null".into()), ("disabled", "no".into())]
        } else if matches!(
            self,
            Self::MplsLocalMapping | Self::MplsRemoteMapping | Self::LegacyMplsRemoteBinding
        ) {
            vec![("label", "2000".into()), ("disabled", "no".into())]
        } else if self == Self::MplsInterface {
            vec![("mpls-mtu", "1600".into()), ("disabled", "no".into())]
        } else if self == Self::MplsLdpInterface {
            vec![("hello-interval", "10s".into()), ("disabled", "no".into())]
        } else if matches!(self, Self::MplsAcceptFilter | Self::MplsAdvertiseFilter) {
            vec![
                (
                    if self == Self::MplsAcceptFilter {
                        "accept"
                    } else {
                        "advertise"
                    },
                    "yes".into(),
                ),
                ("disabled", "no".into()),
            ]
        } else if self == Self::MplsMangle {
            vec![("exp", "2".into()), ("set-exp", "3".into()), ("disabled", "no".into())]
        } else if matches!(self, Self::MplsTePath | Self::LegacyTePath) {
            vec![
                ("use-cspf", "no".into()),
                ("hops", "192.0.2.210:strict".into()),
                ("disabled", "no".into()),
            ]
        } else if self == Self::RomonPort {
            vec![
                ("cost", "200".into()),
                ("forbid", "no".into()),
                ("disabled", "no".into()),
            ]
        } else if self == Self::KidControlDevice {
            vec![
                ("name", "audit-batch-kid-device-changed".into()),
                ("disabled", "no".into()),
            ]
        } else if self == Self::TmpfsDisk {
            vec![("tmpfs-max-size", "24000000".into()), ("disabled", "no".into())]
        } else if self == Self::Dot1xServer {
            vec![("auth-timeout", "2m".into()), ("disabled", "no".into())]
        } else if self == Self::CertificateTemplate {
            vec![
                ("days-valid", "30".into()),
                ("common-name", "changed.audit.invalid".into()),
            ]
        } else if self == Self::RipKey {
            vec![("key-id", "42".into()), ("disabled", "no".into())]
        } else {
            let mut changes = vec![("comment", "audit-batch-changed".into())];
            if self.supports_disabled() && self != Self::SerialPppServer {
                changes.push(("disabled", "no".into()));
            }
            changes
        }
    }
}
