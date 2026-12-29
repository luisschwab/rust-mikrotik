// SPDX-License-Identifier: MIT OR Apache-2.0

//! Strict singleton transitions preserve the complete shared stress configuration.

use core::slice::from_ref;
use std::collections::BTreeMap;
use std::collections::BTreeSet;

use mikrotik_client::Client;
use mikrotik_client::Error as ClientError;
use mikrotik_types::Row;
use mikrotik_types::api::service::RadiusIncoming;
use mikrotik_types::api::snmp::Snmp;
use mikrotik_types::api::tool::Email;
use mikrotik_types::api::tool::Graphing;
use serde::de::DeserializeOwned;

use crate::Error;
use crate::MikrotikD;
use crate::Result;
use crate::owned_calls::assertion;
use crate::owned_calls::call;
use crate::owned_calls::finish;

/// Metadata excludes all setting values, including SMTP passwords and communities.
#[derive(Debug, Default)]
pub struct LocalSettingsAudit {
    /// Actual fields observed after strict decoding, indexed by print command.
    pub fields: BTreeMap<&'static str, BTreeSet<String>>,
    /// Exact reset paths explicitly unavailable on this release.
    pub unavailable: BTreeSet<&'static str>,
}

/// Exact API paths and two nonconstant public inputs for one singleton.
struct Case {
    /// Strict configuration readback path.
    print: &'static str,
    /// Scalar getter path without an item selector.
    get: &'static str,
    /// Reversible configuration assignment path.
    set: &'static str,
    /// Reset path whose release-local availability is checked.
    reset: &'static str,
    /// Public field chosen for isolated transitions.
    field: &'static str,
    /// Distinct markers, checked against the original before any mutation.
    values: [&'static str; 2],
    /// Captured reset default for the controlled field, independent of stress configuration.
    default: &'static str,
}

/// Verify scalar getters, isolated changes, reset defaults, and full restoration.
///
/// Reset intentionally changes complete settings. The fixture then restores
/// all original writable configuration with an independent set, preserving
/// nondefault stress settings and private credentials. Wire values
/// remain local to the fixture and never enter its returned evidence.
///
/// # Errors
/// Returns API, strict decoding, scalar, isolation, reset, or restoration failures.
pub async fn audit_local_settings(guest: &MikrotikD) -> Result<LocalSettingsAudit> {
    let client = guest.client().await?;
    let mut evidence = LocalSettingsAudit::default();
    exercise::<Snmp>(
        &client,
        guest.name(),
        Case {
            print: "/snmp/print",
            get: "/snmp/get",
            set: "/snmp/set",
            reset: "/snmp/reset",
            field: "contact",
            values: ["audit-contact-first", "audit-contact-peer"],
            default: "",
        },
        &mut evidence,
    )
    .await?;
    exercise::<RadiusIncoming>(
        &client,
        guest.name(),
        Case {
            print: "/radius/incoming/print",
            get: "/radius/incoming/get",
            set: "/radius/incoming/set",
            reset: "/radius/incoming/reset",
            field: "port",
            values: ["3798", "3797"],
            default: "3799",
        },
        &mut evidence,
    )
    .await?;
    exercise::<Graphing>(
        &client,
        guest.name(),
        Case {
            print: "/tool/graphing/print",
            get: "/tool/graphing/get",
            set: "/tool/graphing/set",
            reset: "/tool/graphing/reset",
            field: "page-refresh",
            values: ["301", "302"],
            default: "300",
        },
        &mut evidence,
    )
    .await?;
    exercise::<Email>(
        &client,
        guest.name(),
        Case {
            print: "/tool/e-mail/print",
            get: "/tool/e-mail/get",
            set: "/tool/e-mail/set",
            reset: "/tool/e-mail/reset",
            field: "from",
            values: ["audit-first@example.invalid", "audit-peer@example.invalid"],
            default: "<>",
        },
        &mut evidence,
    )
    .await?;
    Ok(evidence)
}

/// Whole typed configuration equality and wire field isolation reject accepted-but-ignored changes.
async fn exercise<T: DeserializeOwned + PartialEq>(
    client: &Client,
    router: &str,
    case: Case,
    evidence: &mut LocalSettingsAudit,
) -> Result<()> {
    let before = snapshot::<T>(client, router, case.print).await?;
    let original = before
        .get(case.field)
        .ok_or_else(|| assertion(router, case.print, "fixture field is absent"))?;
    if case.values.contains(&original.as_str()) {
        return Err(assertion(
            router,
            case.set,
            "original value collides with an owned transition marker",
        ));
    }
    // New SNMP releases expose a computed full engine ID alongside its writable
    // suffix. Only the suffix can be supplied to set/reset on those releases.
    let restore: Vec<_> = before
        .iter()
        .filter(|(field, _)| {
            !(case.print == "/snmp/print" && before.contains_key("engine-id-suffix") && field.as_str() == "engine-id")
        })
        .map(|(field, value)| (field.as_str(), Some(value.as_str())))
        .collect();
    let result = async {
        for value in case.values {
            call(client, case.set, &[(case.field, Some(value))]).await?;
            let mut expected = before.clone();
            expected.insert(case.field.into(), value.into());
            if snapshot::<T>(client, router, case.print).await? != expected {
                return Err(assertion(
                    router,
                    case.set,
                    "changed field differs or unrelated configuration changed",
                ));
            }
            let scalar = call(client, case.get, &[("value-name", Some(case.field))]).await?;
            if !scalar.rows.is_empty()
                || scalar.completion.len() != 1
                || scalar.completion.get("ret").map(String::as_str) != Some(value)
            {
                return Err(assertion(
                    router,
                    case.get,
                    "scalar differs from the strict changed field",
                ));
            }
        }
        let unavailable = match call(client, case.reset, &[]).await {
            Ok(_) => false,
            Err(Error::Client(ClientError::UnsupportedCommand { command, .. })) if command == case.reset => true,
            Err(error) => return Err(error),
        };
        let after = snapshot::<T>(client, router, case.print).await?;
        let mut expected = before.clone();
        expected.insert(case.field.into(), case.values[1].into());
        if (unavailable && after != expected)
            || (!unavailable && after.get(case.field).map(String::as_str) != Some(case.default))
        {
            return Err(assertion(
                router,
                case.reset,
                "reset did not restore the captured default or unavailable reset changed configuration",
            ));
        }
        if unavailable {
            evidence.unavailable.insert(case.reset);
        }
        evidence.fields.insert(case.print, before.keys().cloned().collect());
        Ok(())
    }
    .await;
    let cleanup = async {
        call(client, case.set, &restore).await?;
        let after = snapshot::<T>(client, router, case.print).await?;
        if Client::decode_rows::<T>(case.print, &[after])? != Client::decode_rows::<T>(case.print, from_ref(&before))? {
            return Err(assertion(
                router,
                case.set,
                "complete original typed configuration was not restored",
            ));
        }
        let scalar = call(client, case.get, &[("value-name", Some(case.field))]).await?;
        if scalar.completion.get("ret") != Some(original) {
            return Err(assertion(router, case.get, "original scalar was not restored"));
        }
        Ok(())
    }
    .await;
    finish(router, result, cleanup)
}

/// Strictly decode before retaining temporary wire attributes for restoration.
async fn snapshot<T: DeserializeOwned>(client: &Client, router: &str, command: &'static str) -> Result<Row> {
    let mut result = call(client, command, &[]).await?;
    let _: Vec<T> = Client::decode_rows(command, &result.rows)?;
    if result.rows.len() != 1 || !result.completion.is_empty() {
        return Err(assertion(
            router,
            command,
            "singleton did not return one strict configuration row",
        ));
    }
    Ok(result.rows.remove(0))
}
