// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reset a private static route's nondefault distance without changing its peer.

use mikrotik_client::Error as ClientError;
use mikrotik_types::api::routing::RoutingRoute;

use super::Context;
use super::empty_response;
use super::mismatch;
use crate::Error;
use crate::Result;
use crate::schema_audit::inventory::CommandExercise;

/// Private comments select only this fixture’s two routes.
const MARKERS: [&str; 2] = ["audit-owned-reset-route-0", "audit-owned-reset-route-1"];
/// Benchmark prefixes keep blackhole routes separate from guest management.
const PREFIXES: [&str; 2] = ["198.18.254.0/24", "198.18.253.0/24"];

/// Exercise route reset and verify removal of newly owned routes.
pub(super) async fn audit(context: &mut Context<'_>) {
    let mut owned = Vec::new();
    if let Err(error) = exercise(context, &mut owned).await {
        context.failed("/routing/route/reset", &error);
    }
    for id in &owned {
        if let Err(error) = context.call("/ip/route/remove", &[("numbers", Some(id))]).await {
            context.failed("/ip/route/remove", &error);
        }
    }
    if !owned.is_empty() {
        match context.rows::<RoutingRoute>("/routing/route/print").await {
            Ok(rows)
                if rows
                    .iter()
                    .any(|row| row.comment.as_deref().is_some_and(|marker| MARKERS.contains(&marker))) =>
            {
                context.failed(
                    "/ip/route/remove",
                    &mismatch("/ip/route/remove", "owned route remained after cleanup"),
                );
            }
            Ok(_) => {}
            Err(error) => context.failed("/routing/route/print", &error),
        }
    }
}

/// Create two nondefault static routes or obtain a direct unsupported reset reply.
async fn exercise(context: &mut Context<'_>, owned: &mut Vec<String>) -> Result<()> {
    let original = match context.rows::<RoutingRoute>("/routing/route/print").await {
        Ok(rows) => rows,
        Err(Error::Client(ClientError::UnsupportedCommand { .. })) => {
            match context
                .call(
                    "/routing/route/reset",
                    &[("__audit_absent_property__", Some("invalid"))],
                )
                .await
            {
                Err(Error::Client(error @ ClientError::UnsupportedCommand { .. })) => {
                    context.unavailable("/routing/route/reset", &error);
                    return Ok(());
                }
                Err(error) => return Err(error),
                Ok(_) => {
                    return Err(mismatch(
                        "/routing/route/reset",
                        "unexpectedly accepted absent-menu probe",
                    ));
                }
            }
        }
        Err(error) => return Err(error),
    };
    if original
        .iter()
        .any(|row| row.comment.as_deref().is_some_and(|comment| MARKERS.contains(&comment)))
    {
        return Err(mismatch("/ip/route/add", "private route marker already exists"));
    }
    for index in 0..2 {
        let result = context
            .call(
                "/ip/route/add",
                &[
                    ("dst-address", Some(PREFIXES[index])),
                    ("blackhole", Some("yes")),
                    ("distance", Some("254")),
                    ("comment", Some(MARKERS[index])),
                ],
            )
            .await?;
        owned.push(
            result
                .completion
                .get("ret")
                .cloned()
                .ok_or_else(|| mismatch("/ip/route/add", "new owned route ID missing"))?,
        );
    }
    let before = context.rows::<RoutingRoute>("/routing/route/print").await?;
    let target = selected(&before, MARKERS[0])?;
    let peer = selected(&before, MARKERS[1])?;
    if target.distance != Some(254)
        || peer.distance != Some(254)
        || target.blackhole != Some(true)
        || peer.blackhole != Some(true)
    {
        return Err(mismatch(
            "/routing/route/print",
            "nondefault owned blackhole routes missing",
        ));
    }
    let id = target
        .id
        .as_ref()
        .ok_or_else(|| mismatch("/routing/route/get", "owned RIB ID missing"))?
        .to_string();
    scalar(context, &id, "254").await?;
    let result = context.call("/routing/route/reset", &[("numbers", Some(&id))]).await?;
    empty_response("/routing/route/reset", &result)?;
    let after = context.rows::<RoutingRoute>("/routing/route/print").await?;
    validate_reset(&before, &after, MARKERS)?;
    scalar(context, &id, "1").await?;
    context.passed(
        "/routing/route/reset",
        CommandExercise::ProbedMutation { assertions: 8 },
        8,
    );
    Ok(())
}

/// A reset must change only the selected route's distance and preserve its peer.
fn validate_reset(before: &[RoutingRoute], after: &[RoutingRoute], markers: [&str; 2]) -> Result<()> {
    let target = selected(before, markers[0])?;
    let peer = selected(before, markers[1])?;
    let mut expected = target.clone();
    expected.distance = Some(1);
    if target.distance == Some(1) || selected(after, markers[0])? != &expected || selected(after, markers[1])? != peer {
        return Err(mismatch(
            "/routing/route/reset",
            "distance transition or independent route preservation failed",
        ));
    }
    Ok(())
}

/// Select exactly one positively owned route.
fn selected<'a>(rows: &'a [RoutingRoute], marker: &str) -> Result<&'a RoutingRoute> {
    let mut found = rows.iter().filter(|row| row.comment.as_deref() == Some(marker));
    let row = found
        .next()
        .ok_or_else(|| mismatch("/routing/route/print", "owned route missing"))?;
    if found.next().is_some() {
        return Err(mismatch("/routing/route/print", "owned route duplicated"));
    }
    Ok(row)
}

/// Compare a getter to the distance witnessed in strictly decoded route rows.
async fn scalar(context: &Context<'_>, id: &str, expected: &str) -> Result<()> {
    let result = context
        .call(
            "/routing/route/get",
            &[("number", Some(id)), ("value-name", Some("distance"))],
        )
        .await?;
    if result.rows.is_empty()
        && result.completion.len() == 1
        && result.completion.get("ret").map(String::as_str) == Some(expected)
    {
        Ok(())
    } else {
        Err(mismatch(
            "/routing/route/get",
            "scalar distance failed typed print comparison",
        ))
    }
}

#[cfg(test)]
mod tests {
    use mikrotik_common::serde::deserialize_with_ignored;
    use mikrotik_types::Row;
    use serde::Deserialize;

    use super::RoutingRoute;
    use super::validate_reset;

    #[derive(Deserialize)]
    struct Capture {
        router_os_version: String,
        command: String,
        rows: Vec<Row>,
    }

    #[test]
    fn native_distance_reset_requires_a_transition_and_an_unchanged_peer() {
        let captures: Vec<Capture> = serde_json::from_str(include_str!(
            "../../../tests/fixtures/chr-file-route-reset-controls.json"
        ))
        .unwrap();
        let markers = ["audit-reset-route-0", "audit-reset-route-1"];
        for version in ["7.24.5", "7.20.7"] {
            let prints = captures
                .iter()
                .filter(|capture| capture.router_os_version == version && capture.command == "/routing/route/print")
                .map(|capture| {
                    capture
                        .rows
                        .iter()
                        .map(|row| {
                            let mut ignored = Vec::new();
                            let route: RoutingRoute =
                                deserialize_with_ignored(row, |field| ignored.push(field.to_owned())).unwrap();
                            assert!(ignored.is_empty(), "{ignored:?}");
                            route
                        })
                        .collect::<Vec<_>>()
                })
                .collect::<Vec<_>>();
            assert_eq!(prints.len(), 2);
            assert!(validate_reset(&prints[0], &prints[1], markers).is_ok());
            assert!(validate_reset(&prints[0], &prints[0], markers).is_err());
            let mut global_reset = prints[1].clone();
            let peer = global_reset
                .iter_mut()
                .find(|row| row.comment.as_deref() == Some(markers[1]))
                .unwrap();
            peer.distance = Some(1);
            assert!(validate_reset(&prints[0], &global_reset, markers).is_err());
            let mut changed_identity = prints[1].clone();
            let target = changed_identity
                .iter_mut()
                .find(|row| row.comment.as_deref() == Some(markers[0]))
                .unwrap();
            target.comment = Some("different-owner".into());
            assert!(validate_reset(&prints[0], &changed_identity, markers).is_err());
        }
    }
}
