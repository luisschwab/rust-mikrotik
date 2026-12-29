// SPDX-License-Identifier: MIT OR Apache-2.0

//! Owned create/change/remove listener regression fixtures.
mod mutation;
use core::num::NonZeroUsize;
use core::time::Duration;

use mikrotik_client::Client;
use mikrotik_client::Error as ClientError;
use mikrotik_common::row::Row;
use mikrotik_types::RouterOsId;
use mikrotik_types::api::events::RemovedRow;
use mikrotik_types::api::events::RowChange;
use mikrotik_types::api::interface::Interface;
use mikrotik_types::api::system::Identity;
use tokio::time::timeout;

use crate::BootstrapResponseAudit;
use crate::Error;
use crate::MikrotikD;
use crate::Result;
use crate::bootstrap_response::capture;
use crate::owned_calls::assertion;
use crate::owned_calls::bounded;

/// The API root listener includes removals that bridge-level listeners omit on CHR heads.
const LISTEN: &str = "/interface/listen";
/// Own a new bridge without touching the API management interface.
const FIXTURE_NAME: &str = "audit-notification";
/// Keep sampling bounded, including startup of the independent mutation connection.
const SAMPLE_DURATION: Duration = Duration::from_secs(8);
/// Allow cancellation to drain beyond the sample window.
const SAMPLE_DEADLINE: Duration = Duration::from_secs(20);
/// Bound every finite mutation and readback separately.
const CALL_DEADLINE: Duration = Duration::from_secs(5);

/// Field-name evidence from verified create/change/remove and connection reuse.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceNotificationAudit {
    /// Strictly decoded change/removal field metadata, without response values.
    responses: Vec<BootstrapResponseAudit>,
    /// Number of sampled records, including any other rows on the owned guest.
    rows: usize,
}
impl InterfaceNotificationAudit {
    /// Return strictly decoded endpoint and removal metadata.
    #[must_use]
    pub fn responses(&self) -> &[BootstrapResponseAudit] {
        &self.responses
    }
    /// Return the sampled record count.
    #[must_use]
    pub const fn rows(&self) -> usize {
        self.rows
    }
}

/// Verify an owned guest's root listener across create, change, remove, and cancellation.
///
/// Uses two independent API sessions and joins both operations without detaching
/// tasks. Only a newly created bridge is mutated or removed. The caller owns the
/// guest lifetime. Returned evidence retains field names rather than row values.
///
/// # Errors
///
/// Returns structured command, timeout, decoding, or postcondition errors.
/// A missing removal notification is a failure, not an empty successful result.
pub async fn audit_interface_notifications(guest: &MikrotikD) -> Result<InterfaceNotificationAudit> {
    let listener = guest.client().await?;
    let mutator = guest.client().await?;
    let stream = timeout(
        SAMPLE_DEADLINE,
        listener.sample_stream(
            LISTEN,
            &[],
            SAMPLE_DURATION,
            NonZeroUsize::new(32).ok_or_else(|| Error::Config("invalid listener row limit".to_owned()))?,
        ),
    );
    let mutation = mutation::exercise(&mutator, guest.name());
    let (sample, mutation) = tokio::join!(stream, mutation);
    let sample = sample
        .map_err(|_| {
            Error::Client(ClientError::Timeout {
                operation: LISTEN,
                duration: SAMPLE_DEADLINE,
            })
        })
        .and_then(|result| result.map_err(Error::Client));
    let (raw, id) = match (sample, mutation) {
        (Ok(raw), Ok(id)) => (raw, id),
        (Err(first), Err(second)) => {
            return Err(Error::FixtureFailures {
                router: guest.name().to_owned(),
                failures: vec![first, second],
            });
        }
        (Err(error), _) | (_, Err(error)) => return Err(error),
    };
    let events = Client::decode_change_rows::<Interface>(LISTEN, &raw)?;
    if !completed(&events, &id) {
        return Err(assertion(
            guest.name(),
            LISTEN,
            "owned create/change/remove events were not all observed",
        ));
    }
    let identities = call(&listener, "/system/identity/print", &[]).await?;
    let identities = Client::decode_rows::<Identity>("/system/identity/print", &identities)?;
    if identities.len() != 1 || identities[0].name.as_ref().is_none_or(String::is_empty) {
        return Err(assertion(
            guest.name(),
            "/system/identity/print",
            "connection was not reusable after listener cancellation",
        ));
    }
    let mut changed = Vec::new();
    let mut removed = Vec::new();
    for (row, event) in raw.iter().zip(&events) {
        match event {
            RowChange::Changed(_) => {
                let mut row = row.clone();
                row.remove(".dead");
                changed.push(row);
            }
            RowChange::Removed(_) => removed.push(row.clone()),
        }
    }
    let responses = [
        capture::<Interface>(LISTEN, &changed)?,
        capture::<RemovedRow>(LISTEN, &removed)?,
    ]
    .into_iter()
    .flatten()
    .collect();
    Ok(InterfaceNotificationAudit {
        responses,
        rows: raw.len(),
    })
}

/// Require all three owned states; another interface's event cannot satisfy them.
fn completed(events: &[RowChange<Interface>], id: &RouterOsId) -> bool {
    ["audit-created", "audit-changed"].iter().all(|comment| events.iter().any(|event| matches!(event,
        RowChange::Changed(row) if row.id.as_ref() == Some(id) && row.name.as_ref().is_some_and(|name| name.as_str() == FIXTURE_NAME) && row.comment.as_deref() == Some(*comment)
    ))) && events.iter().any(|event| matches!(event, RowChange::Removed(row) if row.id() == id))
}

/// Bound a finite call without losing exact command context on timeout.
async fn call(client: &Client, command: &'static str, attributes: &[(&str, Option<&str>)]) -> Result<Vec<Row>> {
    bounded(command, CALL_DEADLINE, client.call(command, attributes)).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(id: &str, comment: &str) -> RowChange<Interface> {
        RowChange::Changed(Interface {
            id: Some(id.parse().unwrap()),
            name: Some(FIXTURE_NAME.parse().unwrap()),
            comment: Some(comment.to_owned()),
            ..Interface::default()
        })
    }

    #[test]
    fn completion_requires_create_change_and_removal_of_the_owned_identifier() {
        let id = "*2".parse().unwrap();
        let removal = Client::decode_change_rows::<Interface>(
            LISTEN,
            &[Row::from([
                (".id".to_owned(), "*2".to_owned()),
                (".dead".to_owned(), "true".to_owned()),
            ])],
        )
        .unwrap()
        .remove(0);
        let mut events = vec![event("*2", "audit-created"), event("*2", "audit-changed")];
        assert!(!completed(&events, &id));
        events.push(removal);
        assert!(completed(&events, &id));
        events[1] = event("*3", "audit-changed");
        assert!(!completed(&events, &id));
        events[1] = event("*2", "audit-changed");
        if let RowChange::Changed(row) = &mut events[0] {
            row.name = Some("other-bridge".parse().unwrap());
        }
        assert!(!completed(&events, &id));
    }
}
