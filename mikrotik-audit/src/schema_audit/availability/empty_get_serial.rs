// SPDX-License-Identifier: MIT OR Apache-2.0

//! Getter grammar from a fresh owned v6 guest's local console.

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::io;
use std::path::PathBuf;

use mikrotik_client::Client;
use mikrotik_types::RouterOsId;
use tokio::time::timeout;

use super::DEADLINE;
use super::plans::ProbeKind;
use crate::Error;
use crate::Result;
use crate::schema_audit::inventory::CommandCoverage;
use crate::schema_audit::inventory::LocalPropertyGrammar;
use crate::schema_audit::inventory::serial_getter_grammars;

/// Property names keyed by the exact getter path; no values enter this metadata.
pub(super) type GetterGrammars = BTreeMap<String, LocalPropertyGrammar>;

/// A temporary local account is removed by its returned ID before API workers start.
pub(super) async fn inspect(
    client: &Client,
    socket: PathBuf,
    pending: &[(CommandCoverage, ProbeKind)],
) -> Result<GetterGrammars> {
    const USER: &str = "audit-empty-get-local-help";
    const PASSWORD: &str = "owned-temporary-help";
    let added = timeout(
        DEADLINE,
        client.call_with_completion(
            "/user/add",
            &[
                ("name", Some(USER)),
                ("group", Some("full")),
                ("password", Some(PASSWORD)),
            ],
        ),
    )
    .await
    .map_err(|_| Error::Io(io::Error::other("/user/add: getter help account deadline exceeded")))??;
    let id = added
        .completion
        .get("ret")
        .filter(|id| id.parse::<RouterOsId>().is_ok())
        .ok_or_else(|| Error::Io(io::Error::other("owned getter help account ID missing")))?;
    let menus = pending
        .iter()
        .filter_map(|(entry, _)| entry.command.strip_suffix("/get").map(str::to_owned))
        .collect();
    let grammar = serial_getter_grammars(socket, USER.into(), PASSWORD.into(), menus).await;
    timeout(DEADLINE, client.call("/user/remove", &[("numbers", Some(id))]))
        .await
        .map_err(|_| Error::Io(io::Error::other("/user/remove: getter help account deadline exceeded")))??;
    let grammar = grammar.map_err(|message| Error::Io(io::Error::other(format!("local getter grammar: {message}"))))?;
    Ok(grammar
        .into_iter()
        .map(|(menu, grammar)| {
            let grammar = match grammar {
                LocalPropertyGrammar::Fields(fields) if is_parent_menu(&fields) => {
                    LocalPropertyGrammar::Failed("property query returned parent command completion".into())
                }
                grammar => grammar,
            };
            (format!("{menu}/get"), grammar)
        })
        .collect())
}

/// Parent command completion cannot serve as property discovery evidence.
fn is_parent_menu(fields: &BTreeSet<String>) -> bool {
    ["print", "get", "set"].iter().all(|verb| fields.contains(*verb))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parent_verbs_do_not_become_readable_property_evidence() {
        let verbs = BTreeSet::from(["print".into(), "get".into(), "set".into(), "comment".into()]);
        assert!(is_parent_menu(&verbs));
        assert!(!is_parent_menu(&BTreeSet::from(["disabled".into(), "comment".into()])));
        assert!(!is_parent_menu(&BTreeSet::new()));
    }
}
