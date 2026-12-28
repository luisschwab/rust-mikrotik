// SPDX-License-Identifier: MIT OR Apache-2.0

//! Checked no-op comments for menus whose captured API replies discard them.

use super::Context;
use crate::schema_audit::inventory::CommandExercise;
use crate::schema_audit::inventory::CommandFailure;

/// Captured environment, NTP-key, Dude, and legacy ND-prefix comments are discarded.
/// Assert that behavior explicitly; an accepted call alone is never a mutation assertion.
pub(super) async fn exercise(context: &mut Context<'_>, owned: &[String]) -> Result<(), CommandFailure> {
    let before = context.read().await?;
    let id = &owned[0];
    let scalar = [("number", id.clone()), ("value-name", "comment".into())];
    let original = context.call("get", &scalar).await?;
    if original.completion.get("ret").map(String::as_str) != Some("") {
        return Err(context.mismatch("comment", "comment was not initially empty"));
    }
    let reply = context
        .call(
            "comment",
            &[("numbers", id.clone()), ("comment", "audit-ignored-comment".into())],
        )
        .await?;
    if !reply.rows.is_empty() || reply.completion.contains_key("ret") {
        return Err(context.mismatch("comment", "comment returned an unexpected result"));
    }
    let after = context.read().await?;
    for id in owned {
        let Some((before, after)) = super::find(&before, id).zip(super::find(&after, id)) else {
            return Err(context.mismatch("comment", "comment removed an owned row"));
        };
        if before != after {
            return Err(context.mismatch("comment", "comment changed its target or independent peer"));
        }
    }
    let current = context.call("get", &scalar).await?;
    if current.completion.get("ret").map(String::as_str) != Some("") {
        return Err(context.mismatch("comment", "comment retained an unexpected value"));
    }
    let entry = context.entry("comment");
    entry.assertions += 3 + owned.len();
    entry.exercise = CommandExercise::CheckedNoOp {
        assertions: entry.assertions,
    };
    Ok(())
}

#[cfg(test)]
mod tests {
    use mikrotik_common::row::Row;
    use mikrotik_common::serde::deserialize_with_ignored;
    use mikrotik_types::api::ip::Ipv6NdPrefix;

    #[test]
    fn captured_ntp_comments_keep_rows_and_scalar_unchanged() {
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../../../../tests/fixtures/chr-ntp-comment-noop.json")).unwrap();
        let calls = fixture["calls"].as_array().unwrap();
        assert_eq!(fixture["router_os_version"], "7.24.5");
        assert!(calls.iter().all(|call| call["traps"].as_array().unwrap().is_empty()));
        let prints: Vec<_> = calls
            .iter()
            .filter(|call| call["command"] == "/system/ntp/key/print")
            .collect();
        assert_eq!(prints.len(), 3);
        assert!(prints.iter().all(|call| call["rows"] == prints[0]["rows"]));
        let getters: Vec<_> = calls
            .iter()
            .filter(|call| call["command"] == "/system/ntp/key/get")
            .collect();
        assert_eq!(getters.len(), 3);
        assert!(getters.iter().all(|call| call["completion"]["ret"] == ""));
        assert_eq!(calls[3]["command"], "/system/ntp/key/comment");
        assert_eq!(calls[3]["completion"], serde_json::json!({}));
    }

    #[test]
    fn captured_v6_nd_prefix_comments_leave_typed_target_and_peer_unchanged() {
        let calls: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../tests/fixtures/chr-v6-nd-prefix-comment-noop.json"
        ))
        .unwrap();
        let calls = calls.as_array().unwrap();
        let before = &calls[0]["rows"];
        assert_eq!(before.as_array().unwrap().len(), 2);
        for row in before.as_array().unwrap() {
            let raw: Row = serde_json::from_value(row.clone()).unwrap();
            let mut ignored = Vec::new();
            let decoded =
                deserialize_with_ignored::<Ipv6NdPrefix, _>(&raw, |path| ignored.push(path.to_string())).unwrap();
            assert!(ignored.is_empty());
            assert!(decoded.comment.is_none());
            assert!(decoded.id.is_some());
            assert!(decoded.prefix.is_some());
        }
        assert_eq!(calls[1]["completion"]["ret"], "");
        assert_eq!(calls[2]["command"], "/ipv6/nd/prefix/comment");
        assert_eq!(calls[2]["completion"], serde_json::json!({}));
        assert_eq!(calls[3]["completion"]["ret"], "");
        assert_eq!(&calls[4]["rows"], before);
        assert_eq!(&calls[5]["rows"], before);
    }
}
