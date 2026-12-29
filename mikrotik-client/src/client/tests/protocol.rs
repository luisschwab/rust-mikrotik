// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;
use crate::client::binary::text_row;

#[test]
fn row_conversion_drops_none_values() {
    let attributes = BinaryRow::from_attributes([
        ("dst-address".to_owned(), Some(b"0.0.0.0/0".to_vec())),
        ("comment".to_owned(), None),
    ]);
    let row = text_row(&attributes, "/ip/route/print", 0).unwrap();

    assert_eq!(row.get("dst-address").map(String::as_str), Some("0.0.0.0/0"));
    assert!(!row.contains_key("comment"));
}

#[test]
fn traps_are_classified_without_losing_command_context() {
    let permission = classify_trap(
        "/ip/address/print",
        TrapResponse {
            tag: Tag::new(),
            category: None,
            message: Some("not enough permissions (9)".to_owned()),
        },
    );
    assert!(matches!(
        permission,
        Error::PermissionDenied { command, .. } if command == "/ip/address/print"
    ));

    let unsupported = classify_trap(
        "/interface/wifi/print",
        TrapResponse {
            tag: Tag::new(),
            category: None,
            message: Some("no such command".to_owned()),
        },
    );
    assert!(matches!(
        unsupported,
        Error::UnsupportedCommand { command, .. } if command == "/interface/wifi/print"
    ));

    for message in ["permission denied", "operation not permitted"] {
        assert!(matches!(
            classify_trap(
                "/test/print",
                TrapResponse {
                    tag: Tag::new(),
                    category: None,
                    message: Some(message.to_owned()),
                },
            ),
            Error::PermissionDenied { .. }
        ));
    }
    assert!(matches!(
        classify_trap(
            "/test/print",
            TrapResponse {
                tag: Tag::new(),
                category: None,
                message: Some("unknown command name".to_owned()),
            },
        ),
        Error::UnsupportedCommand { .. }
    ));
    assert!(matches!(
        classify_trap(
            "/test/print",
            TrapResponse {
                tag: Tag::new(),
                category: Some(TrapCategory::GeneralFailure),
                message: Some("generic failure".to_owned()),
            },
        ),
        Error::Trap {
            category: Some(TrapCategory::GeneralFailure),
            ..
        }
    ));
    let message_less = classify_trap(
        "/system/note/edit",
        TrapResponse {
            tag: Tag::new(),
            category: Some(TrapCategory::TTYFailure),
            message: None,
        },
    );
    assert!(matches!(
        message_less,
        Error::Trap { command, category: Some(TrapCategory::TTYFailure), message }
            if command == "/system/note/edit" && message.contains("without a message")
    ));
}

#[test]
fn scripting_category_preserves_program_controlled_trap_text() {
    for command in ["/for", "/do", "/system/script/run"] {
        for message in [
            "unknown command",
            "no such command",
            "permission denied",
            "operation not permitted",
        ] {
            let error = classify_trap(
                command,
                TrapResponse {
                    tag: Tag::new(),
                    category: Some(TrapCategory::ScriptingFailure),
                    message: Some(message.into()),
                },
            );
            assert!(matches!(error, Error::Trap {
                command: actual_command,
                category: Some(TrapCategory::ScriptingFailure),
                message: actual_message,
            } if actual_command == command && actual_message == message));
        }
    }
}

#[tokio::test]
async fn captured_root_literals_do_not_impersonate_permission_or_availability_errors() {
    let captures: serde_json::Value = serde_json::from_str(include_str!(
        "../../../tests/fixtures/chr-root-literal-classification.json"
    ))
    .unwrap();
    assert_eq!(captures.as_array().unwrap().len(), 16);
    for capture in captures.as_array().unwrap() {
        let command = capture["command"].as_str().unwrap();
        let marker = capture["traps"][0]["message"].as_str().unwrap().to_owned();
        let (client_stream, mut server_stream) = tokio::io::duplex(4096);
        let expected_command = command.to_owned();
        let expected_marker = marker.clone();
        let server = tokio::spawn(async move {
            let (tag, words) = read_command_sentence(&mut server_stream).await;
            assert!(words.contains(&expected_command));
            let tag_word = format!(".tag={tag}");
            let message_word = format!("=message={expected_marker}");
            server_stream
                .write_all(&sentence(&[b"!trap", message_word.as_bytes(), tag_word.as_bytes()]))
                .await
                .unwrap();
            server_stream
                .write_all(&sentence(&[b"!done", tag_word.as_bytes()]))
                .await
                .unwrap();
            send_reply_and_done(&mut server_stream, &[b"=name=CHR"]).await;
        });
        let client = test_client(client_stream);
        let argument = if command == "/error" { "message" } else { "value" };
        let error = client.call(command, &[(argument, Some(&marker))]).await.unwrap_err();
        assert!(matches!(error, Error::Trap { command: actual, category: None, message }
            if actual == command && message == marker));
        assert_eq!(
            client.call("/system/identity/print", &[]).await.unwrap()[0]["name"],
            "CHR"
        );
        server.await.unwrap();
    }
}

#[tokio::test]
async fn stored_script_literals_and_versioned_execute_results_keep_wire_semantics() {
    let captures: serde_json::Value = serde_json::from_str(include_str!(
        "../../../tests/fixtures/chr-stored-script-literal-results.json"
    ))
    .unwrap();
    assert_eq!(captures.as_array().unwrap().len(), 16);
    for capture in captures.as_array().unwrap() {
        let command = capture["command"].as_str().unwrap();
        let trap = capture["traps"]
            .as_array()
            .unwrap()
            .first()
            .map(|trap| trap["message"].as_str().unwrap().to_owned());
        let scalar = capture["completion"]["ret"].as_str().map(str::to_owned);
        let (client_stream, mut server_stream) = tokio::io::duplex(4096);
        let expected_trap = trap.clone();
        let expected_scalar = scalar.clone();
        let server = tokio::spawn(async move {
            let tag = read_command_tag(&mut server_stream).await;
            let tag_word = format!(".tag={tag}");
            if let Some(message) = expected_trap {
                let word = format!("=message={message}");
                server_stream
                    .write_all(&sentence(&[b"!trap", word.as_bytes(), tag_word.as_bytes()]))
                    .await
                    .unwrap();
            }
            let mut words: Vec<&[u8]> = vec![b"!done", tag_word.as_bytes()];
            let scalar_word = expected_scalar.map(|value| format!("=ret={value}"));
            if let Some(word) = &scalar_word {
                words.push(word.as_bytes());
            }
            server_stream.write_all(&sentence(&words)).await.unwrap();
            send_reply_and_done(&mut server_stream, &[b"=name=CHR"]).await;
        });
        let client = test_client(client_stream);
        let reply = client.call_with_completion(command, &[]).await;
        if let Some(expected) = trap {
            assert!(
                matches!(reply, Err(Error::Trap { command: actual, category: None, message }) if actual == command && message == expected)
            );
        } else {
            let reply = reply.unwrap();
            assert!(reply.rows.is_empty());
            assert_eq!(reply.completion.get("ret"), scalar.as_ref());
        }
        assert_eq!(
            client.call("/system/identity/print", &[]).await.unwrap()[0]["name"],
            "CHR"
        );
        server.await.unwrap();
    }
}

#[tokio::test]
async fn raw_call_writes_a_command_and_collects_rows() {
    let (client_stream, mut server_stream) = tokio::io::duplex(4096);
    let server = tokio::spawn(async move {
        send_reply_and_done(&mut server_stream, &[b"=name=router", b"=flag="]).await;
    });
    let client = test_client(client_stream);

    assert_eq!(client.config().socket_address(), "192.0.2.1:8728");
    let rows = client
        .call("/system/identity/print", &[("detail", None)])
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].get("name").map(String::as_str), Some("router"));
    assert_eq!(rows[0].get("flag").map(String::as_str), Some(""));
    server.await.unwrap();
}

#[tokio::test]
async fn equality_filters_use_query_words_and_keep_completion() {
    let (client_stream, mut server_stream) = tokio::io::duplex(4096);
    let server = tokio::spawn(async move {
        let (tag, words) = read_command_sentence(&mut server_stream).await;
        assert!(words.contains(&"/log/print".to_owned()));
        assert!(words.contains(&"=.proplist=.id,message".to_owned()));
        assert!(words.contains(&"?buffer=auditMemoryfirst".to_owned()));
        assert!(words.contains(&"?message=public-marker".to_owned()));
        assert!(!words.iter().any(|word| word.starts_with("=where=")));
        let tag_word = format!(".tag={tag}");
        server_stream
            .write_all(&sentence(&[b"!done", b"=ret=filtered", tag_word.as_bytes()]))
            .await
            .unwrap();
    });
    let result = test_client(client_stream)
        .call_with_equal_filters(
            "/log/print",
            &[(".proplist", Some(".id,message"))],
            &[("buffer", "auditMemoryfirst"), ("message", "public-marker")],
        )
        .await
        .unwrap();
    assert!(result.rows.is_empty());
    assert_eq!(result.completion.get("ret").map(String::as_str), Some("filtered"));
    server.await.unwrap();
}

#[tokio::test]
async fn raw_call_retains_done_scalar_without_changing_row_only_call() {
    let (client_stream, mut server_stream) = tokio::io::duplex(4096);
    let server = tokio::spawn(async move {
        let tag = read_command_tag(&mut server_stream).await;
        let tag_word = format!(".tag={tag}");
        server_stream
            .write_all(&sentence(&[b"!done", b"=ret=private-value", tag_word.as_bytes()]))
            .await
            .unwrap();
        let tag = read_command_tag(&mut server_stream).await;
        let tag_word = format!(".tag={tag}");
        server_stream
            .write_all(&sentence(&[b"!done", b"=ret=second-value", tag_word.as_bytes()]))
            .await
            .unwrap();
    });
    let client = test_client(client_stream);
    let result = client
        .call_with_completion("/system/identity/get", &[("value-name", Some("name"))])
        .await
        .unwrap();
    assert!(result.rows.is_empty());
    assert_eq!(result.completion.get("ret").map(String::as_str), Some("private-value"));
    assert!(!format!("{result:?}").contains("private-value"));
    assert!(
        client
            .call("/system/identity/get", &[("value-name", Some("name"))])
            .await
            .unwrap()
            .is_empty()
    );
    server.await.unwrap();
}

#[tokio::test]
async fn raw_reply_preserves_explicit_empty_fields() {
    let (client_stream, mut server_stream) = tokio::io::duplex(4096);
    let server = tokio::spawn(async move {
        send_reply_and_done(&mut server_stream, &[b"=passive=", b"=comment=", b"=bare"]).await;
    });
    let client = test_client(client_stream);
    let rows = client
        .call("/routing/ospf/interface-template/print", &[])
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].get("passive").map(String::as_str), Some(""));
    assert_eq!(rows[0].get("comment").map(String::as_str), Some(""));
    assert!(!rows[0].contains_key("bare"));
    server.await.unwrap();
}

#[tokio::test]
async fn raw_completion_distinguishes_empty_scalar_from_missing_scalar() {
    let (client_stream, mut server_stream) = tokio::io::duplex(4096);
    let server = tokio::spawn(async move {
        for words in [
            vec![b"!done".as_slice(), b"=ret=".as_slice()],
            vec![b"!done".as_slice()],
        ] {
            let tag = read_command_tag(&mut server_stream).await;
            let tag_word = format!(".tag={tag}");
            let mut words = words;
            words.push(tag_word.as_bytes());
            server_stream.write_all(&sentence(&words)).await.unwrap();
        }
    });
    let client = test_client(client_stream);
    let empty = client.call_with_completion("/jobname", &[]).await.unwrap();
    assert_eq!(empty.completion.get("ret").map(String::as_str), Some(""));
    let missing = client.call_with_completion("/nothing", &[]).await.unwrap();
    assert!(!missing.completion.contains_key("ret"));
    server.await.unwrap();
}

#[tokio::test]
async fn call_reports_empty_trap_fatal_and_transport_close_outcomes() {
    async fn run(words: &[&[u8]]) -> Result<Vec<Row>> {
        let (client_stream, mut server_stream) = tokio::io::duplex(4096);
        let response_words = words.iter().map(|word| word.to_vec()).collect::<Vec<_>>();
        let server = tokio::spawn(async move {
            let tag = read_command_tag(&mut server_stream).await;
            let tag_word = format!(".tag={tag}");
            let mut borrowed = Vec::with_capacity(response_words.len() + 1);
            borrowed.push(response_words[0].as_slice());
            if response_words[0].as_slice() != b"!fatal" {
                borrowed.push(tag_word.as_bytes());
            }
            borrowed.extend(response_words[1..].iter().map(Vec::as_slice));
            server_stream.write_all(&sentence(&borrowed)).await.unwrap();
        });
        let result = test_client(client_stream).call("/test/print", &[]).await;
        server.await.unwrap();
        result
    }

    assert!(run(&[b"!empty"]).await.unwrap().is_empty());
    assert!(matches!(
        run(&[b"!trap", b"=message=generic failure"]).await,
        Err(Error::Trap { command, .. }) if command == "/test/print"
    ));
    assert!(matches!(
        run(&[b"!fatal", b"shutdown"]).await,
        Err(Error::Fatal { command, reason }) if command == "/test/print" && reason == "shutdown"
    ));

    let (client_stream, server_stream) = tokio::io::duplex(64);
    drop(server_stream);
    assert!(matches!(
        test_client(client_stream).call("/test/print", &[]).await,
        Err(Error::Transport { command: Some(command), .. }) if command == "/test/print"
    ));
}

#[tokio::test]
async fn call_ignores_other_command_events_and_reports_a_clean_transport_close() {
    let (client_stream, mut server_stream) = tokio::io::duplex(4096);
    let server = tokio::spawn(async move {
        let tag = read_command_tag(&mut server_stream).await;
        let wrong_tag = Tag::new();
        assert_ne!(wrong_tag, tag);
        let wrong_tag_word = format!(".tag={wrong_tag}");
        let tag_word = format!(".tag={tag}");
        let mut response = sentence(&[b"!done", wrong_tag_word.as_bytes()]);
        response.extend_from_slice(&sentence(&[b"!empty", wrong_tag_word.as_bytes()]));
        response.extend_from_slice(&sentence(&[
            b"!trap",
            wrong_tag_word.as_bytes(),
            b"=message=other command failed",
        ]));
        response.extend_from_slice(&sentence(&[b"!done", tag_word.as_bytes()]));
        server_stream.write_all(&response).await.unwrap();
    });
    assert!(
        test_client(client_stream)
            .call("/test/print", &[])
            .await
            .unwrap()
            .is_empty()
    );
    server.await.unwrap();

    let (client_stream, mut server_stream) = tokio::io::duplex(4096);
    let server = tokio::spawn(async move {
        read_command_tag(&mut server_stream).await;
    });
    assert!(matches!(
        test_client(client_stream).call("/test/print", &[]).await,
        Err(Error::ConnectionClosed { command: Some(command) }) if command == "/test/print"
    ));
    server.await.unwrap();
}
