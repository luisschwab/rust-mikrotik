// SPDX-License-Identifier: MIT OR Apache-2.0

use mikrotik_types::api::events::RowChange;

use super::*;

#[tokio::test]
async fn binary_stream_decode_failure_cancels_and_preserves_connection() {
    let (client_stream, mut server_stream) = tokio::io::duplex(4096);
    let server = tokio::spawn(async move {
        let mut pending = Vec::new();
        let (tag, _) = read_command_sentence_buffered(&mut server_stream, &mut pending).await;
        let tag_word = format!(".tag={tag}");
        server_stream
            .write_all(&sentence(&[b"!re", tag_word.as_bytes(), b"=data=private\xff"]))
            .await
            .unwrap();
        let (cancel_tag, cancel) = read_command_sentence_buffered(&mut server_stream, &mut pending).await;
        assert_eq!(cancel_tag, tag);
        assert!(cancel.iter().any(|word| word == "/cancel"));
        server_stream
            .write_all(&sentence(&[b"!done", tag_word.as_bytes()]))
            .await
            .unwrap();
        let (print_tag, _) = read_command_sentence_buffered(&mut server_stream, &mut pending).await;
        let print_tag_word = format!(".tag={print_tag}");
        let mut response = sentence(&[b"!re", print_tag_word.as_bytes(), b"=name=router"]);
        response.extend_from_slice(&sentence(&[b"!done", print_tag_word.as_bytes()]));
        server_stream.write_all(&response).await.unwrap();
    });
    let client = test_client(client_stream);
    let error = client
        .sample_stream("/file/read", &[], Duration::from_secs(1), NonZeroUsize::new(8).unwrap())
        .await
        .unwrap_err();
    assert!(matches!(error, Error::Decode(_)));
    assert!(!error.to_string().contains("private"));
    assert_eq!(client.call("/system/identity/print", &[]).await.unwrap().len(), 1);
    server.await.unwrap();
}

#[tokio::test]
async fn stream_outcome_retains_native_progress_and_trap_without_leaking_debug_values() {
    let (client_stream, mut server_stream) = tokio::io::duplex(4096);
    let server = tokio::spawn(async move {
        let tag = read_command_tag(&mut server_stream).await;
        let tag_word = format!(".tag={tag}");
        let mut response = sentence(&[b"!re", tag_word.as_bytes(), b"=bytes=64", b"=contents=private-progress"]);
        response.extend_from_slice(&sentence(&[
            b"!trap",
            tag_word.as_bytes(),
            b"=category=0",
            b"=message=private-native-trap",
        ]));
        response.extend_from_slice(&sentence(&[b"!done", tag_word.as_bytes()]));
        server_stream.write_all(&response).await.unwrap();
        send_reply_and_done(&mut server_stream, &[b"=name=router"]).await;
    });
    let client = test_client(client_stream);
    let sample = client
        .sample_stream_with_outcome("/disk/test", &[], Duration::from_secs(1), NonZeroUsize::new(8).unwrap())
        .await
        .unwrap();
    assert_eq!(sample.rows()[0].get("bytes").map(String::as_str), Some("64"));
    let debug = format!("{sample:?}");
    assert!(!debug.contains("private-progress"));
    assert!(!debug.contains("private-native-trap"));
    assert!(matches!(sample.termination(), StreamTermination::Trap(error) if error.command() == Some("/disk/test")));
    let (rows, termination) = sample.into_parts();
    assert_eq!(rows.len(), 1);
    assert!(matches!(termination, StreamTermination::Trap(Error::Trap { .. })));
    assert_eq!(client.call("/system/identity/print", &[]).await.unwrap().len(), 1);
    server.await.unwrap();
}

#[tokio::test]
async fn stream_row_limit_sends_cancel_and_preserves_the_connection() {
    let (client_stream, mut server_stream) = tokio::io::duplex(4096);
    let server = tokio::spawn(async move {
        let mut pending = Vec::new();
        let (tag, command) = read_command_sentence_buffered(&mut server_stream, &mut pending).await;
        assert!(command.iter().any(|word| word == "/interface/listen"));
        let tag_word = format!(".tag={tag}");
        server_stream
            .write_all(&sentence(&[b"!re", tag_word.as_bytes(), b"=name=ether2"]))
            .await
            .unwrap();
        let (cancel_tag, cancel) = read_command_sentence_buffered(&mut server_stream, &mut pending).await;
        assert_eq!(cancel_tag, tag);
        assert!(cancel.iter().any(|word| word == "/cancel"));
        assert!(cancel.iter().any(|word| word == &format!("=tag={tag}")));
        server_stream
            .write_all(&sentence(&[b"!done", tag_word.as_bytes()]))
            .await
            .unwrap();
        let (print_tag, print) = read_command_sentence_buffered(&mut server_stream, &mut pending).await;
        assert!(print.iter().any(|word| word == "/system/identity/print"));
        let print_tag_word = format!(".tag={print_tag}");
        server_stream
            .write_all(&sentence(&[b"!re", print_tag_word.as_bytes(), b"=name=router"]))
            .await
            .unwrap();
        server_stream
            .write_all(&sentence(&[b"!done", print_tag_word.as_bytes()]))
            .await
            .unwrap();
    });
    let client = test_client(client_stream);
    let rows = client
        .sample_stream(
            "/interface/listen",
            &[],
            Duration::from_secs(1),
            NonZeroUsize::new(1).unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].get("name").map(String::as_str), Some("ether2"));
    assert_eq!(client.call("/system/identity/print", &[]).await.unwrap().len(), 1);
    server.await.unwrap();
}

#[tokio::test]
async fn stream_deadline_cancels_even_without_reply_rows() {
    let (client_stream, mut server_stream) = tokio::io::duplex(4096);
    let server = tokio::spawn(async move {
        let mut pending = Vec::new();
        let (tag, _) = read_command_sentence_buffered(&mut server_stream, &mut pending).await;
        let (cancel_tag, cancel) = read_command_sentence_buffered(&mut server_stream, &mut pending).await;
        assert_eq!(cancel_tag, tag);
        assert!(cancel.iter().any(|word| word == "/cancel"));
        let (print_tag, print) = read_command_sentence_buffered(&mut server_stream, &mut pending).await;
        assert!(print.iter().any(|word| word == "/system/identity/print"));
        let print_tag_word = format!(".tag={print_tag}");
        server_stream
            .write_all(&sentence(&[b"!re", print_tag_word.as_bytes(), b"=name=router"]))
            .await
            .unwrap();
        server_stream
            .write_all(&sentence(&[b"!done", print_tag_word.as_bytes()]))
            .await
            .unwrap();
    });
    let client = test_client(client_stream);
    let rows = client
        .sample_stream(
            "/interface/listen",
            &[],
            Duration::from_millis(10),
            NonZeroUsize::new(2).unwrap(),
        )
        .await
        .unwrap();
    assert!(rows.is_empty());
    assert_eq!(client.call("/system/identity/print", &[]).await.unwrap().len(), 1);
    server.await.unwrap();
}

#[tokio::test]
async fn sampled_listener_preserves_updates_and_sparse_removals_in_order() {
    let (stream, mut peer) = tokio::io::duplex(4096);
    let server = tokio::spawn(async move {
        let tag = format!(".tag={}", read_command_tag(&mut peer).await);
        let mut bytes = sentence(&[b"!re", tag.as_bytes(), b"=.dead=false", b"=name=edge"]);
        bytes.extend(sentence(&[b"!re", tag.as_bytes(), b"=.dead=true", b"=.id=*A"]));
        bytes.extend(sentence(&[b"!done", tag.as_bytes()]));
        peer.write_all(&bytes).await.unwrap();
    });
    let changes = test_client(stream)
        .sample_changes::<TestIdentity>(
            "/system/identity/listen",
            &[],
            Duration::from_secs(2),
            NonZeroUsize::new(4).unwrap(),
        )
        .await
        .unwrap();
    assert!(
        matches!(&changes[..],[RowChange::Changed(row),RowChange::Removed(removed)] if row.name=="edge" && removed.id().as_str()=="*A")
    );
    server.await.unwrap();
}

#[test]
fn invalid_listener_markers_report_the_original_index_and_redact_secrets() {
    let path = "/system/identity/listen";
    for marker in ["", "not-a-boolean"] {
        let rows = [
            Row::from([("name".into(), "first".into())]),
            Row::from([
                (".dead".into(), marker.into()),
                ("password".into(), "private-value".into()),
            ]),
        ];
        let Err(Error::Decode(error)) = Client::decode_change_rows::<TestIdentity>(path, &rows) else {
            panic!("malformed marker accepted")
        };
        assert_eq!(error.command(), path);
        assert_eq!(error.row_index(), 1);
        assert!(!format!("{error:?}").contains("private-value"));
    }
}
