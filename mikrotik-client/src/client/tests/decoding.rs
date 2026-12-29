// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

#[test]
fn malformed_sensitive_values_never_reach_decode_diagnostics() {
    #[derive(Debug, Deserialize)]
    struct Response {
        #[serde(rename = "password")]
        _password: u32,
    }

    let row = Row::from([("password".into(), "private-canary".into())]);
    let Error::Decode(error) = Client::decode_rows::<Response>("/test/print", &[row]).unwrap_err() else {
        panic!("expected decode error");
    };
    assert_eq!(error.row()["password"], "<redacted>");
    assert!(!format!("{error:?} {error}").contains("private-canary"));
    assert!(error.message().contains("sensitive fields"));
}

#[tokio::test]
async fn typed_non_print_calls_decode_file_chunks_and_reject_unknown_fields() {
    let (client_stream, mut server_stream) = tokio::io::duplex(4096);
    let server = tokio::spawn(async move {
        for extra in [false, true] {
            let (tag, words) = read_command_sentence(&mut server_stream).await;
            assert!(words.iter().any(|word| word == "/file/read"));
            assert!(words.iter().any(|word| word == "=file=audit.txt"));
            let tag_word = format!(".tag={tag}");
            let mut words = vec![b"!re".as_slice(), b"=data=audit".as_slice(), tag_word.as_bytes()];
            if extra {
                words.push(b"=unexpected=value");
            }
            server_stream.write_all(&sentence(&words)).await.unwrap();
            server_stream
                .write_all(&sentence(&[b"!done", tag_word.as_bytes()]))
                .await
                .unwrap();
        }
    });
    let client = test_client(client_stream);
    let rows = client
        .call_typed::<FileReadChunk>("/file/read", &[("file", Some("audit.txt"))])
        .await
        .unwrap();
    assert_eq!(rows[0].data.as_ref().unwrap().expose_secret(), b"audit");
    let error = client
        .call_typed::<FileReadChunk>("/file/read", &[("file", Some("audit.txt"))])
        .await
        .unwrap_err();
    let Error::Decode(error) = error else {
        panic!("expected decoding failure");
    };
    assert_eq!(error.command(), "/file/read");
    assert!(!error.to_string().contains("audit"));
    server.await.unwrap();
}

#[tokio::test]
async fn typed_installation_checks_preserve_progress_and_integrity_traps() {
    let (client_stream, mut server_stream) = tokio::io::duplex(4096);
    let server = tokio::spawn(async move {
        let (tag, words) = read_command_sentence(&mut server_stream).await;
        assert!(words.iter().any(|word| word == "/system/check-installation"));
        let tag_word = format!(".tag={tag}");
        for (section, status) in [("0", "checked 0%"), ("4", "installation is ok")] {
            let section_word = format!("=.section={section}");
            let status_word = format!("=status={status}");
            server_stream
                .write_all(&sentence(&[
                    b"!re",
                    section_word.as_bytes(),
                    status_word.as_bytes(),
                    tag_word.as_bytes(),
                ]))
                .await
                .unwrap();
        }
        server_stream
            .write_all(&sentence(&[b"!done", tag_word.as_bytes()]))
            .await
            .unwrap();
        let tag = read_command_tag(&mut server_stream).await;
        let tag_word = format!(".tag={tag}");
        server_stream
            .write_all(&sentence(&[
                b"!trap",
                b"=category=4",
                b"=message=damaged system package: bad image",
                tag_word.as_bytes(),
            ]))
            .await
            .unwrap();
    });
    let client = test_client(client_stream);
    let progress = client
        .call_audited::<InstallationCheckProgress>("/system/check-installation", &[])
        .await
        .unwrap();
    assert_eq!(progress.rows().len(), 2);
    assert_eq!(progress.rows()[1].section, Some(4));
    assert_eq!(progress.rows()[1].status.as_deref(), Some("installation is ok"));
    assert!(progress.row_fields().iter().all(|row| row.ignored_fields().is_empty()));
    let error = client
        .call_typed::<InstallationCheckProgress>("/system/check-installation", &[])
        .await
        .unwrap_err();
    assert!(
        matches!(error, Error::Trap { command, category: Some(TrapCategory::GeneralFailure), message } if command == "/system/check-installation" && message == "damaged system package: bad image")
    );
    server.await.unwrap();
}

#[tokio::test]
async fn typed_print_deserializes_reply_rows() {
    let (client_stream, mut server_stream) = tokio::io::duplex(4096);
    let server = tokio::spawn(async move {
        send_reply_and_done(&mut server_stream, &[b"=name=router"]).await;
    });
    let client = test_client(client_stream);

    let rows = client
        .print::<TestIdentity>(PrintCommand::System(System::Identity))
        .await
        .unwrap();
    assert_eq!(
        rows,
        vec![TestIdentity {
            name: "router".to_owned()
        }]
    );
    server.await.unwrap();
}

#[tokio::test]
async fn generic_print_runner_returns_the_reply_row_count() {
    let (client_stream, mut server_stream) = tokio::io::duplex(4096);
    let server = tokio::spawn(async move {
        send_reply_and_done(&mut server_stream, &[b"=name=router"]).await;
    });
    let client = test_client(client_stream);

    assert_eq!(
        crate::print::run(&client, PrintCommand::System(System::Identity))
            .await
            .unwrap(),
        1
    );
    server.await.unwrap();
}

#[tokio::test]
async fn typed_print_reports_the_failing_row_and_command() {
    let (client_stream, mut server_stream) = tokio::io::duplex(4096);
    let server = tokio::spawn(async move {
        send_reply_and_done(&mut server_stream, &[b"=unexpected=value"]).await;
    });
    let client = test_client(client_stream);

    let error = client
        .print::<TestIdentity>(PrintCommand::System(System::Identity))
        .await
        .unwrap_err();
    let Error::Decode(error) = error else {
        panic!("expected row decode error");
    };
    assert_eq!(error.command(), "/system/identity/print");
    assert_eq!(error.row_index(), 0);
    assert_eq!(error.model(), core::any::type_name::<TestIdentity>());
    assert_eq!(error.row().get("unexpected").map(String::as_str), Some("value"));
    server.await.unwrap();
}

#[tokio::test]
async fn typed_print_rejects_unknown_fields_with_command_and_model_context() {
    let (client_stream, mut server_stream) = tokio::io::duplex(4096);
    let server = tokio::spawn(async move {
        send_reply_and_done(&mut server_stream, &[b"=name=router", b"=future-field=value"]).await;
    });
    let client = test_client(client_stream);

    let error = client
        .print::<TestIdentity>(PrintCommand::System(System::Identity))
        .await
        .unwrap_err();
    let Error::Decode(error) = error else {
        panic!("expected row decode error");
    };
    assert_eq!(error.command(), "/system/identity/print");
    assert_eq!(error.model(), core::any::type_name::<TestIdentity>());
    assert!(error.message().contains("`future-field`"));
    server.await.unwrap();
}

#[tokio::test]
async fn audited_print_retains_observed_and_ignored_fields() {
    let (client_stream, mut server_stream) = tokio::io::duplex(4096);
    let server = tokio::spawn(async move {
        send_reply_and_done(&mut server_stream, &[b"=name=router", b"=future-field=value"]).await;
    });
    let client = test_client(client_stream);

    let audited = client
        .print_audited::<TestIdentity>(PrintCommand::System(System::Identity))
        .await
        .unwrap();

    assert_eq!(audited.model(), core::any::type_name::<TestIdentity>());
    assert_eq!(
        audited.rows(),
        &[TestIdentity {
            name: "router".to_owned()
        }]
    );
    assert_eq!(audited.row_fields().len(), 1);
    assert_eq!(audited.row_fields()[0].row_index(), 0);
    assert_eq!(
        audited.row_fields()[0].observed_fields(),
        &BTreeSet::from(["future-field".to_owned(), "name".to_owned()])
    );
    assert_eq!(
        audited.row_fields()[0].ignored_fields(),
        &BTreeSet::from(["future-field".to_owned()])
    );
    server.await.unwrap();
}
