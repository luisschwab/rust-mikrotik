// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

#[tokio::test]
async fn captured_binary_script_values_decode_privately_on_both_heads() {
    let captures: serde_json::Value = serde_json::from_str(include_str!(
        "../../../tests/fixtures/chr-binary-script-environment.json"
    ))
    .unwrap();
    for capture in captures.as_array().unwrap() {
        let frames = capture["sentences_hex"].as_array().unwrap().clone();
        let (client_stream, mut server_stream) = tokio::io::duplex(4096);
        let server = tokio::spawn(async move {
            let tag = read_command_tag(&mut server_stream).await;
            let tag_word = format!(".tag={tag}").into_bytes();
            for frame in frames {
                let mut words = frame
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|word| {
                        word.as_str()
                            .unwrap()
                            .as_bytes()
                            .as_chunks::<2>()
                            .0
                            .iter()
                            .map(|hex| u8::from_str_radix(core::str::from_utf8(hex).unwrap(), 16).unwrap())
                            .collect::<Vec<_>>()
                    })
                    .collect::<Vec<_>>();
                words.push(tag_word.clone());
                server_stream
                    .write_all(&sentence(&words.iter().map(Vec::as_slice).collect::<Vec<_>>()))
                    .await
                    .unwrap();
            }
        });
        let rows = test_client(client_stream)
            .call_typed::<ScriptEnvironment>("/system/script/environment/print", &[])
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
        let expected: Vec<u8> = serde_json::from_value(capture["expected_bytes"].clone()).unwrap();
        assert_eq!(rows[0].value.as_ref().unwrap().expose_secret(), expected);
        assert!(!format!("{:?}", rows[0]).contains("255"));
        assert!(!serde_json::to_string(&rows).unwrap().contains("value"));
        server.await.unwrap();
    }
}

#[tokio::test]
async fn captured_legacy_binary_read_trap_preserves_command_and_connection() {
    let captures: serde_json::Value =
        serde_json::from_str(include_str!("../../../tests/fixtures/chr-binary-file.json")).unwrap();
    let capture = captures
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["version"] == "6.49.22" && row["command"] == "/file/read")
        .unwrap();
    let captured = capture["sentences_hex"].as_array().unwrap().clone();
    let (client_stream, mut server_stream) = tokio::io::duplex(4096);
    let server = tokio::spawn(async move {
        let tag = read_command_tag(&mut server_stream).await;
        let tag_word = format!(".tag={tag}").into_bytes();
        for words in captured {
            let mut words = words
                .as_array()
                .unwrap()
                .iter()
                .map(|word| {
                    word.as_str()
                        .unwrap()
                        .as_bytes()
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|hex| u8::from_str_radix(core::str::from_utf8(hex).unwrap(), 16).unwrap())
                        .collect::<Vec<_>>()
                })
                .collect::<Vec<_>>();
            words.push(tag_word.clone());
            server_stream
                .write_all(&sentence(&words.iter().map(Vec::as_slice).collect::<Vec<_>>()))
                .await
                .unwrap();
        }
        send_reply_and_done(&mut server_stream, &[b"=name=router"]).await;
    });
    let client = test_client(client_stream);
    let error = client.call_binary("/file/read", &[]).await.unwrap_err();
    assert!(matches!(error, Error::UnsupportedCommand { command, .. } if command == "/file/read"));
    assert_eq!(client.call("/system/identity/print", &[]).await.unwrap().len(), 1);
    server.await.unwrap();
}

#[tokio::test]
async fn captured_binary_file_rows_and_scalars_survive_and_text_errors_leave_session_reusable() {
    let captures: serde_json::Value =
        serde_json::from_str(include_str!("../../../tests/fixtures/chr-binary-file.json")).unwrap();
    for capture in captures.as_array().unwrap() {
        let command = capture["command"].as_str().unwrap().to_owned();
        if command == "/file/read" && capture["version"] == "6.49.22" {
            continue; // The saved vendor trap is checked independently below.
        }
        let sentences = capture["sentences_hex"].as_array().unwrap().clone();
        let (client_stream, mut server_stream) = tokio::io::duplex(4096);
        let server = tokio::spawn(async move {
            for _ in 0..3 {
                let tag = read_command_tag(&mut server_stream).await;
                let tag_word = format!(".tag={tag}").into_bytes();
                for sentence_hex in &sentences {
                    let mut words = sentence_hex
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|word| {
                            word.as_str()
                                .unwrap()
                                .as_bytes()
                                .as_chunks::<2>()
                                .0
                                .iter()
                                .map(|hex| u8::from_str_radix(core::str::from_utf8(hex).unwrap(), 16).unwrap())
                                .collect::<Vec<_>>()
                        })
                        .collect::<Vec<_>>();
                    words.push(tag_word.clone());
                    let words = words.iter().map(Vec::as_slice).collect::<Vec<_>>();
                    server_stream.write_all(&sentence(&words)).await.unwrap();
                }
            }
        });
        let client = test_client(client_stream);
        let raw = client.call_binary(&command, &[]).await.unwrap();
        let bytes = if command == "/file/read" {
            let typed = Client::decode_binary_rows::<FileReadChunk>(&command, &raw.rows).unwrap();
            assert_eq!(serde_json::to_string(&typed).unwrap(), "[{}]");
            typed[0].data.as_ref().unwrap().expose_secret().to_vec()
        } else {
            raw.completion.get("ret").unwrap().to_vec()
        };
        assert_eq!(bytes, [0, 255, 254, 65, 10, 255, 90]);
        let error = client.call_with_completion(&command, &[]).await.unwrap_err();
        assert!(matches!(error, Error::Decode(_)));
        assert!(!error.to_string().contains("255"));
        if command == "/file/read" {
            let typed = client.call_typed::<FileReadChunk>(&command, &[]).await.unwrap();
            assert_eq!(typed[0].data.as_ref().unwrap().expose_secret(), bytes);
        } else {
            assert_eq!(
                client.call_binary(&command, &[]).await.unwrap().completion.get("ret"),
                Some(bytes.as_slice())
            );
        }
        server.await.unwrap();
    }
}

#[test]
fn binary_typed_decoding_rejects_unmodeled_fields_and_redacts_malformed_data() {
    let row = BinaryRow::from_attributes([
        ("data".into(), Some(b"private\xff".to_vec())),
        ("unexpected".into(), Some(b"private-extra".to_vec())),
    ]);
    let error = Client::decode_binary_rows::<FileReadChunk>("/file/read", &[row]).unwrap_err();
    assert!(error.to_string().contains("unexpected"));
    assert!(!error.to_string().contains("private"));
    let row = BinaryRow::from_attributes([("name".into(), Some(b"private\xff".to_vec()))]);
    let error = Client::decode_binary_rows::<Row>("/file/read", &[row]).unwrap_err();
    assert!(!error.to_string().contains("private"));
    assert!(!error.to_string().contains("255"));
}
