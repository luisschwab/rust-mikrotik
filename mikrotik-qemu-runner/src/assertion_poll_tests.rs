// SPDX-License-Identifier: MIT OR Apache-2.0

//! Native protocol regressions for responses arriving after an initial failed assertion.

use core::time::Duration;
use std::collections::BTreeMap;

use mikrotik_client::Client;
use mikrotik_client::ClientBuilder;
use mikrotik_client::Protocol;
use mikrotik_common::row::Row;
use mikrotik_types::target::Credentials;
use tokio::io::AsyncReadExt;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::net::TcpStream;

use super::ResponseExpectation;

/// These deliberately short fixture words use the API's single-byte length encoding.
async fn command_tag(stream: &mut TcpStream) -> String {
    let mut tag = None;
    loop {
        let length = stream.read_u8().await.unwrap();
        assert!(length < 128);
        if length == 0 {
            return tag.unwrap();
        }
        let mut word = vec![0; usize::from(length)];
        stream.read_exact(&mut word).await.unwrap();
        let word = String::from_utf8(word).unwrap();
        if word.starts_with(".tag=") {
            tag = Some(word);
        }
    }
}

async fn send(stream: &mut TcpStream, words: &[&str]) {
    let mut bytes = Vec::new();
    for word in words {
        let length = u8::try_from(word.len()).unwrap();
        assert!(length < 128);
        bytes.push(length);
        bytes.extend_from_slice(word.as_bytes());
    }
    bytes.push(0);
    stream.write_all(&bytes).await.unwrap();
}

async fn poll_reply(extra: &str) -> crate::Result<Vec<crate::BootstrapResponseAudit>> {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let extra = extra.to_owned();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let tag = command_tag(&mut stream).await;
        send(&mut stream, &["!done", &tag]).await;
        let tag = command_tag(&mut stream).await;
        send(&mut stream, &["!re", &tag, "=.id=*1", "=mounted=true", &extra]).await;
        send(&mut stream, &["!done", &tag]).await;
    });
    let client = Client::connect(
        ClientBuilder::new(
            "127.0.0.1",
            Protocol::Api,
            Credentials {
                username: "admin".into(),
                password: None,
            },
        )
        .with_port(port)
        .with_connect_attempt_timeout(Duration::from_secs(1)),
    )
    .await
    .unwrap();
    let expectation = ResponseExpectation {
        select: BTreeMap::new(),
        count: 1,
        at_least: false,
        within_seconds: 2,
        fields: vec![".id".into()],
        absent_fields: Vec::new(),
        values: BTreeMap::from([("mounted".into(), "true".into())]),
        different_values: BTreeMap::new(),
        positive_fields: Vec::new(),
    };
    let result = expectation
        .check_eventually(
            &client,
            "owned",
            "/disk/print",
            &[],
            vec![Row::from([("mounted".into(), "false".into())])],
        )
        .await;
    server.await.unwrap();
    result
}

#[tokio::test]
async fn later_poll_retains_new_native_fields_after_strict_decoding() {
    let audits = poll_reply("=free=1234").await.unwrap();
    assert_eq!(audits.len(), 1);
    assert_eq!(audits[0].command(), "/disk/print");
    assert!(audits[0].observed_fields().contains("free"));
    assert!(!format!("{audits:?}").contains("1234"));
}

#[tokio::test]
async fn successful_state_assertion_cannot_hide_unknown_fields_on_a_later_poll() {
    assert!(poll_reply("=future-unmodeled-field=private-marker").await.is_err());
}
