// SPDX-License-Identifier: MIT OR Apache-2.0

//! Scripted, finite `RouterOS` exchanges for offline client and runner tests.

use core::iter;
use core::time::Duration;

use mikrotik_client::Client;
use mikrotik_client::ClientBuilder;
use mikrotik_client::Protocol;
use mikrotik_common::row::Row;
use mikrotik_types::target::Credentials;
use mikrotik_types::target::DeviceTarget;
use tokio::io::AsyncReadExt;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use tokio::time::timeout;

const LIMIT: Duration = Duration::from_secs(10);

/// Expected command with tagged reply sentences, including completion.
pub(super) struct Exchange {
    path: &'static str,
    replies: Vec<Vec<Vec<u8>>>,
}

impl Exchange {
    pub(super) fn reply(path: &'static str, sentences: &[&[&str]]) -> Self {
        let mut replies: Vec<_> = sentences
            .iter()
            .map(|words| words.iter().map(|word| word.as_bytes().to_vec()).collect())
            .collect();
        replies.push(vec![b"!done".to_vec()]);
        Self { path, replies }
    }

    pub(super) fn rows(path: &'static str, rows: &[Row]) -> Self {
        let mut replies: Vec<_> = rows
            .iter()
            .map(|row| {
                iter::once(b"!re".to_vec())
                    .chain(row.iter().map(|(key, value)| format!("={key}={value}").into_bytes()))
                    .collect()
            })
            .collect();
        replies.push(vec![b"!done".to_vec()]);
        Self { path, replies }
    }

    pub(super) fn binary_row(path: &'static str, fields: &[&[u8]]) -> Self {
        let row = iter::once(b"!re".to_vec())
            .chain(fields.iter().map(|field| field.to_vec()))
            .collect();
        Self {
            path,
            replies: vec![row, vec![b"!done".to_vec()]],
        }
    }

    pub(super) fn returning(path: &'static str, value: &str) -> Self {
        Self {
            path,
            replies: vec![vec![b"!done".to_vec(), format!("=ret={value}").into_bytes()]],
        }
    }
}

pub(super) struct Router {
    pub(super) target: DeviceTarget,
    worker: JoinHandle<Vec<Vec<String>>>,
}

impl Router {
    pub(super) async fn start(script: Vec<Exchange>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = DeviceTarget::new(listener.local_addr().unwrap(), Credentials::new("test", None));
        let worker = tokio::spawn(async move {
            timeout(LIMIT, async {
                let (mut stream, _) = listener.accept().await.unwrap();
                exchange(&mut stream, Exchange::reply("/login", &[])).await;
                let mut requests = Vec::new();
                for step in script {
                    requests.push(exchange(&mut stream, step).await);
                }
                requests
            })
            .await
            .unwrap()
        });
        Self { target, worker }
    }

    pub(super) async fn client(&self) -> Client {
        Client::connect_once(
            ClientBuilder::new(
                self.target.address.ip().to_string(),
                Protocol::Api,
                self.target.credentials.clone(),
            )
            .with_port(self.target.address.port())
            .with_connect_attempt_timeout(LIMIT),
        )
        .await
        .unwrap()
    }

    pub(super) async fn requests(self) -> Vec<Vec<String>> {
        self.worker.await.unwrap()
    }
}

/// Fixture words fit the single-byte API length encoding.
async fn exchange(stream: &mut TcpStream, Exchange { path, replies }: Exchange) -> Vec<String> {
    let mut words = Vec::new();
    let mut tag = None;
    loop {
        let len = stream.read_u8().await.unwrap();
        if len == 0 {
            break;
        }
        assert!(len < 128);
        let mut bytes = vec![0; usize::from(len)];
        stream.read_exact(&mut bytes).await.unwrap();
        let word = String::from_utf8(bytes).unwrap();
        if word.starts_with(".tag=") {
            tag = Some(word);
        } else {
            words.push(word);
        }
    }
    assert_eq!(words[0], path);
    let tag = tag.unwrap().into_bytes();
    let mut bytes = Vec::new();
    for sentence in replies {
        for word in sentence.iter().chain([&tag]) {
            assert!(word.len() < 128);
            bytes.push(u8::try_from(word.len()).unwrap());
            bytes.extend_from_slice(word);
        }
        bytes.push(0);
    }
    stream.write_all(&bytes).await.unwrap();
    words
}
