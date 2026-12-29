// SPDX-License-Identifier: MIT OR Apache-2.0

use core::num::NonZeroUsize;
use core::time::Duration;
use std::collections::BTreeSet;
use std::io::Error as IoError;
use std::io::ErrorKind;
use std::sync::Arc;

use mikrotik_common::row::BinaryRow;
use mikrotik_common::row::Row;
use mikrotik_proto2::Tag;
use mikrotik_proto2::codec;
use mikrotik_proto2::codec::Decode;
use mikrotik_proto2::response::TrapCategory;
use mikrotik_proto2::response::TrapResponse;
use mikrotik_proto2::word::Word;
use mikrotik_types::api::service::FileReadChunk;
use mikrotik_types::api::system::InstallationCheckProgress;
use mikrotik_types::api::system::ScriptEnvironment;
use mikrotik_types::target::Credentials;
use serde::Deserialize;
use tokio::io::AsyncReadExt;
use tokio::io::AsyncWriteExt;
use tokio::io::DuplexStream;
use tokio::sync::Mutex;

use super::connection::CONNECT_RETRY_INITIAL_DELAY;
use super::connection::CONNECT_RETRY_MAX_DELAY;
use super::connection::connect_attempt;
use super::connection::is_transient_connect_error;
use super::connection::next_connect_delay;
use super::session::classify_trap;
use super::*;
use crate::builder::ClientBuilder;
use crate::builder::Protocol;
use crate::commands::PrintCommand;
use crate::commands::system::System;
use crate::error::Error;
use crate::error::Result;
use crate::transport::Session;

mod binary;
mod connection;
mod decoding;
mod protocol;
mod streaming;

fn config() -> ClientBuilder {
    ClientBuilder::new(
        "192.0.2.1",
        Protocol::Api,
        Credentials {
            username: "admin".to_owned(),
            password: None,
        },
    )
}

fn test_client(stream: DuplexStream) -> Client {
    Client {
        config: config(),
        session: Arc::new(Mutex::new(Session::new(
            Box::new(stream),
            mikrotik_proto2::Connection::new(),
        ))),
    }
}

async fn read_command_sentence(stream: &mut DuplexStream) -> (Tag, Vec<String>) {
    read_command_sentence_buffered(stream, &mut Vec::new()).await
}

async fn read_command_sentence_buffered(stream: &mut DuplexStream, data: &mut Vec<u8>) -> (Tag, Vec<String>) {
    loop {
        let Decode::Complete {
            value: sentence,
            bytes_consumed,
        } = codec::decode_sentence(data).unwrap()
        else {
            let mut buffer = [0; 512];
            let read = stream.read(&mut buffer).await.unwrap();
            assert_ne!(read, 0, "client closed before sending a command");
            data.extend_from_slice(&buffer[..read]);
            continue;
        };
        let words = sentence.typed_words().map(|word| word.unwrap()).collect::<Vec<_>>();
        let tag = words
            .iter()
            .find_map(|word| match word {
                Word::Tag(tag) => Some(*tag),
                _ => None,
            })
            .expect("command should contain a tag");
        let command = words.iter().map(ToString::to_string).collect();
        data.drain(..bytes_consumed);
        return (tag, command);
    }
}

async fn read_command_tag(stream: &mut DuplexStream) -> Tag {
    read_command_sentence(stream).await.0
}

fn sentence(words: &[&[u8]]) -> Vec<u8> {
    let mut data = Vec::new();
    for word in words {
        codec::encode_word(word, &mut data);
    }
    codec::encode_terminator(&mut data);
    data
}

async fn send_reply_and_done(stream: &mut DuplexStream, attributes: &[&[u8]]) {
    let tag = read_command_tag(stream).await;
    let tag_word = format!(".tag={tag}");
    let mut reply_words = vec![b"!re".as_ref(), tag_word.as_bytes()];
    reply_words.extend_from_slice(attributes);

    let mut response = sentence(&reply_words);
    response.extend_from_slice(&sentence(&[b"!done", tag_word.as_bytes()]));
    stream.write_all(&response).await.unwrap();
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
struct TestIdentity {
    name: String,
}
