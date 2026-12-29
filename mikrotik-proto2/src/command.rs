// SPDX-License-Identifier: AGPL-3.0-only

//! Command builder with typestate pattern and compile-time validation.
//!
//! Commands are built using the [`CommandBuilder`] which uses the typestate
//! pattern to enforce at compile time that a command word is set before
//! attributes can be added.
//!
//! # Examples
//!
//! ```rust
//! # #[cfg(feature = "std")]
//! # {
//! use mikrotik_proto2::command::CommandBuilder;
//!
//! let cmd = CommandBuilder::new()
//!     .command("/system/resource/print")
//!     .attribute("detail", None)
//!     .build();
//!
//! // The command has wire-format data ready to send
//! assert!(!cmd.data().is_empty());
//! # }
//! ```

use alloc::vec::Vec;
use core::fmt;
use core::marker::PhantomData;

use crate::codec;
use crate::tag::Tag;

/// Marker type: no command word has been set yet.
#[derive(Debug)]
pub struct NoCmd;

/// Marker type: a command word has been set, attributes can be added.
#[derive(Debug, Clone)]
pub struct Cmd;

/// Builds `MikroTik` router commands using a fluent typestate API.
///
/// The type parameter ensures that only commands with a command word set
/// can have attributes added or be built.
///
/// # Type states
///
/// - `CommandBuilder<NoCmd>`: initial state, call `.command()` to transition.
/// - `CommandBuilder<Cmd>`: command word set, can add attributes and `.build()`.
#[derive(Clone)]
#[must_use]
pub struct CommandBuilder<State> {
    /// Command tag used to correlate responses.
    tag: Tag,
    /// Encoded wire-format command bytes.
    buf: Vec<u8>,
    /// Typestate marker.
    state: PhantomData<State>,
}

impl<State> fmt::Debug for CommandBuilder<State> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CommandBuilder")
            .field("tag", &self.tag)
            .field("encoded_len", &self.buf.len())
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "std")]
impl Default for CommandBuilder<NoCmd> {
    fn default() -> Self {
        Self::new()
    }
}

impl CommandBuilder<NoCmd> {
    /// Begin building a new [`Command`] with a randomly generated tag.
    #[cfg(feature = "std")]
    pub fn new() -> Self {
        Self {
            tag: Tag::new(),
            buf: Vec::new(),
            state: PhantomData,
        }
    }

    /// Begin building a new [`Command`] with a specified tag.
    ///
    /// # Arguments
    ///
    /// * `tag`: A [`Tag`] that identifies the command for `RouterOS` correlation. **Must be unique** within a
    ///   connection.
    pub fn with_tag(tag: Tag) -> Self {
        Self {
            tag,
            buf: Vec::new(),
            state: PhantomData,
        }
    }

    /// Builds a login command with the provided username and optional password.
    ///
    /// # Panics
    ///
    /// Panics if an encoded command word exceeds the protocol's `u32` length limit.
    #[cfg(feature = "std")]
    pub fn login(username: &str, password: Option<&str>) -> Command {
        Self::new()
            .command("/login")
            .attribute("name", Some(username))
            .attribute("password", password)
            .build()
    }

    /// Builds a command to cancel a specific running command identified by `tag`.
    pub fn cancel(tag: Tag) -> Command {
        // Use the same tag so the cancel is correlated
        Self::with_tag(tag).command("/cancel").attribute_tag("tag", tag).build()
    }

    /// Specify the command path to be executed, transitioning to the `Cmd` state.
    ///
    /// # Arguments
    ///
    /// * `command`: The `MikroTik` command path, such as `/system/resource/print`.
    ///
    /// # Panics
    ///
    /// Panics if the command path exceeds the protocol's `u32` length limit.
    pub fn command(self, command: &str) -> CommandBuilder<Cmd> {
        let Self { tag, mut buf, .. } = self;

        // Write the command word
        codec::encode_word(command.as_bytes(), &mut buf);

        // Build the tag word directly to avoid format!() allocation.
        // ".tag=" (5 bytes) + UUID hyphenated (36 bytes) = 41 bytes
        let mut tag_buf = [0u8; 41];
        tag_buf[..5].copy_from_slice(b".tag=");
        tag.encode_lower(&mut tag_buf[5..]);
        codec::encode_word(&tag_buf, &mut buf);

        CommandBuilder {
            tag,
            buf,
            state: PhantomData,
        }
    }
}

impl CommandBuilder<Cmd> {
    /// Adds an attribute to the command being built.
    ///
    /// # Arguments
    ///
    /// * `key`: The attribute's key.
    /// * `value`: The attribute's value. If `None`, the attribute is treated as a flag, such as `=key=`.
    ///
    /// # Panics
    ///
    /// Panics if the encoded attribute exceeds the protocol's `u32` length limit.
    pub fn attribute(self, key: &str, value: Option<&str>) -> Self {
        let Self { tag, mut buf, .. } = self;

        // Build the attribute word directly: "=" + key + "=" + value
        // Avoid format!() allocation
        let value_bytes = value.unwrap_or("");
        let word_len = 1 + key.len() + 1 + value_bytes.len();
        encode_word_length(word_len, &mut buf);
        buf.push(b'=');
        buf.extend_from_slice(key.as_bytes());
        buf.push(b'=');
        buf.extend_from_slice(value_bytes.as_bytes());

        Self {
            tag,
            buf,
            state: PhantomData,
        }
    }

    /// Adds an attribute with a raw byte value to the command being built.
    ///
    /// Use this method when your attribute values might contain non-UTF-8 or binary data.
    ///
    /// # Panics
    ///
    /// Panics if the encoded attribute exceeds the protocol's `u32` length limit.
    pub fn attribute_raw(self, key: &str, value: Option<&[u8]>) -> Self {
        let Self { tag, mut buf, .. } = self;

        let value_bytes = value.unwrap_or(&[]);
        let word_len = 1 + key.len() + 1 + value_bytes.len();
        encode_word_length(word_len, &mut buf);
        buf.push(b'=');
        buf.extend_from_slice(key.as_bytes());
        buf.push(b'=');
        buf.extend_from_slice(value_bytes);

        Self {
            tag,
            buf,
            state: PhantomData,
        }
    }

    /// Adds an attribute with a Tag value (used internally for cancel tags).
    fn attribute_tag(self, key: &str, value: Tag) -> Self {
        let mut tag_str = [0u8; 36];
        let s = value.encode_lower(&mut tag_str);
        self.attribute(key, Some(s))
    }

    /// Adds a query to check if a property is present.
    ///
    /// Pushes `true` if an item has a value for the property, `false` if it does not.
    ///
    /// # Panics
    ///
    /// Panics if the encoded query exceeds the protocol's `u32` length limit.
    pub fn query_is_present(self, name: &str) -> Self {
        let Self { tag, mut buf, .. } = self;
        let word_len = 1 + name.len(); // "?" + name
        encode_word_length(word_len, &mut buf);
        buf.push(b'?');
        buf.extend_from_slice(name.as_bytes());
        Self {
            tag,
            buf,
            state: PhantomData,
        }
    }

    /// Adds a query to check if a property is absent.
    ///
    /// # Panics
    ///
    /// Panics if the encoded query exceeds the protocol's `u32` length limit.
    pub fn query_not_present(self, name: &str) -> Self {
        let Self { tag, mut buf, .. } = self;
        let word_len = 2 + name.len(); // "?-" + name
        encode_word_length(word_len, &mut buf);
        buf.extend_from_slice(b"?-");
        buf.extend_from_slice(name.as_bytes());
        Self {
            tag,
            buf,
            state: PhantomData,
        }
    }

    /// Adds a query to check if a property equals a value.
    ///
    /// # Panics
    ///
    /// Panics if the encoded query exceeds the protocol's `u32` length limit.
    pub fn query_equal(self, name: &str, value: &str) -> Self {
        let Self { tag, mut buf, .. } = self;
        let word_len = 1 + name.len() + 1 + value.len(); // "?" + name + "=" + value
        encode_word_length(word_len, &mut buf);
        buf.push(b'?');
        buf.extend_from_slice(name.as_bytes());
        buf.push(b'=');
        buf.extend_from_slice(value.as_bytes());
        Self {
            tag,
            buf,
            state: PhantomData,
        }
    }

    /// Adds a query to check if a property is greater than a value.
    ///
    /// # Panics
    ///
    /// Panics if the encoded query exceeds the protocol's `u32` length limit.
    pub fn query_gt(self, key: &str, value: &str) -> Self {
        let Self { tag, mut buf, .. } = self;
        let word_len = 2 + key.len() + 1 + value.len(); // "?>" + key + "=" + value
        encode_word_length(word_len, &mut buf);
        buf.extend_from_slice(b"?>");
        buf.extend_from_slice(key.as_bytes());
        buf.push(b'=');
        buf.extend_from_slice(value.as_bytes());
        Self {
            tag,
            buf,
            state: PhantomData,
        }
    }

    /// Adds a query to check if a property is less than a value.
    ///
    /// # Panics
    ///
    /// Panics if the encoded query exceeds the protocol's `u32` length limit.
    pub fn query_lt(self, key: &str, value: &str) -> Self {
        let Self { tag, mut buf, .. } = self;
        let word_len = 2 + key.len() + 1 + value.len(); // "?<" + key + "=" + value
        encode_word_length(word_len, &mut buf);
        buf.extend_from_slice(b"?<");
        buf.extend_from_slice(key.as_bytes());
        buf.push(b'=');
        buf.extend_from_slice(value.as_bytes());
        Self {
            tag,
            buf,
            state: PhantomData,
        }
    }

    /// Adds query operations (combination operators for the query stack).
    ///
    /// See [MikroTik API Queries](https://help.mikrotik.com/docs/spaces/ROS/pages/47579160/API#API-Queries).
    ///
    /// # Panics
    ///
    /// Panics if the encoded query exceeds the protocol's `u32` length limit.
    pub fn query_operations(self, operations: impl Iterator<Item = QueryOperator>) -> Self {
        let Self { tag, mut buf, .. } = self;

        // Collect operation chars: "?#" + operator chars
        let ops: Vec<u8> = operations.map(QueryOperator::code).collect();
        let word_len = 2 + ops.len(); // "?#" + ops
        encode_word_length(word_len, &mut buf);
        buf.extend_from_slice(b"?#");
        buf.extend_from_slice(&ops);

        Self {
            tag,
            buf,
            state: PhantomData,
        }
    }

    /// Finalizes the command construction, producing a [`Command`].
    pub fn build(self) -> Command {
        let Self { tag, mut buf, .. } = self;
        // Terminate the sentence
        codec::encode_terminator(&mut buf);
        Command { tag, data: buf }
    }
}

/// Encode a computed word length after enforcing the protocol's 32-bit limit.
fn encode_word_length(word_len: usize, buf: &mut Vec<u8>) {
    let Ok(word_len) = word_len.try_into() else {
        panic!("word length exceeds u32::MAX");
    };
    codec::encode_length(word_len, buf);
}

/// A finalized command ready to be sent to the router.
///
/// Created via [`CommandBuilder`]. Contains the complete wire-format bytes
/// (length-prefixed words + null terminator).
///
/// The wire data is immutable after construction to preserve builder invariants.
#[derive(Clone)]
pub struct Command {
    /// The tag identifying this command for response correlation.
    pub tag: Tag,
    /// The wire-format encoded command data.
    pub(crate) data: Vec<u8>,
}

impl fmt::Debug for Command {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Command")
            .field("tag", &self.tag)
            .field("encoded_len", &self.data.len())
            .finish()
    }
}

impl Command {
    /// Returns the wire-format encoded command data.
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// Consumes the command and returns the wire-format data.
    pub fn into_data(self) -> Vec<u8> {
        self.data
    }
}

/// Represents a query operator for `MikroTik` API query expressions.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub enum QueryOperator {
    /// Represents the `!` (NOT) operator.
    Not,
    /// Represents the `&` (AND) operator.
    And,
    /// Represents the `|` (OR) operator.
    Or,
    /// Represents the `.` (END) operator.
    Dot,
}

impl QueryOperator {
    /// Return the wire byte for this query operator.
    #[inline]
    fn code(self) -> u8 {
        match self {
            Self::Not => b'!',
            Self::And => b'&',
            Self::Or => b'|',
            Self::Dot => b'.',
        }
    }
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use alloc::format;
    use alloc::string::String;
    use core::str;

    use uuid::Uuid;

    use super::*;

    const TEST_TAG: Tag = Tag::from_uuid(Uuid::from_bytes([
        0xa1, 0xa2, 0xa3, 0xa4, 0xb1, 0xb2, 0xc1, 0xc2, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8,
    ]));
    const TEST_TAG_WORD: &str = ".tag=a1a2a3a4-b1b2-c1c2-d1d2-d3d4d5d6d7d8";

    /// Helper to parse the `RouterOS` length-prefixed "words" out of the command data.
    fn parse_words(data: &[u8]) -> Vec<String> {
        let mut words = Vec::new();
        let mut i = 0;
        while i < data.len() {
            let len = data[i] as usize;
            i += 1;
            if len == 0 {
                break;
            }
            assert!(
                i + len <= data.len(),
                "Malformed command data: length prefix exceeds available data."
            );
            let word = &data[i..i + len];
            i += len;
            words.push(String::from_utf8_lossy(word).into_owned());
        }
        words
    }

    #[test]
    fn test_command_builder_new() {
        let builder = CommandBuilder::<NoCmd>::new();
        assert_eq!(builder.buf.len(), 0);
        // Tag should be a random non-zero UUID
        let a = builder.tag;
        let b = CommandBuilder::<NoCmd>::new().tag;
        assert_ne!(a, b);
    }

    #[test]
    fn test_command_builder_with_tag() {
        let builder = CommandBuilder::<NoCmd>::with_tag(TEST_TAG);
        assert_eq!(builder.tag, TEST_TAG);
    }

    #[test]
    fn test_command_builder_command() {
        let builder = CommandBuilder::<NoCmd>::with_tag(TEST_TAG).command("/interface/print");
        // Word 1: 1-byte len (0x10) + 16 bytes "/interface/print" = 17 bytes
        // Word 2: 1-byte len (0x29) + 41 bytes ".tag=a1a2a3a4-..." = 42 bytes
        // Total: 59 bytes
        assert_eq!(builder.buf.len(), 59);
        assert_eq!(&builder.buf[1..17], b"/interface/print");
        assert_eq!(&builder.buf[18..59], TEST_TAG_WORD.as_bytes());
    }

    #[test]
    fn test_command_builder_attribute() {
        let builder = CommandBuilder::<NoCmd>::with_tag(TEST_TAG)
            .command("/interface/print")
            .attribute("name", Some("ether1"));

        // Attribute starts at offset 59 (after command + tag words) + 1 byte len prefix = 60
        assert_eq!(&builder.buf[60..72], b"=name=ether1");
    }

    #[test]
    fn test_command_builder_login() {
        let command = CommandBuilder::<NoCmd>::login("admin", Some("password"));
        let s = str::from_utf8(&command.data).unwrap();
        assert!(s.contains("/login"));
        assert!(s.contains("name=admin"));
        assert!(s.contains("password=password"));
    }

    #[test]
    fn login_without_password_encodes_an_empty_password() {
        let command = CommandBuilder::<NoCmd>::login("admin", None);
        let words = parse_words(command.data());

        assert!(words.iter().any(|word| word == "=password="));
    }

    #[test]
    fn raw_attributes_and_query_operations_have_the_expected_wire_format() {
        let command = CommandBuilder::<NoCmd>::with_tag(TEST_TAG)
            .command("/interface/print")
            .attribute_raw("binary", Some(b"\xff\0"))
            .attribute_raw("flag", None)
            .query_is_present("name")
            .query_not_present("disabled")
            .query_equal("type", "ether")
            .query_gt("mtu", "1400")
            .query_lt("mtu", "1600")
            .query_operations(
                [
                    QueryOperator::Not,
                    QueryOperator::And,
                    QueryOperator::Or,
                    QueryOperator::Dot,
                ]
                .into_iter(),
            )
            .build();

        let data = command.data().to_vec();
        let codec::Decode::Complete { value: raw, .. } = codec::decode_sentence(&data).unwrap() else {
            panic!("expected complete sentence");
        };
        let words: Vec<_> = raw.words().collect();
        assert_eq!(words[2], b"=binary=\xff\0");
        assert_eq!(words[3], b"=flag=");
        assert_eq!(words[4], b"?name");
        assert_eq!(words[5], b"?-disabled");
        assert_eq!(words[6], b"?type=ether");
        assert_eq!(words[7], b"?>mtu=1400");
        assert_eq!(words[8], b"?<mtu=1600");
        assert_eq!(words[9], b"?#!&|.");
        assert_eq!(command.into_data(), data);
    }

    #[test]
    fn default_builder_and_command_debug_report_metadata() {
        let builder = CommandBuilder::<NoCmd>::default();
        let builder_debug = format!("{builder:?}");
        assert!(builder_debug.contains("encoded_len: 0"));

        let command = builder.command("/system/identity/print").build();
        let command_debug = format!("{command:?}");
        assert!(command_debug.contains("Command"));
        assert!(command_debug.contains("encoded_len"));
    }

    #[test]
    fn command_debug_does_not_expose_encoded_credentials() {
        let builder = CommandBuilder::<NoCmd>::with_tag(TEST_TAG)
            .command("/login")
            .attribute("password", Some("highly-secret"));
        let builder_debug = format!("{builder:?}");
        assert!(!builder_debug.contains("highly-secret"));
        assert!(!builder_debug.contains("password"));

        let command_debug = format!("{:?}", builder.build());
        assert!(!command_debug.contains("highly-secret"));
        assert!(!command_debug.contains("password"));
    }

    #[test]
    fn test_command_builder_cancel() {
        let command = CommandBuilder::<NoCmd>::cancel(TEST_TAG);
        let s = str::from_utf8(&command.data).unwrap();
        assert!(s.contains("/cancel"));
        assert!(s.contains("tag=a1a2a3a4-b1b2-c1c2-d1d2-d3d4d5d6d7d8"));
    }

    #[test]
    fn test_command_no_attributes() {
        let cmd = CommandBuilder::new().command("/system/resource/print").build();
        let words = parse_words(&cmd.data);

        assert_eq!(words[0], "/system/resource/print");
        assert!(words[1].starts_with(".tag="));
        assert_eq!(words.len(), 2);
    }

    #[test]
    fn test_command_with_one_attribute() {
        let cmd = CommandBuilder::new()
            .command("/interface/ethernet/print")
            .attribute("user", Some("admin"))
            .build();
        let words = parse_words(&cmd.data);

        assert_eq!(words[0], "/interface/ethernet/print");
        assert!(words[1].starts_with(".tag="));
        assert_eq!(words[2], "=user=admin");
        assert_eq!(words.len(), 3);
    }

    #[test]
    fn test_command_with_multiple_attributes() {
        let cmd = CommandBuilder::new()
            .command("/some/random")
            .attribute("attribute_no_value", None)
            .attribute("another", Some("value"))
            .build();
        let words = parse_words(&cmd.data);

        assert_eq!(words[0], "/some/random");
        assert!(words[1].starts_with(".tag="));
        assert_eq!(words[2], "=attribute_no_value=");
        assert_eq!(words[3], "=another=value");
        assert_eq!(words.len(), 4);
    }

    #[test]
    fn test_encode_decode_roundtrip() {
        // Build a command, then decode its wire format and verify the words
        let cmd = CommandBuilder::with_tag(TEST_TAG)
            .command("/interface/print")
            .attribute("name", Some("ether1"))
            .attribute("disabled", None)
            .build();

        // Decode the sentence
        match codec::decode_sentence(&cmd.data).unwrap() {
            codec::Decode::Complete { value: raw, .. } => {
                let words: Vec<_> = raw.words().collect();
                assert_eq!(words[0], b"/interface/print");
                assert_eq!(words[1], TEST_TAG_WORD.as_bytes());
                assert_eq!(words[2], b"=name=ether1");
                assert_eq!(words[3], b"=disabled=");
                assert_eq!(words.len(), 4);
            }
            codec::Decode::Incomplete { .. } => panic!("expected Complete"),
        }
    }
}
