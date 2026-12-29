// SPDX-License-Identifier: AGPL-3.0-only

//! Response types for parsed command responses.
//!
//! The MikroTik RouterOS API produces several types of responses to commands:
//!
//! - **Done**: command completed successfully.
//! - **Reply**: a data row for commands that return tabular data.
//! - **Trap**: an error or warning.
//! - **Fatal**: a fatal error that kills the connection.
//! - **Empty**: no data to reply with (`RouterOS` 7.18+).

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::fmt::Display;
use core::str::FromStr;

use crate::HashMap;
use crate::codec::RawSentence;
use crate::error::MissingWord;
use crate::error::ProtocolError;
use crate::error::SentenceError;
use crate::error::TrapCategoryError;
use crate::error::WordType;
use crate::tag::Tag;
use crate::word::Word;
use crate::word::WordAttribute;
use crate::word::WordCategory;

/// Type alias for a fatal response message.
pub type FatalResponse = String;

/// Various types of responses a command can produce.
#[derive(Debug, Clone)]
pub enum CommandResponse {
    /// Represents a successful command completion response.
    Done(DoneResponse),
    /// Represents a reply to a command, including a tag and multiple attributes.
    Reply(ReplyResponse),
    /// Represents an error or warning while executing a command.
    Trap(TrapResponse),
    /// Represents a fatal error response (affects all in-flight commands).
    Fatal(FatalResponse),
    /// Represents an empty response (introduced in `RouterOS` 7.18).
    /// Commands which do not have any data to reply with return this response.
    Empty(EmptyResponse),
}

impl CommandResponse {
    /// Returns the tag associated with the response, if available.
    ///
    /// Returns [`None`] for [`CommandResponse::Fatal`] responses as they do not contain tags.
    pub fn tag(&self) -> Option<Tag> {
        match self {
            Self::Done(d) => Some(d.tag),
            Self::Reply(r) => Some(r.tag),
            Self::Trap(t) => Some(t.tag),
            Self::Fatal(_) => None,
            Self::Empty(e) => Some(e.tag),
        }
    }

    /// Parse a [`CommandResponse`] from a [`RawSentence`].
    ///
    /// This is the primary entry point for converting decoded wire-format
    /// sentences into typed response values.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError`] if the sentence structure is invalid,
    /// contains unexpected word types, or is missing required fields.
    pub fn parse(raw: &RawSentence<'_>) -> Result<Self, ProtocolError> {
        let mut words = raw.typed_words();

        let word = words.next().ok_or::<ProtocolError>(MissingWord::Category.into())??;

        let category = word.category().ok_or(ProtocolError::WordSequence {
            word: word.word_type(),
            expected: vec![WordType::Category],
        })?;

        match category {
            WordCategory::Done => Ok(Self::Done(parse_done(words)?)),
            WordCategory::Reply => {
                let mut tag = None;
                let mut attributes = HashMap::<String, Option<String>>::new();
                let mut attributes_raw = HashMap::<String, Option<Vec<u8>>>::new();

                for word in words {
                    let word = word?;
                    match word {
                        Word::Tag(t) => tag = Some(t),
                        Word::Attribute(WordAttribute { key, value, value_raw }) => {
                            attributes.insert(String::from(key), value.map(String::from));
                            attributes_raw.insert(String::from(key), value_raw.map(Vec::from));
                        }
                        word => {
                            return Err(ProtocolError::WordSequence {
                                word: word.into(),
                                expected: vec![WordType::Tag, WordType::Attribute],
                            });
                        }
                    }
                }

                let tag = tag.ok_or::<ProtocolError>(MissingWord::Tag.into())?;

                Ok(Self::Reply(ReplyResponse {
                    tag,
                    attributes,
                    attributes_raw,
                }))
            }
            WordCategory::Trap => {
                let mut tag = None;
                let mut category = None;
                let mut message = None;

                for word in words {
                    let word = word?;
                    match word {
                        Word::Tag(t) => tag = Some(t),
                        Word::Attribute(WordAttribute {
                            key,
                            value,
                            value_raw: _,
                        }) => match key {
                            "category" => {
                                // An explicitly empty optional category carries no numeric code.
                                category = value
                                    .filter(|value| !value.is_empty())
                                    .map(TrapCategory::try_from)
                                    .transpose()?;
                            }
                            "message" => {
                                message = value.map(String::from);
                            }
                            key => {
                                return Err(TrapCategoryError::InvalidAttribute { key: String::from(key) }.into());
                            }
                        },
                        word => {
                            return Err(ProtocolError::WordSequence {
                                word: word.into(),
                                expected: vec![WordType::Tag, WordType::Attribute],
                            });
                        }
                    }
                }

                let tag = tag.ok_or::<ProtocolError>(MissingWord::Tag.into())?;
                Ok(Self::Trap(TrapResponse { tag, category, message }))
            }
            WordCategory::Fatal => {
                let word = words.next().ok_or::<ProtocolError>(MissingWord::Message.into())??;

                let reason = word.generic().ok_or(ProtocolError::WordSequence {
                    word: word.word_type(),
                    expected: vec![WordType::Message],
                })?;

                Ok(Self::Fatal(String::from(reason)))
            }
            WordCategory::Empty => {
                let word = words.next().ok_or::<ProtocolError>(MissingWord::Tag.into())??;

                let tag = word.tag().ok_or(ProtocolError::WordSequence {
                    word: word.into(),
                    expected: vec![WordType::Tag],
                })?;
                Ok(Self::Empty(EmptyResponse { tag }))
            }
        }
    }
}

/// Retain scalar completion attributes while rejecting unexpected word types.
fn parse_done<'a>(words: impl Iterator<Item = Result<Word<'a>, SentenceError>>) -> Result<DoneResponse, ProtocolError> {
    let mut tag = None;
    let mut attributes = HashMap::new();
    let mut attributes_raw = HashMap::new();
    for word in words {
        match word? {
            Word::Tag(value) => tag = Some(value),
            Word::Attribute(WordAttribute { key, value, value_raw }) => {
                attributes.insert(String::from(key), value.map(String::from));
                attributes_raw.insert(String::from(key), value_raw.map(Vec::from));
            }
            word => {
                return Err(ProtocolError::WordSequence {
                    word: word.into(),
                    expected: vec![WordType::Tag, WordType::Attribute],
                });
            }
        }
    }
    let tag = tag.ok_or::<ProtocolError>(MissingWord::Tag.into())?;
    Ok(DoneResponse {
        tag,
        attributes,
        attributes_raw,
    })
}

/// Represents a successful command completion response.
#[derive(Clone)]
pub struct DoneResponse {
    /// The tag associated with the command.
    pub tag: Tag,
    /// Data returned on completion, such as `ret` from `get` or `add`.
    pub attributes: HashMap<String, Option<String>>,
    /// Byte-preserving completion attributes, including non-UTF-8 scalar results.
    pub attributes_raw: HashMap<String, Option<Vec<u8>>>,
}

impl fmt::Debug for DoneResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DoneResponse")
            .field("raw_attribute_count", &self.attributes_raw.len())
            .field("tag", &self.tag)
            .field("attribute_count", &self.attributes.len())
            .finish()
    }
}

impl Display for DoneResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "DoneResponse {{ tag: {}, attribute_count: {} }}",
            self.tag,
            self.attributes.len()
        )
    }
}

/// Represents an empty response (`RouterOS` 7.18+).
///
/// Commands which do not have any data to reply with return this response.
#[derive(Debug, Clone)]
pub struct EmptyResponse {
    /// The tag associated with the command.
    pub tag: Tag,
}

impl Display for EmptyResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EmptyResponse {{ tag: {} }}", self.tag)
    }
}

/// Represents a reply to a command, including a tag and multiple attributes.
#[derive(Clone)]
pub struct ReplyResponse {
    /// The tag associated with the command.
    pub tag: Tag,
    /// The attributes of the reply (UTF-8 string values).
    pub attributes: HashMap<String, Option<String>>,
    /// The raw byte attributes of the reply (for non-UTF-8 values).
    pub attributes_raw: HashMap<String, Option<Vec<u8>>>,
}

impl fmt::Debug for ReplyResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReplyResponse")
            .field("tag", &self.tag)
            .field("attribute_count", &self.attributes.len())
            .field("raw_attribute_count", &self.attributes_raw.len())
            .finish()
    }
}

impl Display for ReplyResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ReplyResponse {{ tag: {}, attribute_count: {} }}",
            self.tag,
            self.attributes.len()
        )
    }
}

/// Represents an error or warning while executing a command.
#[derive(Debug, Clone)]
pub struct TrapResponse {
    /// The tag associated with the command.
    pub tag: Tag,
    /// The category of the trap (if provided).
    pub category: Option<TrapCategory>,
    /// The message associated with the trap, when `RouterOS` supplied one.
    pub message: Option<String>,
}

impl Display for TrapResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "TrapResponse {{ tag: {}, category: {:?}, message: {:?} }}",
            self.tag, self.category, self.message
        )
    }
}

/// Categories for `TrapResponse`, defining the nature of the error.
///
/// See [MikroTik API documentation](https://help.mikrotik.com/docs/spaces/ROS/pages/47579160/API)
/// for details on each category.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TrapCategory {
    /// 0: missing item or command.
    MissingItemOrCommand = 0,
    /// 1: argument value failure.
    ArgumentValueFailure = 1,
    /// 2: execution of command interrupted.
    CommandExecutionInterrupted = 2,
    /// 3: scripting related failure.
    ScriptingFailure = 3,
    /// 4: general failure.
    GeneralFailure = 4,
    /// 5: API related failure.
    APIFailure = 5,
    /// 6: TTY related failure.
    TTYFailure = 6,
    /// 7: value generated with :return command.
    ReturnValue = 7,
}

impl TryFrom<u8> for TrapCategory {
    type Error = TrapCategoryError;

    fn try_from(n: u8) -> Result<Self, Self::Error> {
        match n {
            0 => Ok(Self::MissingItemOrCommand),
            1 => Ok(Self::ArgumentValueFailure),
            2 => Ok(Self::CommandExecutionInterrupted),
            3 => Ok(Self::ScriptingFailure),
            4 => Ok(Self::GeneralFailure),
            5 => Ok(Self::APIFailure),
            6 => Ok(Self::TTYFailure),
            7 => Ok(Self::ReturnValue),
            n => Err(TrapCategoryError::OutOfRange(n)),
        }
    }
}

impl FromStr for TrapCategory {
    type Err = ProtocolError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::try_from(value)
    }
}

impl TryFrom<&str> for TrapCategory {
    type Error = ProtocolError;

    fn try_from(s: &str) -> Result<Self, Self::Error> {
        let n = s
            .parse::<u8>()
            .map_err(|e| ProtocolError::TrapCategory(TrapCategoryError::Invalid(e)))?;
        Self::try_from(n).map_err(ProtocolError::from)
    }
}

#[cfg(test)]
mod tests {
    extern crate alloc;
    use alloc::format;
    use alloc::string::String;
    use alloc::string::ToString;
    use alloc::vec;
    use alloc::vec::Vec;

    use uuid::Uuid;

    use super::*;
    use crate::codec;
    use crate::tag::Tag;

    /// Build wire-format sentence data from a list of word byte slices.
    fn build_sentence(words: &[&[u8]]) -> Vec<u8> {
        let mut data = Vec::new();
        for word in words {
            codec::encode_word(word, &mut data);
        }
        codec::encode_terminator(&mut data);
        data
    }

    fn parse_response(data: &[u8]) -> Result<CommandResponse, ProtocolError> {
        match codec::decode_sentence(data).unwrap() {
            codec::Decode::Complete { value: raw, .. } => CommandResponse::parse(&raw),
            codec::Decode::Incomplete { .. } => panic!("expected complete sentence"),
        }
    }

    const TEST_TAG: Tag = Tag::from_uuid(Uuid::from_bytes([
        0xa1, 0xa2, 0xa3, 0xa4, 0xb1, 0xb2, 0xc1, 0xc2, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8,
    ]));

    #[test]
    fn test_parse_done_response() {
        let data = build_sentence(&[b"!done", b".tag=a1a2a3a4-b1b2-c1c2-d1d2-d3d4d5d6d7d8"]);
        let response = parse_response(&data).unwrap();
        match response {
            CommandResponse::Done(done) => assert_eq!(done.tag, TEST_TAG),
            other => panic!("expected Done, got {:?}", other),
        }
    }

    #[test]
    fn test_parse_reply_response() {
        let data = build_sentence(&[
            b"!re",
            b".tag=a1a2a3a4-b1b2-c1c2-d1d2-d3d4d5d6d7d8",
            b"=name=ether1",
            b"=type=ether",
        ]);
        let response = parse_response(&data).unwrap();
        match response {
            CommandResponse::Reply(reply) => {
                assert_eq!(reply.tag, TEST_TAG);
                assert_eq!(reply.attributes.get("name"), Some(&Some(String::from("ether1"))));
                assert_eq!(reply.attributes.get("type"), Some(&Some(String::from("ether"))));
            }
            other => panic!("expected Reply, got {:?}", other),
        }
    }

    #[test]
    fn reply_formatting_does_not_expose_attribute_values() {
        let data = build_sentence(&[
            b"!re",
            b".tag=a1a2a3a4-b1b2-c1c2-d1d2-d3d4d5d6d7d8",
            b"=private-key=highly-secret",
        ]);
        let response = parse_response(&data).unwrap();

        let debug = format!("{response:?}");

        assert!(!debug.contains("highly-secret"));
        assert!(!debug.contains("private-key"));
    }

    #[test]
    fn test_parse_reply_with_tag_after_attributes() {
        let data = build_sentence(&[b"!re", b"=name=ether1", b".tag=a1a2a3a4-b1b2-c1c2-d1d2-d3d4d5d6d7d8"]);
        let response = parse_response(&data).unwrap();
        match response {
            CommandResponse::Reply(reply) => {
                assert_eq!(reply.tag, TEST_TAG);
                assert_eq!(reply.attributes.get("name"), Some(&Some(String::from("ether1"))));
            }
            other => panic!("expected Reply, got {:?}", other),
        }
    }

    #[test]
    fn test_parse_done_with_scalar_data_and_tag_after_attributes() {
        let data = build_sentence(&[
            b"!done",
            b"=ret=private-value",
            b".tag=a1a2a3a4-b1b2-c1c2-d1d2-d3d4d5d6d7d8",
        ]);
        let response = parse_response(&data).unwrap();
        match response {
            CommandResponse::Done(done) => {
                assert_eq!(done.tag, TEST_TAG);
                assert_eq!(done.attributes.get("ret"), Some(&Some(String::from("private-value"))));
                assert!(!format!("{done:?}").contains("private-value"));
                assert!(!format!("{done}").contains("private-value"));
            }
            other => panic!("expected Done, got {other:?}"),
        }
    }

    #[test]
    fn done_preserves_empty_scalar_without_conflating_binary_or_missing_values() {
        for (word, expected) in [
            (b"=ret=".as_slice(), Some(Some(String::new()))),
            (b"=ret=\xff".as_slice(), Some(None)),
            (b"=ret".as_slice(), Some(None)),
            (b"=other=".as_slice(), None),
        ] {
            let data = build_sentence(&[b"!done", word, b".tag=a1a2a3a4-b1b2-c1c2-d1d2-d3d4d5d6d7d8"]);
            let CommandResponse::Done(done) = parse_response(&data).unwrap() else {
                panic!("expected done");
            };
            assert_eq!(done.attributes.get("ret").cloned(), expected);
        }
    }

    #[test]
    fn test_parse_trap_response() {
        let data = build_sentence(&[
            b"!trap",
            b".tag=a1a2a3a4-b1b2-c1c2-d1d2-d3d4d5d6d7d8",
            b"=category=0",
            b"=message=no such command",
        ]);
        let response = parse_response(&data).unwrap();
        match response {
            CommandResponse::Trap(trap) => {
                assert_eq!(trap.tag, TEST_TAG);
                assert_eq!(trap.category, Some(TrapCategory::MissingItemOrCommand));
                assert_eq!(trap.message.as_deref(), Some("no such command"));
            }
            other => panic!("expected Trap, got {:?}", other),
        }
    }

    #[test]
    fn test_parse_fatal_response() {
        let data = build_sentence(&[b"!fatal", b"out of memory"]);
        let response = parse_response(&data).unwrap();
        match response {
            CommandResponse::Fatal(reason) => assert_eq!(reason, "out of memory"),
            other => panic!("expected Fatal, got {:?}", other),
        }
    }

    #[test]
    fn test_parse_empty_response() {
        let data = build_sentence(&[b"!empty", b".tag=a1a2a3a4-b1b2-c1c2-d1d2-d3d4d5d6d7d8"]);
        let response = parse_response(&data).unwrap();
        match response {
            CommandResponse::Empty(empty) => assert_eq!(empty.tag, TEST_TAG),
            other => panic!("expected Empty, got {:?}", other),
        }
    }

    #[test]
    fn test_parse_missing_category_is_error() {
        // Empty sentence (just terminator)
        let data = vec![0x00];
        let result = parse_response(&data);
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_reply_missing_tag_is_error() {
        let data = build_sentence(&[b"!re", b"=name=ether1"]);
        let result = parse_response(&data);
        assert!(result.is_err());
    }

    #[test]
    fn response_tags_and_display_output_cover_every_variant() {
        let done = DoneResponse {
            tag: TEST_TAG,
            attributes: HashMap::new(),
            attributes_raw: HashMap::new(),
        };
        let empty = EmptyResponse { tag: TEST_TAG };
        let reply = ReplyResponse {
            tag: TEST_TAG,
            attributes: HashMap::new(),
            attributes_raw: HashMap::new(),
        };
        let trap = TrapResponse {
            tag: TEST_TAG,
            category: Some(TrapCategory::GeneralFailure),
            message: Some(String::from("failed")),
        };

        assert_eq!(
            format!("{done}"),
            format!("DoneResponse {{ tag: {TEST_TAG}, attribute_count: 0 }}")
        );
        assert_eq!(format!("{empty}"), format!("EmptyResponse {{ tag: {TEST_TAG} }}"));
        assert_eq!(
            format!("{reply}"),
            format!("ReplyResponse {{ tag: {TEST_TAG}, attribute_count: 0 }}")
        );
        assert!(format!("{trap}").contains("category: Some(GeneralFailure), message: Some(\"failed\")"));

        for response in [
            CommandResponse::Done(done),
            CommandResponse::Empty(empty),
            CommandResponse::Reply(reply),
            CommandResponse::Trap(trap),
        ] {
            assert_eq!(response.tag(), Some(TEST_TAG));
        }
        assert_eq!(CommandResponse::Fatal(String::from("fatal")).tag(), None);
    }

    #[test]
    fn every_trap_category_decodes_from_numbers_and_strings() {
        let categories = [
            TrapCategory::MissingItemOrCommand,
            TrapCategory::ArgumentValueFailure,
            TrapCategory::CommandExecutionInterrupted,
            TrapCategory::ScriptingFailure,
            TrapCategory::GeneralFailure,
            TrapCategory::APIFailure,
            TrapCategory::TTYFailure,
            TrapCategory::ReturnValue,
        ];

        for (number, category) in (0_u8..=7).zip(categories) {
            assert_eq!(TrapCategory::try_from(number).unwrap(), category);
            assert_eq!(number.to_string().parse::<TrapCategory>().unwrap(), category);
        }
        assert!(matches!(
            TrapCategory::try_from(8),
            Err(TrapCategoryError::OutOfRange(8))
        ));
        assert!(matches!(
            TrapCategory::try_from("8"),
            Err(ProtocolError::TrapCategory(TrapCategoryError::OutOfRange(8)))
        ));
        assert!(matches!(
            TrapCategory::try_from("invalid"),
            Err(ProtocolError::TrapCategory(TrapCategoryError::Invalid(_)))
        ));
    }

    #[test]
    fn completion_preserves_binary_scalar_empty_and_bare_attributes() {
        let data = build_sentence(&[
            b"!done",
            b".tag=a1a2a3a4-b1b2-c1c2-d1d2-d3d4d5d6d7d8",
            b"=ret=\0\xff\xfeA\n\xffZ",
            b"=empty=",
            b"=bare",
        ]);
        let CommandResponse::Done(done) = parse_response(&data).unwrap() else {
            panic!("expected completion");
        };
        assert_eq!(
            done.attributes_raw.get("ret"),
            Some(&Some(vec![0, 255, 254, 65, 10, 255, 90]))
        );
        assert_eq!(done.attributes_raw.get("empty"), Some(&Some(Vec::new())));
        assert_eq!(done.attributes_raw.get("bare"), Some(&None));
        assert!(!format!("{done:?}").contains("255"));
    }

    #[test]
    fn reply_preserves_non_utf8_attribute_values() {
        let data = build_sentence(&[
            b"!re",
            b".tag=a1a2a3a4-b1b2-c1c2-d1d2-d3d4d5d6d7d8",
            b"=blob=\xff\0",
            b"=flag=",
        ]);
        let CommandResponse::Reply(reply) = parse_response(&data).unwrap() else {
            panic!("expected reply");
        };

        assert_eq!(reply.attributes.get("blob"), Some(&None));
        assert_eq!(reply.attributes_raw.get("blob"), Some(&Some(vec![0xff, 0])));
        assert_eq!(reply.attributes.get("flag"), Some(&Some(String::new())));
        assert_eq!(reply.attributes_raw.get("flag"), Some(&Some(Vec::new())));
    }

    #[test]
    fn trap_without_category_or_message_is_valid_but_rejects_unknown_attributes() {
        let valid = build_sentence(&[
            b"!trap",
            b".tag=a1a2a3a4-b1b2-c1c2-d1d2-d3d4d5d6d7d8",
            b"=category=",
            b"=message=failed",
        ]);
        let CommandResponse::Trap(trap) = parse_response(&valid).unwrap() else {
            panic!("expected trap");
        };
        assert_eq!(trap.category, None);

        let missing_message = build_sentence(&[b"!trap", b".tag=a1a2a3a4-b1b2-c1c2-d1d2-d3d4d5d6d7d8", b"=category=1"]);
        let CommandResponse::Trap(trap) = parse_response(&missing_message).unwrap() else {
            panic!("expected message-less trap");
        };
        assert_eq!(trap.category, Some(TrapCategory::ArgumentValueFailure));
        assert_eq!(trap.message, None);

        let invalid_attribute = build_sentence(&[
            b"!trap",
            b".tag=a1a2a3a4-b1b2-c1c2-d1d2-d3d4d5d6d7d8",
            b"=detail=failed",
        ]);
        assert!(matches!(
            parse_response(&invalid_attribute),
            Err(ProtocolError::TrapCategory(TrapCategoryError::InvalidAttribute { .. }))
        ));
    }

    #[test]
    fn malformed_response_word_sequences_are_rejected_precisely() {
        for words in [
            &[b"=name=value".as_ref()][..],
            &[b"!done".as_ref(), b"reason".as_ref()][..],
            &[b"!empty".as_ref(), b"=name=value".as_ref()][..],
            &[
                b"!re".as_ref(),
                b".tag=a1a2a3a4-b1b2-c1c2-d1d2-d3d4d5d6d7d8".as_ref(),
                b"reason".as_ref(),
            ][..],
            &[
                b"!trap".as_ref(),
                b".tag=a1a2a3a4-b1b2-c1c2-d1d2-d3d4d5d6d7d8".as_ref(),
                b"reason".as_ref(),
            ][..],
            &[b"!fatal".as_ref(), b"!done".as_ref()][..],
        ] {
            let data = build_sentence(words);
            assert!(matches!(parse_response(&data), Err(ProtocolError::WordSequence { .. })));
        }

        for words in [
            &[b"!done".as_ref()][..],
            &[b"!empty".as_ref()][..],
            &[b"!fatal".as_ref()][..],
        ] {
            let data = build_sentence(words);
            assert!(matches!(parse_response(&data), Err(ProtocolError::Incomplete(_))));
        }

        let invalid_word = build_sentence(&[b"\xff"]);
        assert!(matches!(parse_response(&invalid_word), Err(ProtocolError::Sentence(_))));
    }
}
