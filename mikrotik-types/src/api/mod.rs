// SPDX-License-Identifier: MIT OR Apache-2.0

//! Typed `RouterOS` API response rows.
//!
//! Modules mirror `RouterOS` menu families. Row structs keep fields optional so
//! one versionless type can represent rows across `RouterOS` patch/minor releases
//! and device-specific configuration.

pub mod console;
pub mod events;
pub mod interface;
pub mod ip;
pub mod queue;
pub mod routing;
pub mod service;
pub mod snmp;
pub mod system;
pub mod tool;
pub mod user;

/// Comments and log messages can contain legacy bytes even when the rest of a row is UTF-8.
/// Keep readable spans and show invalid bytes as escapes without guessing a code page.
fn optional_display_text<'de, D>(deserializer: D) -> Result<Option<alloc::string::String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use alloc::string::String;
    use alloc::vec::Vec;

    use serde::Deserialize;

    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Text {
        Utf8(String),
        Bytes(Vec<u8>),
    }

    Ok(Option::<Text>::deserialize(deserializer)?.map(|text| match text {
        Text::Utf8(value) => value,
        Text::Bytes(bytes) => {
            let mut value = String::new();
            for chunk in bytes.utf8_chunks() {
                value.push_str(chunk.valid());
                value.extend(chunk.invalid().escape_ascii().map(char::from));
            }
            value
        }
    }))
}
