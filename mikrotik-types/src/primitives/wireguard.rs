// SPDX-License-Identifier: MIT OR Apache-2.0

//! Secret-safe `WireGuard` private keys returned by `RouterOS`.

use alloc::string::String;
use core::fmt;
use core::str::FromStr;

use serde::Deserialize;

/// A 32-byte `WireGuard` private key.
///
/// Debug output is redacted. This type deliberately does not implement Serialize
/// or Display; accessing the key requires an explicit call to `expose_secret`.
#[derive(Clone, PartialEq, Eq)]
pub struct WireGuardPrivateKey([u8; 32]);

impl WireGuardPrivateKey {
    /// Explicitly expose the private-key bytes.
    #[must_use]
    pub fn expose_secret(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Invalid private-key encoding. The rejected value is never retained.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidWireGuardPrivateKey;

impl fmt::Display for InvalidWireGuardPrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid WireGuard private-key encoding")
    }
}

impl From<[u8; 32]> for WireGuardPrivateKey {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl FromStr for WireGuardPrivateKey {
    type Err = InvalidWireGuardPrivateKey;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let bytes = value.as_bytes();
        // 32 bytes encode as 43 base64 digits and one padding character. The
        // final digit's two unused bits must be zero for canonical encoding.
        if bytes.len() != 44
            || bytes[43] != b'='
            || !bytes[..42]
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/'))
            || !b"AEIMQUYcgkosw048".contains(&bytes[42])
        {
            return Err(InvalidWireGuardPrivateKey);
        }
        let mut key = [0_u8; 32];
        let mut accumulator = 0_u16;
        let mut bits = 0_u32;
        let mut output = 0;
        for byte in &bytes[..43] {
            let digit = match byte {
                b'A'..=b'Z' => byte - b'A',
                b'a'..=b'z' => byte - b'a' + 26,
                b'0'..=b'9' => byte - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                _ => return Err(InvalidWireGuardPrivateKey),
            };
            accumulator = (accumulator << 6) | u16::from(digit);
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                key[output] = (accumulator >> bits).to_le_bytes()[0];
                output += 1;
                accumulator &= (1 << bits) - 1;
            }
        }
        Ok(Self(key))
    }
}

impl fmt::Debug for WireGuardPrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

/// A private key that is either explicitly hidden or available to the caller.
///
/// Neither variant serializes. Owning API fields must skip serialization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireGuardPrivateKeyValue {
    /// An explicit redaction marker, with no key material available.
    Redacted,
    /// Validated private-key material, hidden from Debug output.
    ClearText(WireGuardPrivateKey),
}

impl FromStr for WireGuardPrivateKeyValue {
    type Err = InvalidWireGuardPrivateKey;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if matches!(value, "<redacted>" | "(hidden)") || (!value.is_empty() && value.bytes().all(|byte| byte == b'*')) {
            Ok(Self::Redacted)
        } else {
            value.parse().map(Self::ClearText)
        }
    }
}

impl<'de> Deserialize<'de> for WireGuardPrivateKeyValue {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        value.parse().map_err(serde::de::Error::custom)
    }
}

/// Treat an empty or omitted private key as absent, separate from redaction.
pub(crate) fn optional_private_key<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<WireGuardPrivateKeyValue>, D::Error> {
    Option::<String>::deserialize(deserializer)?
        .filter(|value| !value.is_empty())
        .map(|value| value.parse().map_err(serde::de::Error::custom))
        .transpose()
}

#[cfg(test)]
mod tests {
    use alloc::format;

    use super::*;

    const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEA=";

    #[test]
    fn parses_cleartext_and_redacted_keys_without_debug_leaks() {
        let key = KEY.parse::<WireGuardPrivateKeyValue>().unwrap();
        let WireGuardPrivateKeyValue::ClearText(ref secret) = key else {
            panic!("expected cleartext key");
        };
        let mut expected = [0; 32];
        expected[31] = 64;
        assert_eq!(secret.expose_secret(), &expected);
        assert!(!format!("{key:?}").contains(KEY));
        for marker in ["<redacted>", "(hidden)", "*****"] {
            assert_eq!(
                marker.parse::<WireGuardPrivateKeyValue>().unwrap(),
                WireGuardPrivateKeyValue::Redacted
            );
        }
    }

    #[test]
    fn decodes_all_base64_digit_ranges() {
        let key: WireGuardPrivateKey = "/+7dzLuqmYh3ZlVEMyIRAP/u3cy7qpmId2ZVRDMiEQA=".parse().unwrap();
        let half = [255, 238, 221, 204, 187, 170, 153, 136, 119, 102, 85, 68, 51, 34, 17, 0];
        assert_eq!(&key.expose_secret()[..16], &half);
        assert_eq!(&key.expose_secret()[16..], &half);
    }

    #[test]
    fn rejects_malformed_keys_without_echoing_them() {
        for value in [
            "",
            "secret",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEB=",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE==",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE!=",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEA=extra",
        ] {
            let error = value.parse::<WireGuardPrivateKeyValue>().unwrap_err();
            assert_eq!(format!("{error}"), "invalid WireGuard private-key encoding");
        }
    }
}
