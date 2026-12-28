// SPDX-License-Identifier: MIT OR Apache-2.0

//! `MACsec` interface rows, including operational counters and private keys.

use alloc::string::String;
use core::fmt;
use core::str::FromStr;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::SensitiveString;
use crate::primitives::interface::InterfaceName;
use crate::primitives::interface::Mtu;

/// Counters for the four `MACsec` security-association slots in `RouterOS` wire order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MacsecSaCounters([u64; 4]);

impl MacsecSaCounters {
    /// Return the counter for each security-association slot.
    #[must_use]
    pub const fn slots(self) -> [u64; 4] {
        self.0
    }
}

impl FromStr for MacsecSaCounters {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let mut slots = [0; 4];
        let mut values = value.split(',');
        for slot in &mut slots {
            *slot = values
                .next()
                .ok_or("expected four MACsec security-association counters")?
                .parse()
                .map_err(|_| "invalid MACsec security-association counter")?;
        }
        if values.next().is_some() {
            return Err("expected four MACsec security-association counters");
        }
        Ok(Self(slots))
    }
}

impl fmt::Display for MacsecSaCounters {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{},{},{},{}", self.0[0], self.0[1], self.0[2], self.0[3])
    }
}

impl Serialize for MacsecSaCounters {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for MacsecSaCounters {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// An `/interface/macsec/print` row.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct MacsecInterface {
    /// Endpoint-local diagnostic reported by some v7 releases.
    #[serde(rename = ".about")]
    pub about: Option<String>,
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// `MACsec` interface name.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub name: Option<InterfaceName>,
    /// Underlying Ethernet interface.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub interface: Option<InterfaceName>,
    /// `MACsec` profile name.
    pub profile: Option<String>,
    /// Connectivity association key, excluded from stored snapshots.
    #[serde(skip_serializing)]
    pub cak: Option<SensitiveString>,
    /// Connectivity association key name, excluded alongside the key.
    #[serde(skip_serializing)]
    pub ckn: Option<SensitiveString>,
    /// Configured MTU.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub mtu: Option<Mtu>,
    /// Whether hardware encryption is active.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub hw_offloaded: Option<bool>,
    /// Whether the interface is running.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub running: Option<bool>,
    /// Whether the interface is inactive.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub inactive: Option<bool>,
    /// Whether the interface is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Operational status reported by `RouterOS`.
    pub status: Option<String>,
    /// Administrator comment.
    pub comment: Option<String>,
    /// Frames with an invalid authentication tag.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub rx_bad_tag: Option<u64>,
    /// Frames without a secure channel identifier.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub rx_no_sci: Option<u64>,
    /// Frames without a `MACsec` tag.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub rx_no_tag: Option<u64>,
    /// Receive overruns.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub rx_overrun: Option<u64>,
    /// Frames with an invalid receive security association.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub rx_sa_invalid: Option<MacsecSaCounters>,
    /// Frames using an inactive receive security association.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub rx_sa_not_using_sa: Option<MacsecSaCounters>,
    /// Frames using a receive security association that is not valid.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub rx_sa_not_valid: Option<MacsecSaCounters>,
    /// Frames accepted by a receive security association.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub rx_sa_ok: Option<MacsecSaCounters>,
    /// Frames assigned to an unused receive security association.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub rx_sa_unused_sa: Option<MacsecSaCounters>,
    /// Bytes decrypted on the receive secure channel.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub rx_sc_decrypted_byte: Option<u64>,
    /// Delayed frames on the receive secure channel.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub rx_sc_delayed: Option<u64>,
    /// Invalid frames on the receive secure channel.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub rx_sc_invalid: Option<u64>,
    /// Late frames on the receive secure channel.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub rx_sc_late: Option<u64>,
    /// Frames on a receive secure channel that is not using an association.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub rx_sc_not_using_sa: Option<u64>,
    /// Frames on a receive secure channel with an invalid association.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub rx_sc_not_valid: Option<u64>,
    /// Frames accepted by the receive secure channel.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub rx_sc_ok: Option<u64>,
    /// Frames not checked by the receive secure channel.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub rx_sc_unchecked: Option<u64>,
    /// Frames on an unused receive secure channel association.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub rx_sc_unused_sa: Option<u64>,
    /// Bytes validated by the receive secure channel.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub rx_sc_validated_byte: Option<u64>,
    /// Frames with an unknown secure channel identifier.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub rx_unknown_sci: Option<u64>,
    /// Untagged received frames.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub rx_untagged: Option<u64>,
    /// Encrypted transmit security-association frames.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub tx_sa_encrypted: Option<MacsecSaCounters>,
    /// Protected transmit security-association frames.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub tx_sa_protected: Option<MacsecSaCounters>,
    /// Encrypted transmit secure-channel bytes.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub tx_sc_encrypted_byte: Option<u64>,
    /// Encrypted transmit secure-channel packets.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub tx_sc_encrypted_packet: Option<u64>,
    /// Protected transmit secure-channel bytes.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub tx_sc_protected_byte: Option<u64>,
    /// Protected transmit secure-channel packets.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub tx_sc_protected_packet: Option<u64>,
    /// Transmit frames exceeding the allowed length.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub tx_too_long: Option<u64>,
    /// Untagged transmitted frames.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub tx_untagged: Option<u64>,
}

/// Response row from `/interface/macsec/profile/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct MacsecProfile {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Profile name.
    pub name: Option<String>,
    /// Name of the built-in profile, if supplied.
    pub default_name: Option<String>,
    /// Whether this is the built-in profile.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub default: Option<bool>,
    /// `MACsec` server priority.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub server_priority: Option<u8>,
    /// Supported `MACsec` cipher list reported by `RouterOS`.
    pub ciphers: Option<String>,
}
