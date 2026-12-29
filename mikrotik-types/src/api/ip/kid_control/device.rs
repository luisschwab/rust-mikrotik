// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/ip/kid-control/device/print`.

use alloc::string::String;
use alloc::string::ToString as _;
use alloc::vec::Vec;
use core::fmt;
use core::net::IpAddr;
use core::str::FromStr;

use serde::Deserialize;
use serde::Serialize;

use crate::ParseError;
use crate::RouterOsId;
use crate::primitives::ip::MacAddress;

/// Address learned for a controlled device, or an explicit unassigned value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum KidControlAddress {
    /// No address has been learned for this device.
    Unassigned,
    /// The address currently associated with this device.
    Address(IpAddr),
    /// Multiple learned addresses in the order returned by `RouterOS`.
    Addresses(Vec<IpAddr>),
}

impl FromStr for KidControlAddress {
    type Err = ParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value.is_empty() {
            Ok(Self::Unassigned)
        } else if value.contains(',') {
            value
                .split(',')
                .map(str::parse)
                .collect::<Result<Vec<_>, _>>()
                .map(Self::Addresses)
                .map_err(|_| ParseError::IpAddressSelection)
        } else {
            value
                .parse()
                .map(Self::Address)
                .map_err(|_| ParseError::IpAddressSelection)
        }
    }
}

impl fmt::Display for KidControlAddress {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unassigned => Ok(()),
            Self::Address(address) => address.fmt(formatter),
            Self::Addresses(addresses) => {
                for (index, address) in addresses.iter().enumerate() {
                    if index > 0 {
                        formatter.write_str(",")?;
                    }
                    address.fmt(formatter)?;
                }
                Ok(())
            }
        }
    }
}

impl TryFrom<String> for KidControlAddress {
    type Error = ParseError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        value.parse()
    }
}

impl From<KidControlAddress> for String {
    fn from(value: KidControlAddress) -> Self {
        value.to_string()
    }
}

/// Response row from `/ip/kid-control/device/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct KidControlDevice {
    /// Learned device address; explicit emptiness is distinct from an absent field.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub ip_address: Option<KidControlAddress>,
    /// Activity text; populated values still need observed domain semantics.
    pub activity: Option<String>,
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Configured profile name.
    pub name: Option<String>,
    /// Operator comment.
    pub comment: Option<String>,
    /// Whether the profile is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Whether dependencies make the profile inactive.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub inactive: Option<bool>,
    /// Referenced kid-control profile.
    pub user: Option<String>,
    /// Cumulative uploaded bytes.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub bytes_up: Option<u64>,
    /// Cumulative downloaded bytes.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub bytes_down: Option<u64>,
    /// Current upload rate in bits per second.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub rate_up: Option<u64>,
    /// Current download rate in bits per second.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub rate_down: Option<u64>,
    /// Device MAC identity.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub mac_address: Option<MacAddress>,
    /// Whether access is blocked.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub blocked: Option<bool>,
    /// Whether bandwidth limits apply.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub limited: Option<bool>,
    /// Whether the device was learned dynamically.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub dynamic: Option<bool>,
}
