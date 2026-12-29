// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/ppp/secret/print`, `/ppp/l2tp-secret/print`.

use alloc::string::String;
use alloc::vec::Vec;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::api::service::PppService;
use crate::primitives::PppStaticRoute;
use crate::primitives::SensitiveString;
use crate::primitives::ip::IpPrefix;

/// Response row from `/ppp/secret/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PppSecret {
    /// Caller ID of the previous session.
    #[serde(rename = "last-caller-id")]
    pub last_caller_id: Option<String>,
    /// Reason the previous session ended.
    #[serde(rename = "last-disconnect-reason")]
    pub last_disconnect_reason: Option<String>,
    /// Required calling IP, MAC address, or telephone identifier, depending on service.
    #[serde(rename = "caller-id")]
    pub caller_id: Option<String>,
    /// Destination/gateway/metric triples installed during the client's session.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub routes: Vec<PppStaticRoute>,
    /// IPv6 networks associated with the secret's session.
    #[serde(rename = "ipv6-routes", deserialize_with = "crate::comma_list_from_str")]
    pub ipv6_routes: Vec<IpPrefix>,

    /// `RouterOS` `.id` field.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Operator comment.
    #[serde(rename = "comment")]
    pub comment: Option<String>,
    /// `RouterOS` `disabled` field.
    #[serde(rename = "disabled", deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// `RouterOS` `last-logged-out` field.
    #[serde(rename = "last-logged-out")]
    pub last_logged_out: Option<String>,
    /// `RouterOS` `limit-bytes-in` field.
    #[serde(rename = "limit-bytes-in", deserialize_with = "crate::optional_from_str")]
    pub limit_bytes_in: Option<u64>,
    /// `RouterOS` `limit-bytes-out` field.
    #[serde(rename = "limit-bytes-out", deserialize_with = "crate::optional_from_str")]
    pub limit_bytes_out: Option<u64>,
    /// `RouterOS` `local-address` field.
    #[serde(rename = "local-address")]
    pub local_address: Option<String>,
    /// `RouterOS` `name` field.
    #[serde(rename = "name")]
    pub name: Option<String>,
    /// `RouterOS` `password` field.
    #[serde(rename = "password", skip_serializing)]
    pub password: Option<SensitiveString>,
    /// `RouterOS` `profile` field.
    #[serde(rename = "profile")]
    pub profile: Option<String>,
    /// `RouterOS` `remote-address` field.
    #[serde(rename = "remote-address")]
    pub remote_address: Option<String>,
    /// `RouterOS` `service` field.
    #[serde(rename = "service")]
    pub service: Option<PppService>,
}

/// Response row from `/ppp/l2tp-secret/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct PppL2tpSecret {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Remote peer address.
    pub address: Option<IpPrefix>,
    /// Shared secret, excluded from serialized snapshots.
    #[serde(skip_serializing)]
    pub secret: Option<SensitiveString>,
    /// User-supplied comment.
    pub comment: Option<String>,
}
