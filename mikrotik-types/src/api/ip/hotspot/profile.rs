// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/ip/hotspot/profile/print`, `/ip/hotspot/user/profile/print`.

use alloc::string::String;
use core::net::IpAddr;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::FirewallAddressListName;
use crate::primitives::system::RouterOsDuration;
use crate::primitives::system::RouterOsDurationOrNone;

/// Response row from `/ip/hotspot/profile/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct HotspotProfile {
    /// Default RADIUS domain.
    pub radius_default_domain: Option<String>,
    /// RADIUS location identifier.
    pub radius_location_id: Option<String>,
    /// RADIUS location name.
    pub radius_location_name: Option<String>,
    /// Hotspot rate limit in `RouterOS` composite rate-limit syntax.
    pub rate_limit: Option<String>,
    /// Directory overriding the hotspot HTML assets.
    pub html_directory_override: Option<String>,

    /// Nas port type reported by `RouterOS`.
    pub nas_port_type: Option<String>,
    /// Radius accounting reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub radius_accounting: Option<bool>,
    /// Radius interim update reported by `RouterOS`.
    pub radius_interim_update: Option<String>,
    /// Radius mac format reported by `RouterOS`.
    pub radius_mac_format: Option<String>,

    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    /// Name of this hotspot profile.
    pub name: Option<String>,
    /// Directory containing hotspot HTML assets.
    pub html_directory: Option<String>,
    /// Hotspot login methods accepted by the profile.
    pub login_by: Option<String>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Address used by the hotspot service.
    pub hotspot_address: Option<IpAddr>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Lifetime of hotspot HTTP login cookies.
    pub http_cookie_lifetime: Option<RouterOsDuration>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this is the default row.
    pub default: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether hotspot queues are installed automatically.
    pub install_hotspot_queue: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether hotspot usernames are split from domain names.
    pub split_user_domain: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether `RADIUS` integration is enabled for this row.
    pub use_radius: Option<bool>,
    /// DNS name presented by the hotspot profile.
    pub dns_name: Option<String>,
    /// HTTP proxy endpoint used by hotspot clients.
    pub http_proxy: Option<String>,
    /// SMTP server used by hotspot clients.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub smtp_server: Option<IpAddr>,
}

/// Response row from `/ip/hotspot/user/profile/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct HotspotUserProfile {
    /// Whether the profile shows advertisements.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub advertise: Option<bool>,
    /// When to open the status page.
    pub open_status_page: Option<String>,
    /// Firewall address list populated by logged-in clients.
    #[serde(deserialize_with = "mikrotik_common::serde::optional_empty_from_str")]
    pub address_list: Option<FirewallAddressListName>,

    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Profile name.
    pub name: Option<String>,
    /// Address pool assigned to hotspot clients using this profile.
    pub address_pool: Option<String>,
    /// Whether this is the built-in row.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub default: Option<bool>,
    /// Whether MAC cookies are added at login.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub add_mac_cookie: Option<bool>,
    /// Idle session timeout.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub idle_timeout: Option<RouterOsDurationOrNone>,
    /// Keepalive timeout.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub keepalive_timeout: Option<RouterOsDurationOrNone>,
    /// MAC cookie lifetime.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub mac_cookie_timeout: Option<RouterOsDuration>,
    /// Maximum concurrent sessions for one account.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub shared_users: Option<u32>,
    /// Maximum duration of one hotspot session.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub session_timeout: Option<RouterOsDurationOrNone>,
    /// Interval for refreshing the status page.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub status_autorefresh: Option<RouterOsDuration>,
    /// Whether transparent proxying is enabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub transparent_proxy: Option<bool>,
}
