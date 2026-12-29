// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/interface/wireless/security-profiles/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::SensitiveString;
use crate::primitives::system::RouterOsDuration;

/// Response row from `/interface/wireless/security-profiles/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct WirelessSecurityProfile {
    /// Management-frame protection key, excluded from public snapshots.
    #[serde(skip_serializing)]
    pub management_protection_key: Option<SensitiveString>,
    /// `MSCHAPv2` password, excluded from public snapshots.
    #[serde(skip_serializing)]
    pub mschapv2_password: Option<SensitiveString>,
    /// `MSCHAPv2` identity, excluded from public snapshots.
    #[serde(skip_serializing)]
    pub mschapv2_username: Option<SensitiveString>,
    /// Static WEP key slot 0, excluded from public snapshots.
    #[serde(skip_serializing)]
    pub static_key_0: Option<SensitiveString>,
    /// Static WEP key slot 1, excluded from public snapshots.
    #[serde(skip_serializing)]
    pub static_key_1: Option<SensitiveString>,
    /// Static WEP key slot 2, excluded from public snapshots.
    #[serde(skip_serializing)]
    pub static_key_2: Option<SensitiveString>,
    /// Static WEP key slot 3, excluded from public snapshots.
    #[serde(skip_serializing)]
    pub static_key_3: Option<SensitiveString>,
    /// Station-private WEP key, excluded from public snapshots.
    #[serde(skip_serializing)]
    pub static_sta_private_key: Option<SensitiveString>,
    /// Wpa pre shared key reported by `RouterOS`.
    #[serde(skip_serializing)]
    pub wpa_pre_shared_key: Option<SensitiveString>,
    /// Wpa2 pre shared key reported by `RouterOS`.
    #[serde(skip_serializing)]
    pub wpa2_pre_shared_key: Option<SensitiveString>,

    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    /// Name of this wireless security profile.
    pub name: Option<String>,
    /// Operating mode configured for this entry.
    pub mode: Option<String>,
    /// Wireless authentication methods allowed by the profile.
    pub authentication_types: Option<String>,
    /// EAP methods allowed by the wireless security profile.
    pub eap_methods: Option<String>,
    /// Group ciphers allowed by the wireless security profile.
    pub group_ciphers: Option<String>,
    /// Unicast ciphers allowed by the wireless security profile.
    pub unicast_ciphers: Option<String>,
    /// Supplicant identity used by wireless authentication.
    pub supplicant_identity: Option<String>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Wireless group-key rotation interval.
    pub group_key_update: Option<RouterOsDuration>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Interval between interim accounting updates.
    pub interim_update: Option<RouterOsDuration>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this is the default row.
    pub default: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether PMKID is disabled for the wireless profile.
    pub disable_pmkid: Option<bool>,
    /// Wireless management-frame protection mode.
    pub management_protection: Option<String>,
    /// Format of the `RADIUS` Called-Station-Id attribute.
    pub radius_called_format: Option<String>,
    /// Whether EAP sessions are accounted through `RADIUS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub radius_eap_accounting: Option<bool>,
    /// Whether MAC-authenticated sessions are accounted through `RADIUS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub radius_mac_accounting: Option<bool>,
    /// Whether `RADIUS` MAC authentication is enabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub radius_mac_authentication: Option<bool>,
    /// `RADIUS` MAC-authentication cache lifetime or `disabled`.
    pub radius_mac_caching: Option<String>,
    /// Format used for MAC addresses in `RADIUS` attributes.
    pub radius_mac_format: Option<String>,
    /// `RADIUS` MAC-authentication mode.
    pub radius_mac_mode: Option<String>,
    /// Static WEP algorithm for key slot zero.
    pub static_algo_0: Option<String>,
    /// Static WEP algorithm for key slot one.
    pub static_algo_1: Option<String>,
    /// Static WEP algorithm for key slot two.
    pub static_algo_2: Option<String>,
    /// Static WEP algorithm for key slot three.
    pub static_algo_3: Option<String>,
    /// Static algorithm used for station-private keys.
    pub static_sta_private_algo: Option<String>,
    /// Static transmit-key slot, for example `key-0`.
    pub static_transmit_key: Option<String>,
    /// Certificate used for wireless TLS authentication.
    pub tls_certificate: Option<String>,
    /// Wireless TLS verification mode.
    pub tls_mode: Option<String>,
}
