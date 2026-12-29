// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/ip/ipsec/statistics/print`.

use serde::Deserialize;
use serde::Serialize;

/// Response row from `/ip/ipsec/statistics/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct IpsecStatistics {
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Inbound `IPsec` processing errors.
    pub in_errors: Option<u64>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Inbound `IPsec` packets with no matching policy.
    pub in_no_policies: Option<u64>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Inbound `IPsec` packets with no matching state.
    pub in_no_states: Option<u64>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Inbound `IPsec` packets with invalid state.
    pub in_state_invalid: Option<u64>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Outbound `IPsec` processing errors.
    pub out_errors: Option<u64>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Outbound `IPsec` packets with no matching state.
    pub out_no_states: Option<u64>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Outbound `IPsec` policy errors.
    pub out_policy_errors: Option<u64>,
    /// Inbound buffer allocation errors.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub in_buffer_errors: Option<u64>,
    /// Inbound header validation errors.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub in_header_errors: Option<u64>,
    /// Inbound packets blocked by policy.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub in_policy_blocked: Option<u64>,
    /// Inbound policy lookup errors.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub in_policy_errors: Option<u64>,
    /// Inbound packets whose security-association state expired.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub in_state_expired: Option<u64>,
    /// Inbound state mismatches.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub in_state_mismatches: Option<u64>,
    /// Inbound state-mode errors.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub in_state_mode_errors: Option<u64>,
    /// Inbound state-protocol errors.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub in_state_protocol_errors: Option<u64>,
    /// Inbound state-sequence errors.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub in_state_sequence_errors: Option<u64>,
    /// Inbound template mismatches.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub in_template_mismatches: Option<u64>,
    /// Outbound bundle-check errors.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub out_bundle_check_errors: Option<u64>,
    /// Outbound bundle errors.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub out_bundle_errors: Option<u64>,
    /// Outbound packets blocked by policy.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub out_policy_blocked: Option<u64>,
    /// Outbound packets whose policy was deleted.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub out_policy_dead: Option<u64>,
    /// Outbound packets whose security-association state expired.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub out_state_expired: Option<u64>,
    /// Outbound state-mode errors.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub out_state_mode_errors: Option<u64>,
    /// Outbound state-protocol errors.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub out_state_protocol_errors: Option<u64>,
    /// Outbound state-sequence errors.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub out_state_sequence_errors: Option<u64>,
}
