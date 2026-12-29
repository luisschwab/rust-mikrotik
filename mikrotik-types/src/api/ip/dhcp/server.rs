// SPDX-License-Identifier: MIT OR Apache-2.0

//! Response types for the `/ip/dhcp-server` menu family.

use alloc::string::String;
use alloc::vec::Vec;
use core::net::IpAddr;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::FirewallAddressListName;
use crate::primitives::SensitiveBytes;
use crate::primitives::SensitiveString;
use crate::primitives::interface::InterfaceName;
use crate::primitives::ip::IpPrefix;
use crate::primitives::ip::MacAddress;
use crate::primitives::system::RouterOsDuration;

/// Response row from `/ip/dhcp-server/config/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IpDhcpServerConfig {
    /// `RouterOS` `accounting` field.
    #[serde(rename = "accounting")]
    pub accounting: Option<String>,
    /// `RouterOS` `interim-update` field.
    #[serde(rename = "interim-update")]
    pub interim_update: Option<RouterOsDuration>,
    /// `RouterOS` `radius-password` field.
    #[serde(rename = "radius-password", skip_serializing)]
    pub radius_password: Option<SensitiveString>,
    /// `RouterOS` `store-leases-disk` field.
    #[serde(rename = "store-leases-disk")]
    pub store_leases_disk: Option<String>,
}

/// Response row from `/ip/dhcp-server/alert/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct DhcpServerAlert {
    /// Unexpected DHCP server MAC addresses observed by this alert.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub unknown_server: Vec<MacAddress>,
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Interface watched for unexpected DHCP servers.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub interface: Option<InterfaceName>,
    /// Delay before another alert can be raised.
    pub alert_timeout: Option<String>,
    /// Allowed DHCP server MAC address or list.
    pub valid_server: Option<String>,
    /// Script run when an unexpected server is seen.
    #[serde(skip_serializing)]
    pub on_alert: Option<SensitiveString>,
    /// Whether the alert is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Whether the alert configuration is invalid.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub invalid: Option<bool>,
    /// User-supplied comment.
    pub comment: Option<String>,
}

/// Response row from `/ip/dhcp-server/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct DhcpServer {
    /// Whether leases create DNS records.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub add_dns_entries: Option<bool>,
    /// Firewall address lists populated from this server's bound leases.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub address_lists: Vec<FirewallAddressListName>,
    /// Lease event program text can contain embedded credentials.
    #[serde(skip_serializing)]
    pub lease_script: Option<SensitiveBytes>,
    /// Administrator comment.
    #[serde(deserialize_with = "crate::api::optional_display_text")]
    pub comment: Option<String>,
    /// BOOTP support policy.
    pub bootp_support: Option<String>,
    /// Diagnostic explaining the current row state.
    #[serde(rename = ".about")]
    pub about: Option<String>,
    /// Dhcp option set reported by `RouterOS`.
    pub dhcp_option_set: Option<String>,
    /// Relay reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub relay: Option<IpAddr>,
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    /// Name of this dhcp server.
    pub name: Option<String>,
    /// Address pool used to allocate client addresses.
    pub address_pool: Option<String>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Interface associated with this row.
    pub interface: Option<InterfaceName>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// DHCP lease duration handed out by the server.
    pub lease_time: Option<RouterOsDuration>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether DHCP leases create ARP entries.
    pub add_arp: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this row is disabled.
    pub disabled: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this row was created dynamically by `RouterOS`.
    pub dynamic: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether `RouterOS` considers this row invalid.
    pub invalid: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether `RADIUS` integration is enabled for this row.
    pub use_radius: Option<bool>,
    /// Suffix applied to dynamically created DNS records.
    pub add_dns_entries_suffix: Option<String>,
    /// DHCP authoritative-response policy.
    pub authoritative: Option<String>,
    /// Identifiers used to track dynamic leases.
    pub dynamic_lease_identifiers: Option<String>,
    /// Whether Broadband Forum TR-101 attributes are supported.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub support_broadband_tr101: Option<bool>,
    /// Whether DHCP reconfiguration messages are used.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub use_reconfigure: Option<bool>,
}

/// Response row from `/ip/dhcp-server/network/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct DhcpServerNetwork {
    /// `CAPsMAN` controller addresses advertised to DHCP clients.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub caps_manager: Vec<IpAddr>,
    /// `NetBIOS` name servers advertised to clients.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub wins_server: Vec<IpAddr>,
    /// IPv4 netmask prefix length advertised to clients.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub netmask: Option<u8>,

    /// Configured DHCP option names.
    #[serde(deserialize_with = "crate::comma_list")]
    pub dhcp_option: Vec<String>,
    /// Ntp server reported by `RouterOS`.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub ntp_server: Vec<IpAddr>,
    /// Dhcp option set reported by `RouterOS`.
    pub dhcp_option_set: Option<String>,

    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Network prefix served by the DHCP network entry.
    pub address: Option<IpPrefix>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Configured gateway value.
    pub gateway: Option<IpAddr>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// DNS servers advertised by the DHCP network.
    pub dns_server: Vec<IpAddr>,
    /// Comment configured on this dhcp server network.
    pub comment: Option<String>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this row was created dynamically by `RouterOS`.
    pub dynamic: Option<bool>,
    /// DNS domain advertised to DHCP clients.
    pub domain: Option<String>,
}

/// Response row from `/ip/dhcp-server/matcher/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct DhcpServerMatcher {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Matcher name.
    pub name: Option<String>,
    /// DHCP server to which the matcher applies.
    pub server: Option<String>,
    /// DHCP option code being matched.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub code: Option<u32>,
    /// Match mode.
    pub matching_type: Option<String>,
    /// Expected option value.
    pub value: Option<String>,
    /// Pool selected for a matching client.
    pub address_pool: Option<String>,
    /// Option set selected for a matching client.
    pub option_set: Option<String>,
    /// Whether the matcher is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// User-supplied comment.
    pub comment: Option<String>,
}

/// A `/ip/dhcp-server/vendor-class-id/print` row.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct DhcpServerVendorClassId {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Name of this class mapping.
    pub name: Option<String>,
    /// Vendor class identifier matched in DHCP requests.
    pub vid: Option<String>,
    /// Pool assigned to clients matching this class.
    pub address_pool: Option<String>,
    /// DHCP server selector, including `all`.
    pub server: Option<String>,
    /// Whether this mapping is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
}
