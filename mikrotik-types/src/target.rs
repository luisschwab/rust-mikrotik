// SPDX-License-Identifier: MIT OR Apache-2.0

//! Collection target and credential types.
//!
//! This module contains local observer configuration models rather than
//! `RouterOS` API response rows. It is kept in `mikrotik-types` so clients and
//! tools can share the same target representation without depending on a
//! collector implementation.

use alloc::string::String;
use core::error::Error;
use core::fmt;
use core::net::IpAddr;
use core::net::SocketAddr;

use serde::Deserialize;
use serde::Serialize;

/// Errors raised while parsing device addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetError {
    /// A device address was empty or whitespace-only.
    EmptyAddress,
    /// A device address was not an IP socket address.
    InvalidAddress,
}

impl Error for TargetError {}

impl fmt::Display for TargetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyAddress => f.write_str("device address is empty"),
            Self::InvalidAddress => f.write_str("device address must be an IP address or IP:port"),
        }
    }
}

/// `RouterOS` API credentials.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Credentials {
    /// `RouterOS` username.
    pub username: String,
    /// `RouterOS` password, if the account has one.
    #[serde(skip_serializing)]
    pub password: Option<String>,
}

impl Credentials {
    /// Build credentials without exposing the password in diagnostics.
    pub fn new(username: impl Into<String>, password: Option<String>) -> Self {
        Self {
            username: username.into(),
            password,
        }
    }
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// Connection target for a `RouterOS` device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceTarget {
    /// Address passed to the `RouterOS` client.
    pub address: SocketAddr,
    /// Credentials used for this target.
    pub credentials: Credentials,
}

impl DeviceTarget {
    /// Build a target from an already validated socket address.
    #[must_use]
    pub const fn new(address: SocketAddr, credentials: Credentials) -> Self {
        Self { address, credentials }
    }

    /// Parse an IP address or socket address. Bare addresses use the API port.
    ///
    /// # Errors
    ///
    /// Returns a [`TargetError`] for empty or invalid addresses.
    pub fn parse(address: &str, credentials: Credentials) -> Result<Self, TargetError> {
        Ok(Self::new(parse_device_socket_addr(address)?, credentials))
    }
}

/// Parse a device address, defaulting to the plaintext API port.
///
/// # Errors
///
/// Returns a [`TargetError`] if the input is empty or malformed.
pub fn parse_device_socket_addr(address: &str) -> Result<SocketAddr, TargetError> {
    let address = address.trim();
    if address.is_empty() {
        return Err(TargetError::EmptyAddress);
    }
    if let Ok(address) = address.parse() {
        return Ok(address);
    }
    if let Ok(ip) = address.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, 8728));
    }
    if let Some(rest) = address.strip_prefix('[') {
        let Some((host, rest)) = rest.split_once(']') else {
            return Err(TargetError::InvalidAddress);
        };
        let Some(port) = rest.strip_prefix(':') else {
            return Err(TargetError::InvalidAddress);
        };
        let ip = host.parse().map_err(|_| TargetError::InvalidAddress)?;
        let port = port.parse().map_err(|_| TargetError::InvalidAddress)?;
        return Ok(SocketAddr::new(ip, port));
    }
    let Some((host, port)) = address.rsplit_once(':') else {
        return Err(TargetError::InvalidAddress);
    };
    let ip = host.parse().map_err(|_| TargetError::InvalidAddress)?;
    let port = port.parse().map_err(|_| TargetError::InvalidAddress)?;
    Ok(SocketAddr::new(ip, port))
}

#[cfg(test)]
mod tests {
    use alloc::format;
    use alloc::string::ToString as _;

    use super::*;

    #[test]
    fn device_target_defaults_routeros_api_port() {
        let target = DeviceTarget::parse("192.0.2.1", Credentials::new("admin", None)).unwrap();

        assert_eq!(target.address.to_string(), "192.0.2.1:8728");
    }

    #[test]
    fn device_target_rejects_hostnames() {
        let error = DeviceTarget::parse("router.example:8728", Credentials::new("admin", None)).unwrap_err();

        assert_eq!(error, TargetError::InvalidAddress);
    }

    #[test]
    fn device_target_parses_ipv6_with_default_port() {
        let target = DeviceTarget::parse("2001:db8::1", Credentials::new("admin", None)).unwrap();

        assert_eq!(target.address.to_string(), "[2001:db8::1]:8728");
    }

    #[test]
    fn credentials_debug_redacts_password() {
        let credentials = Credentials {
            username: "observer".to_string(),
            password: Some("highly-secret".to_string()),
        };

        let debug = format!("{credentials:?}");

        assert!(debug.contains("observer"));
        assert!(debug.contains("<redacted>"));
        assert!(!debug.contains("highly-secret"));
    }

    #[test]
    fn credentials_serialization_omits_password() {
        let credentials = Credentials {
            username: "observer".to_string(),
            password: Some("highly-secret".to_string()),
        };

        let serialized = serde_json::to_string(&credentials).unwrap();

        assert_eq!(serialized, r#"{"username":"observer"}"#);
        assert!(!serialized.contains("highly-secret"));
    }

    #[test]
    fn explicit_ipv4_and_bracketed_ipv6_ports_are_preserved() {
        let ipv4 = DeviceTarget::parse(" 192.0.2.1:9000 ", Credentials::new("admin", None)).unwrap();
        assert_eq!(ipv4.address.to_string(), "192.0.2.1:9000");

        let ipv6 = DeviceTarget::parse("[2001:db8::1]:9001", Credentials::new("admin", None)).unwrap();
        assert_eq!(ipv6.address.to_string(), "[2001:db8::1]:9001");

        let unbracketed_ipv6 = DeviceTarget::parse("2001:db8::1:10000", Credentials::new("admin", None)).unwrap();
        assert_eq!(unbracketed_ipv6.address.to_string(), "[2001:db8::1]:10000");
    }

    #[test]
    fn invalid_addresses_cover_empty_bracket_host_and_port_failures() {
        assert_eq!(
            DeviceTarget::parse("   ", Credentials::new("admin", None)),
            Err(TargetError::EmptyAddress)
        );
        for address in [
            "[2001:db8::1",
            "[2001:db8::1]",
            "[invalid]:8728",
            "[2001:db8::1]:bad",
            "bad",
            "bad:8728",
        ] {
            assert_eq!(
                DeviceTarget::parse(address, Credentials::new("admin", None)),
                Err(TargetError::InvalidAddress)
            );
        }
    }

    #[test]
    fn target_errors_explain_address_failures() {
        assert_eq!(format!("{}", TargetError::EmptyAddress), "device address is empty");
        assert_eq!(
            format!("{}", TargetError::InvalidAddress),
            "device address must be an IP address or IP:port"
        );
    }

    #[test]
    fn passwordless_credentials_are_debuggable_and_deserializable() {
        let credentials: Credentials = serde_json::from_str(r#"{"username":"observer"}"#).unwrap();
        assert_eq!(credentials.password, None);
        let debug = format!("{credentials:?}");
        assert!(debug.contains("password: None"));
    }
}
