// SPDX-License-Identifier: MIT OR Apache-2.0

//! PPP secret routes use the documented destination, gateway, and metric grammar.

use alloc::format;
use alloc::string::String;
use core::fmt;
use core::net::IpAddr;
use core::str::FromStr;

use serde::Deserialize;
use serde::Deserializer;
use serde::Serialize;
use serde::Serializer;

use super::ParseError;
use super::ip::IpPrefix;

/// A static route installed while a PPP secret's client is connected.
/// See <https://help.mikrotik.com/docs/spaces/ROS/pages/132350049/PPP+AAA>.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PppStaticRoute {
    /// Destination network.
    destination: IpPrefix,
    /// Next-hop address.
    gateway: IpAddr,
    /// Administrative metric.
    metric: u32,
}

impl PppStaticRoute {
    /// Return the destination network.
    #[must_use]
    pub const fn destination(&self) -> &IpPrefix {
        &self.destination
    }
    /// Return the next-hop address.
    #[must_use]
    pub const fn gateway(&self) -> IpAddr {
        self.gateway
    }
    /// Return the route metric.
    #[must_use]
    pub const fn metric(&self) -> u32 {
        self.metric
    }
}

impl FromStr for PppStaticRoute {
    type Err = ParseError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let invalid = || ParseError::PppStaticRoute;
        let mut parts = value.split_whitespace();
        let destination = parts.next().ok_or_else(invalid)?.parse().map_err(|_| invalid())?;
        let gateway = parts.next().ok_or_else(invalid)?.parse().map_err(|_| invalid())?;
        let metric = parts.next().ok_or_else(invalid)?.parse().map_err(|_| invalid())?;
        if parts.next().is_some() {
            return Err(invalid());
        }
        Ok(Self {
            destination,
            gateway,
            metric,
        })
    }
}

impl fmt::Display for PppStaticRoute {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {} {}", self.destination, self.gateway, self.metric)
    }
}

impl Serialize for PppStaticRoute {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&format!("{self}"))
    }
}

impl<'de> Deserialize<'de> for PppStaticRoute {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn captured_route_retains_each_component_and_rejects_invalid_triples() {
        let route: PppStaticRoute = "192.0.2.0/24 192.0.2.1 1".parse().unwrap();
        assert_eq!(route.destination().as_str(), "192.0.2.0/24");
        assert_eq!(route.gateway(), "192.0.2.1".parse::<IpAddr>().unwrap());
        assert_eq!(route.metric(), 1);
        let encoded = serde_json::to_string(&route).unwrap();
        assert_eq!(serde_json::from_str::<PppStaticRoute>(&encoded).unwrap(), route);
        for invalid in [
            "",
            "192.0.2.0/24",
            "192.0.2.0/24 bad 1",
            "192.0.2.0/24 192.0.2.1 -1",
            "192.0.2.0/24 192.0.2.1 1 extra",
        ] {
            assert!(invalid.parse::<PppStaticRoute>().is_err());
        }
    }
}
