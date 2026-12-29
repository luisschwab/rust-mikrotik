// SPDX-License-Identifier: MIT OR Apache-2.0

//! An endpoint result paired with any local collection error.

use alloc::string::String;
use core::ops::Deref;
use core::ops::DerefMut;

use serde::Deserialize;
use serde::Serialize;

/// Data and optional collection failure for one `RouterOS` endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointSnapshot<T> {
    /// Successfully decoded endpoint data, or its empty/default representation.
    pub data: T,
    /// Endpoint-local collection failure, when collection was unsuccessful.
    pub error: Option<EndpointError>,
}

impl<T> EndpointSnapshot<T> {
    /// Construct a successfully collected endpoint value.
    pub const fn success(data: T) -> Self {
        Self { data, error: None }
    }
}

impl<T> From<T> for EndpointSnapshot<T> {
    fn from(data: T) -> Self {
        Self::success(data)
    }
}

impl<T> Deref for EndpointSnapshot<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.data
    }
}

impl<T> DerefMut for EndpointSnapshot<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.data
    }
}

impl<T: Default> Default for EndpointSnapshot<T> {
    fn default() -> Self {
        Self::success(T::default())
    }
}

/// Serializable endpoint-local collection failure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointError {
    /// Broad failure category suitable for UI and metrics labels.
    pub kind: EndpointErrorKind,
    /// Exact `RouterOS` command that failed.
    pub command: String,
    /// Safe diagnostic message.
    pub message: String,
}

/// Category of an endpoint-local collection failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EndpointErrorKind {
    /// The endpoint is unavailable on this `RouterOS` release or platform.
    Unsupported,
    /// The authenticated API user lacks permission for the endpoint.
    PermissionDenied,
    /// `RouterOS` returned a command trap.
    RouterOsTrap,
    /// The endpoint command exceeded its deadline.
    Timeout,
    /// Returned rows could not be decoded.
    Decode,
    /// The underlying connection failed during the command.
    Transport,
}
