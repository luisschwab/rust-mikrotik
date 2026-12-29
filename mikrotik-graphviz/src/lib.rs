// SPDX-License-Identifier: MIT OR Apache-2.0

//! Device graph types and Graphviz export.
//!
//! The graph is built from collected
//! [`mikrotik_types::device::RouterOsSnapshot`] values plus neighbor evidence for
//! devices that were seen but not crawled. It can be serialized as structured
//! data or rendered to DOT for external Graphviz tools.

pub mod classification;
mod constants;
pub use options::Layout;
pub mod error;
pub mod graph;
pub mod options;
pub mod render;
pub mod replay;
pub mod snapshot;
