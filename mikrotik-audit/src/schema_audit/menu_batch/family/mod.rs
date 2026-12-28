// SPDX-License-Identifier: MIT OR Apache-2.0

//! Typed menu contracts; fixtures never modify an existing row.
pub(super) mod legacy_clearing;
mod rows;
pub(in crate::schema_audit::menu_batch) mod software;

/// Finite root control requests; their zero-operand API behavior has a separate contract.
pub(super) const ROOT_CONTROL_PATHS: &[&str] = &[
    "/break",
    "/continue",
    "/do",
    "/for",
    "/foreach",
    "/if",
    "/onerror",
    "/retry",
    "/time",
    "/while",
];

mod registry;
pub use registry::MenuFamily;
mod attributes;
mod capabilities;
mod changes;
mod operations;
