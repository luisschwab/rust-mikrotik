// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bind only built-in virtual resources in a fresh owned guest.

use super::Context;
use super::matches_fields;
use crate::schema_audit::inventory::CommandFailure;

/// The second virtual NIC is mutable; the first API NIC is an unchanged peer.
pub(super) async fn bind(context: &mut Context<'_>, owned: &mut Vec<String>) -> Result<(), CommandFailure> {
    let rows = context.read().await?;
    for index in 0..2 {
        let attributes = context.attributes(index);
        let name = if index == 0 { "ether2" } else { "ether1" };
        let matches: Vec<_> = rows
            .iter()
            .filter(|row| row.get("name").is_some_and(|value| value == name))
            .collect();
        let [row] = matches.as_slice() else {
            return Err(context.mismatch("print", "fresh virtual Ethernet port is absent or duplicated"));
        };
        let id = row
            .get(".id")
            .ok_or_else(|| context.mismatch("print", "virtual Ethernet port has no ID"))?;
        if owned.contains(id) || !matches_fields(context.family, &rows, id, &attributes) {
            return Err(context.mismatch("print", "virtual Ethernet ownership or initial state is invalid"));
        }
        owned.push(id.clone());
    }
    Ok(())
}
