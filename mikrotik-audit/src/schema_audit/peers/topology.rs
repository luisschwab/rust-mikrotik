// SPDX-License-Identifier: MIT OR Apache-2.0

//! Validate the explicit owned virtual link shared by peer fixture families.

use std::io;

use mikrotik_qemu_runner::EthernetInterface;
use mikrotik_qemu_runner::EthernetLink;
use mikrotik_qemu_runner::ScenarioConfig;

use crate::Error;
use crate::Result;

/// Require the named roles, equal release, owned ether2 link, and fixture IPs.
pub(super) fn version(config: &ScenarioConfig) -> Result<&str> {
    let invalid = || {
        Error::Io(io::Error::other(
            "owned peer audit requires two linked peer-client/peer-server guests with fixture addresses",
        ))
    };
    let client = config
        .devices
        .iter()
        .find(|guest| guest.name == "peer-client")
        .ok_or_else(invalid)?;
    let server = config
        .devices
        .iter()
        .find(|guest| guest.name == "peer-server")
        .ok_or_else(invalid)?;
    if config.devices.len() != 2 || config.links.len() != 1 || client.version != server.version {
        return Err(invalid());
    }
    let interface = EthernetInterface::new(2)?;
    let forward = EthernetLink::new(client, interface, server, interface);
    let reverse = EthernetLink::new(server, interface, client, interface);
    if config.links[0] != forward && config.links[0] != reverse {
        return Err(invalid());
    }
    for (guest, address) in [(client, "192.0.2.1/30"), (server, "192.0.2.2/30")] {
        if !guest.bootstrap.iter().any(|step| {
            step.command == "/ip/address/add"
                && step
                    .attributes
                    .iter()
                    .any(|attribute| attribute.key == "address" && attribute.value.as_deref() == Some(address))
                && step
                    .attributes
                    .iter()
                    .any(|attribute| attribute.key == "interface" && attribute.value.as_deref() == Some("ether2"))
        }) {
            return Err(invalid());
        }
    }
    Ok(client.version.as_str())
}
