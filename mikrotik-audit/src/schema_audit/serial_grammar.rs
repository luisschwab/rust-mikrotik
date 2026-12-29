// SPDX-License-Identifier: MIT OR Apache-2.0

//! Explicit owned-guest local-console grammar inspection without executing the inspected commands.

use core::result::Result as CoreResult;
use core::time::Duration;
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::io;

use mikrotik_client::Client;
use mikrotik_client::Error as ClientError;
use mikrotik_client::RawCallResult;
use mikrotik_qemu_runner::MikrotikD;
use mikrotik_qemu_runner::ScenarioConfig;
use tokio::time::timeout;

use super::inventory::serial_unset_grammars;
use crate::Error;
use crate::Result;

/// Bound temporary account creation and cleanup independently of serial help.
const ACCOUNT_DEADLINE: Duration = Duration::from_secs(10);

/// Inspect release-local unset property completions on one locally owned CHR.
///
/// Each query uses local serial help without submitting the inspected command.
/// A temporary console account is removed by its returned API ID. Results are
/// literal completion names, not execution coverage; parent menu verbs indicate
/// an unresolved property grammar rather than supported unset fields.
///
/// # Errors
///
/// Returns invalid manifest/path geometry, startup, authentication, console,
/// or account cleanup failures. Both console and cleanup errors are preserved
/// when they occur together. API configuration remains local to the owned guest.
pub async fn inspect_serial_unset_grammars(
    config: &ScenarioConfig,
    menus: Vec<String>,
) -> Result<BTreeMap<String, BTreeSet<String>>> {
    validate(config, &menus)?;
    let mut device = config.devices[0].clone();
    device.serial_console = true;
    let guest = MikrotikD::spawn(&device).await?;
    let client = guest.client().await?;
    let socket = guest
        .serial_socket()
        .ok_or_else(|| Error::Io(io::Error::other("owned console socket missing")))?;
    let added = account_call(
        &client,
        "/user/add",
        &[
            ("name", Some("audit-owned-grammar")),
            ("group", Some("full")),
            ("password", Some("owned-grammar-fixture")),
        ],
    )
    .await?;
    let id = added
        .completion
        .get("ret")
        .ok_or_else(|| Error::Io(io::Error::other("/user/add: owned console account ID missing")))?;
    let grammar = serial_unset_grammars(
        socket.to_path_buf(),
        "audit-owned-grammar".into(),
        "owned-grammar-fixture".into(),
        menus,
    )
    .await;
    let cleanup = account_call(&client, "/user/remove", &[("numbers", Some(id))]).await;
    match (grammar, cleanup) {
        (Ok(grammar), Ok(_)) => Ok(grammar),
        (Err(grammar), Ok(_)) => Err(Error::Io(io::Error::other(format!("local unset grammar: {grammar}")))),
        (Ok(_), Err(cleanup)) => Err(cleanup.into()),
        (Err(grammar), Err(cleanup)) => Err(Error::Io(io::Error::other(format!(
            "local unset grammar: {grammar}; /user/remove owned console account: {cleanup}"
        )))),
    }
}

/// Preserve the exact account command and structured timeout category.
async fn account_call(
    client: &Client,
    command: &'static str,
    attributes: &[(&str, Option<&str>)],
) -> CoreResult<RawCallResult, ClientError> {
    timeout(ACCOUNT_DEADLINE, client.call_with_completion(command, attributes))
        .await
        .map_err(|_| ClientError::Timeout {
            operation: command,
            duration: ACCOUNT_DEADLINE,
        })?
}

/// Literal menu segments prevent console delimiters from becoming executable input.
fn validate(config: &ScenarioConfig, menus: &[String]) -> Result<()> {
    if config.devices.len() != 1 || !config.links.is_empty() || !config.devices[0].bootstrap.is_empty() {
        return Err(Error::Io(io::Error::other(
            "serial grammar needs one fresh owned guest, no links, and no bootstrap",
        )));
    }
    if menus.is_empty() || menus.iter().any(|menu| !literal_menu(menu)) {
        return Err(Error::Io(io::Error::other(
            "provide absolute menu paths containing literal nonempty segments",
        )));
    }
    Ok(())
}

/// Permit native menu names while rejecting separators, expressions and terminal control bytes.
fn literal_menu(menu: &str) -> bool {
    menu.starts_with('/')
        && menu[1..].split('/').all(|segment| {
            !segment.is_empty()
                && segment
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn console_inspection_rejects_nonfresh_or_ambiguous_guest_geometry() {
        let mut config =
            ScenarioConfig::parse("name='grammar'\n[[routers]]\nname='owned'\nversion='6.49.20'\n").unwrap();
        let menus = vec!["/ip/upnp/interfaces".into()];
        assert!(validate(&config, &menus).is_ok());
        assert!(validate(&config, &[]).is_err());
        let populated = ScenarioConfig::parse("name='grammar'\n[[routers]]\nname='owned'\nversion='6.49.20'\nbootstrap=['/system/identity/set name=owned']\n").unwrap();
        assert!(validate(&populated, &menus).is_err());
        config.devices.push(config.devices[0].clone());
        assert!(validate(&config, &menus).is_err());
        config.devices.clear();
        assert!(validate(&config, &menus).is_err());
    }

    #[test]
    fn console_menu_paths_reject_statement_and_terminal_input() {
        for path in [
            "/caps-man/access-list",
            "/tool/traffic-generator/raw-packet-template",
            "/ip/upnp/interfaces",
        ] {
            assert!(literal_menu(path));
        }
        for path in [
            "/",
            "ip/upnp",
            "/ip//upnp",
            "/ip/upnp;quit",
            "/ip/upnp\r",
            "/ip/[find]",
            "/ip/../upnp",
        ] {
            assert!(!literal_menu(path));
        }
    }
}
