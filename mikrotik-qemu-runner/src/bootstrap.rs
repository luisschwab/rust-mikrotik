// SPDX-License-Identifier: MIT OR Apache-2.0

//! Wait for interfaces and execute bootstrap commands.

use core::num::NonZeroUsize;
use core::time::Duration;
use std::collections::BTreeMap;

use mikrotik_client::Client;
use mikrotik_client::Error as ClientError;
use mikrotik_client::RawCallResult;
use mikrotik_common::info_with_label;
use mikrotik_common::row::Row;
use tokio::time::Instant;
use tokio::time::sleep;

use super::BootstrapResponseAudit;
use super::DEFAULT_BOOT_TIMEOUT;
use super::Error;
use super::EthernetInterface;
use super::EthernetLink;
use super::MikrotikDConfig;
use super::Result;
use super::RouterCommand;
use super::bootstrap_files;
use super::bootstrap_response;
use super::launch::bounded;

/// Wait until every link endpoint named by the scenario exists in `RouterOS`.
pub(super) async fn wait_for_link_interfaces(links: &[EthernetLink], clients: &BTreeMap<String, Client>) -> Result<()> {
    let mut expected = BTreeMap::<String, Vec<EthernetInterface>>::new();
    for link in links {
        expected
            .entry(link.a.router.clone())
            .or_default()
            .push(link.a.interface);
        expected
            .entry(link.b.router.clone())
            .or_default()
            .push(link.b.interface);
    }

    let deadline = Instant::now() + DEFAULT_BOOT_TIMEOUT;
    loop {
        let mut missing = Vec::new();
        for (router, interfaces) in &expected {
            let client = clients
                .get(router)
                .ok_or_else(|| Error::Config(format!("missing connected client for `{router}`")))?;
            let rows = client.call("/interface/print", &[]).await?;
            for interface in interfaces {
                let interface_name = interface.to_string();
                if !rows.iter().any(|row| row.get("name") == Some(&interface_name)) {
                    missing.push(format!("{router}:{interface}"));
                }
            }
        }

        if missing.is_empty() {
            info_with_label!("Scenario", "All hotplugged link interfaces are visible");
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(Error::Tool(format!(
                "hotplugged link interface(s) did not appear: {}",
                missing.join(", ")
            )));
        }

        info_with_label!(
            "Scenario",
            "Waiting for hotplugged interface(s): {}",
            missing.join(", ")
        );
        sleep(Duration::from_secs(2)).await;
    }
}

/// Apply configured bootstrap commands to every router.
pub(super) async fn bootstrap(
    routers: &[MikrotikDConfig],
    clients: &BTreeMap<String, Client>,
    limit: NonZeroUsize,
) -> Result<BTreeMap<String, Vec<BootstrapResponseAudit>>> {
    let audits = bounded(
        routers.iter().map(|router| async move {
            let client = clients
                .get(&router.name)
                .ok_or_else(|| Error::Config(format!("missing connected client for `{}`", router.name)))?;
            Ok((router.name.clone(), bootstrap_router(router, client).await?))
        }),
        limit,
    )
    .await?;
    Ok(audits.into_iter().collect())
}

/// Commands on a router can depend on the rows created by earlier commands.
async fn bootstrap_router(router: &MikrotikDConfig, client: &Client) -> Result<Vec<BootstrapResponseAudit>> {
    let mut response_audits = Vec::new();
    info_with_label!(router.name, "Applying {} bootstrap command(s)", router.bootstrap.len());
    for command in &router.bootstrap {
        info_with_label!(router.name, "Bootstrap {}", command.command);
        let target_id = match &command.target {
            Some(target) => Some(target.resolve(client, &router.name).await?),
            None => None,
        };
        let mut sourced_values = Vec::new();
        for source in &command.attribute_sources {
            sourced_values.push((source.argument.as_str(), source.resolve(client, &router.name).await?));
        }
        let mut attributes = command
            .attributes
            .iter()
            .filter(|attribute| target_id.is_none() || attribute.key != "numbers")
            .map(|attribute| (attribute.key.as_str(), attribute.value.as_deref()))
            .collect::<Vec<_>>();
        if let Some(id) = &target_id {
            attributes.push(("numbers", Some(id.as_str())));
        }
        attributes.extend(
            sourced_values
                .iter()
                .map(|(argument, value)| (*argument, Some(value.as_str()))),
        );
        if command.command == "/file/print" {
            if let Some(audit) =
                bootstrap_files::execute(client, &router.name, &attributes, command.expectation.as_ref()).await?
            {
                response_audits.push(audit);
            }
            continue;
        }
        let response = bootstrap_call(client, command, &attributes).await.map_err(|error| {
            Error::Tool(format!(
                "router {} bootstrap command {}: {error}",
                router.name, command.command
            ))
        })?;
        if let Some(audit) = bootstrap_response::validate(&command.command, &response.rows)? {
            response_audits.push(audit);
        }
        if let Some(expectation) = &command.expectation {
            let polled_audits = expectation
                .check_eventually(
                    client,
                    &router.name,
                    &command.command,
                    &attributes,
                    response_rows(response),
                )
                .await?;
            response_audits.extend(polled_audits);
        }
    }
    Ok(response_audits)
}

/// Preserve finite completion values while allowing explicitly bounded disk progress streams.
pub(super) async fn bootstrap_call(
    client: &Client,
    command: &RouterCommand,
    attributes: &[(&str, Option<&str>)],
) -> core::result::Result<RawCallResult, ClientError> {
    match command.sample {
        Some(sample) => Ok(RawCallResult {
            rows: client
                .sample_stream(
                    &command.command,
                    attributes,
                    Duration::from_secs(u64::from(sample.seconds())),
                    sample.max_rows(),
                )
                .await?,
            completion: Row::new(),
        }),
        None => client.call_with_completion(&command.command, attributes).await,
    }
}

/// Let bootstrap assertions inspect a scalar `!done` result as one response row.
pub(super) fn response_rows(mut response: RawCallResult) -> Vec<Row> {
    if !response.completion.is_empty() {
        response.rows.push(response.completion);
    }
    response.rows
}
