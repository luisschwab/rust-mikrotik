// SPDX-License-Identifier: MIT OR Apache-2.0

//! Checked operations on newly created rows, with cleanup after local failures.
mod accounts;
mod additional_settings;
mod bonding_monitor;
mod community_lists;
mod context;
mod dependencies;
mod environment;
mod ethernet;
mod ignored_comment;
mod ignored_disabled;
mod ipsec_keys;
mod model;
mod mpls;
mod nd;
mod operations;
mod ordering;
mod owned_rows;
mod pause;
mod policy_wire;
mod profile_toggle;
mod profiles;
mod qkd;
mod reset;
mod resources;
mod root_variables;
mod settings;
mod unset;
use core::net::IpAddr;
use core::net::SocketAddr;
use core::time::Duration;
use std::collections::BTreeMap;
use std::collections::BTreeSet;

use mikrotik_client::Client;
use mikrotik_common::row::Row;
use mikrotik_crawler::DEFAULT_COMMAND_TIMEOUT;
use mikrotik_types::RouterOsId;
use mikrotik_types::api::interface::Bridge;
use mikrotik_types::api::interface::BridgeSettings;
use mikrotik_types::api::interface::EoipInterface;
use mikrotik_types::api::interface::EthernetInterface;
use mikrotik_types::api::interface::InterfaceL2tpServerServer;
use mikrotik_types::api::interface::InterfaceList;
use mikrotik_types::api::interface::InterfacePptpServerServer;
use mikrotik_types::api::interface::InterfaceSstpServerServer;
use mikrotik_types::api::interface::IpTunnel;
use mikrotik_types::api::interface::L2tpClientInterface;
use mikrotik_types::api::interface::MacvlanInterface;
use mikrotik_types::api::interface::MeshInterface;
use mikrotik_types::api::interface::OvpnClientInterface;
use mikrotik_types::api::interface::PppIpServerInterface;
use mikrotik_types::api::interface::PppoeClientInterface;
use mikrotik_types::api::interface::PppoeServerInterface;
use mikrotik_types::api::interface::PptpClientInterface;
use mikrotik_types::api::interface::SstpClientInterface;
use mikrotik_types::api::interface::VlanInterface;
use mikrotik_types::api::interface::VxlanInterface;
use mikrotik_types::api::interface::WireGuardInterface;
use mikrotik_types::api::ip::Dns;
use mikrotik_types::api::ip::DnsStaticEntry;
use mikrotik_types::api::ip::FirewallAddressListEntry;
use mikrotik_types::api::ip::FirewallLayer7Protocol;
use mikrotik_types::api::ip::FirewallRule;
use mikrotik_types::api::ip::IpPool;
use mikrotik_types::api::ip::IpProxy;
use mikrotik_types::api::ip::IpSettings;
use mikrotik_types::api::ip::IpsecSettings;
use mikrotik_types::api::ip::Ipv6Settings;
use mikrotik_types::api::ip::NeighborDiscoverySettings;
use mikrotik_types::api::ip::ProxyCacheRule;
use mikrotik_types::api::ip::Smb;
use mikrotik_types::api::ip::Ssh;
use mikrotik_types::api::ip::TrafficFlow;
use mikrotik_types::api::ip::Upnp;
use mikrotik_types::api::queue::SimpleQueue;
use mikrotik_types::api::service::CertificateSettings;
use mikrotik_types::api::service::ConsoleSettings;
use mikrotik_types::api::service::DiskSettings;
use mikrotik_types::api::service::MplsSettings;
use mikrotik_types::api::service::PppAaa;
use mikrotik_types::api::service::PppProfile;
use mikrotik_types::api::service::PppSecret;
use mikrotik_types::api::system::Identity;
use mikrotik_types::api::system::Note;
use mikrotik_types::api::system::NtpClient;
use mikrotik_types::api::system::NtpServer;
use mikrotik_types::api::system::Scheduler;
use mikrotik_types::api::system::Watchdog;
use mikrotik_types::api::tool::BandwidthServer;
use mikrotik_types::api::tool::MacServer;
use mikrotik_types::api::tool::MacServerPing;
use mikrotik_types::api::tool::Romon;
use mikrotik_types::api::user::UserAaa;
use mikrotik_types::primitives::BgpRouteDistinguisher;
use mikrotik_types::primitives::Ipv4PoolRanges;
use mikrotik_types::primitives::RouterOsDuration;
use mikrotik_types::primitives::ip::IpPrefix;
use mikrotik_types::primitives::ip::MacAddress;
use serde::de::DeserializeOwned;
use tokio::time::Instant;
use tracing::info;

use self::model::TypedRowModel;
use self::operations::exercise;
use super::FamilyMetadata;
use super::FamilyStatistics;
use super::MenuFamily;
use crate::schema_audit::SchemaAuditReport;
use crate::schema_audit::inventory::CommandCoverage;
use crate::schema_audit::inventory::CommandFailure;
use crate::schema_audit::inventory::CommandFailureKind;

/// Every individual API call has a finite deadline.
const CALL_TIMEOUT: Duration = DEFAULT_COMMAND_TIMEOUT;

/// Private mutable probe state. Raw rows remain in memory, never in reports.
struct Context<'a> {
    /// Dedicated connection for this menu.
    client: &'a Client,
    /// Concrete strict decoder and cached declared field names.
    model: TypedRowModel,
    /// Exact release attached to field observations.
    version: &'a str,
    /// Contract selecting this menu and its model.
    family: MenuFamily,
    /// Field names and failures accumulated during the family.
    report: SchemaAuditReport,
    /// Unique command evidence, including endpoint failures.
    commands: BTreeMap<String, CommandCoverage>,
    /// Failed command paths remain counted after subsequent supporting calls.
    failed_commands: BTreeSet<String>,
    /// Actual bounded API request count.
    calls: usize,
    /// Explicit serial CLI grammar from this guest.
    metadata: &'a FamilyMetadata,
    /// Parent IDs returned by this contract, removed only after children.
    dependencies: Vec<dependencies::OwnedDependency>,
}

/// One independent family result; another family can continue after its failure.
pub(super) struct FamilyResult {
    /// Typed observations and local failures.
    pub report: SchemaAuditReport,
    /// Unique executed command entries.
    pub commands: Vec<CommandCoverage>,
    /// Timing and call-count measurements.
    pub statistics: FamilyStatistics,
}

/// Shared immutable inputs keep every typed dispatch arm small and equivalent.
#[derive(Clone, Copy)]
struct FamilyRequest<'a> {
    /// Independent API session for this menu.
    client: &'a Client,
    /// Exact release whose evidence is being collected.
    version: &'a str,
    /// Owned menu contract and response model.
    family: MenuFamily,
    /// Unresolved operations selected from this release.
    operations: &'a BTreeSet<String>,
    /// Grammar inspected on this owned guest.
    metadata: &'a FamilyMetadata,
}

/// Select the real endpoint model once, then reuse its checked operation engine.
/// Box each operation future to keep expanding typed dispatch within worker stack limits.
pub(super) async fn run(
    client: &Client,
    version: &str,
    family: MenuFamily,
    operations: &BTreeSet<String>,
    metadata: &FamilyMetadata,
) -> FamilyResult {
    let request = FamilyRequest {
        client,
        version,
        family,
        operations,
        metadata,
    };
    if owned_rows::matches(family) {
        return owned_rows::run(&request).await;
    }
    if additional_settings::matches(family) {
        return additional_settings::run(&request).await;
    }
    match family {
        MenuFamily::Ethernet => Box::pin(execute::<EthernetInterface>(&request)).await,
        MenuFamily::Bridge => Box::pin(execute::<Bridge>(&request)).await,
        MenuFamily::InterfaceList => Box::pin(execute::<InterfaceList>(&request)).await,
        MenuFamily::IpPool => Box::pin(execute::<IpPool>(&request)).await,
        MenuFamily::AddressList | MenuFamily::Ipv6AddressList => {
            Box::pin(execute::<FirewallAddressListEntry>(&request)).await
        }
        MenuFamily::Filter
        | MenuFamily::Mangle
        | MenuFamily::Nat
        | MenuFamily::Raw
        | MenuFamily::Ipv6Filter
        | MenuFamily::Ipv6Mangle
        | MenuFamily::Ipv6Raw => Box::pin(execute::<FirewallRule>(&request)).await,
        MenuFamily::Dns => Box::pin(execute::<DnsStaticEntry>(&request)).await,
        MenuFamily::Queue => Box::pin(execute::<SimpleQueue>(&request)).await,
        MenuFamily::ProxyCache => Box::pin(execute::<ProxyCacheRule>(&request)).await,
        MenuFamily::Vlan => Box::pin(execute::<VlanInterface>(&request)).await,
        MenuFamily::Gre | MenuFamily::IpIp => Box::pin(execute::<IpTunnel>(&request)).await,
        MenuFamily::EoIp => Box::pin(execute::<EoipInterface>(&request)).await,
        MenuFamily::Vxlan => Box::pin(execute::<VxlanInterface>(&request)).await,
        MenuFamily::WireGuard => Box::pin(execute::<WireGuardInterface>(&request)).await,
        MenuFamily::Macvlan => Box::pin(execute::<MacvlanInterface>(&request)).await,
        MenuFamily::Mesh => Box::pin(execute::<MeshInterface>(&request)).await,
        MenuFamily::PppoeServer => Box::pin(execute::<PppoeServerInterface>(&request)).await,
        MenuFamily::L2tpServer | MenuFamily::PptpServer | MenuFamily::SstpServer | MenuFamily::OvpnServer => {
            Box::pin(execute::<PppIpServerInterface>(&request)).await
        }
        MenuFamily::PppoeClient => Box::pin(execute::<PppoeClientInterface>(&request)).await,
        MenuFamily::L2tpClient => Box::pin(execute::<L2tpClientInterface>(&request)).await,
        MenuFamily::PptpClient => Box::pin(execute::<PptpClientInterface>(&request)).await,
        MenuFamily::SstpClient => Box::pin(execute::<SstpClientInterface>(&request)).await,
        MenuFamily::OvpnClient => Box::pin(execute::<OvpnClientInterface>(&request)).await,
        MenuFamily::DnsSettings => Box::pin(execute::<Dns>(&request)).await,
        MenuFamily::ProxySettings => Box::pin(execute::<IpProxy>(&request)).await,
        MenuFamily::IpSettings => Box::pin(execute::<IpSettings>(&request)).await,
        MenuFamily::SshSettings => Box::pin(execute::<Ssh>(&request)).await,
        MenuFamily::TrafficFlowSettings => Box::pin(execute::<TrafficFlow>(&request)).await,
        MenuFamily::SmbSettings => Box::pin(execute::<Smb>(&request)).await,
        MenuFamily::UpnpSettings => Box::pin(execute::<Upnp>(&request)).await,
        MenuFamily::IdentitySettings => Box::pin(execute::<Identity>(&request)).await,
        MenuFamily::NoteSettings => Box::pin(execute::<Note>(&request)).await,
        MenuFamily::NtpClientSettings => Box::pin(execute::<NtpClient>(&request)).await,
        MenuFamily::NtpServerSettings => Box::pin(execute::<NtpServer>(&request)).await,
        MenuFamily::BandwidthSettings => Box::pin(execute::<BandwidthServer>(&request)).await,
        MenuFamily::BridgeSettings => Box::pin(execute::<BridgeSettings>(&request)).await,
        MenuFamily::Ipv6Settings => Box::pin(execute::<Ipv6Settings>(&request)).await,
        MenuFamily::IpsecSettings => Box::pin(execute::<IpsecSettings>(&request)).await,
        MenuFamily::NeighborSettings => Box::pin(execute::<NeighborDiscoverySettings>(&request)).await,
        MenuFamily::MacServerSettings => Box::pin(execute::<MacServer>(&request)).await,
        MenuFamily::MacWinboxSettings => Box::pin(execute::<MacServer>(&request)).await,
        MenuFamily::MacPingSettings => Box::pin(execute::<MacServerPing>(&request)).await,
        MenuFamily::RomonSettings => Box::pin(execute::<Romon>(&request)).await,
        MenuFamily::WatchdogSettings => Box::pin(execute::<Watchdog>(&request)).await,
        MenuFamily::ConsoleSettings => Box::pin(execute::<ConsoleSettings>(&request)).await,
        MenuFamily::DiskSettings => Box::pin(execute::<DiskSettings>(&request)).await,
        MenuFamily::L2tpServerSettings => Box::pin(execute::<InterfaceL2tpServerServer>(&request)).await,
        MenuFamily::PptpServerSettings => Box::pin(execute::<InterfacePptpServerServer>(&request)).await,
        MenuFamily::SstpServerSettings => Box::pin(execute::<InterfaceSstpServerServer>(&request)).await,
        MenuFamily::PppAaaSettings => Box::pin(execute::<PppAaa>(&request)).await,
        MenuFamily::UserAaaSettings => Box::pin(execute::<UserAaa>(&request)).await,
        MenuFamily::CertificateSettings => Box::pin(execute::<CertificateSettings>(&request)).await,
        MenuFamily::MplsSettings => Box::pin(execute::<MplsSettings>(&request)).await,
        MenuFamily::PppSecret => Box::pin(execute::<PppSecret>(&request)).await,
        MenuFamily::PppProfile => Box::pin(execute::<PppProfile>(&request)).await,
        MenuFamily::Layer7 => Box::pin(execute::<FirewallLayer7Protocol>(&request)).await,
        MenuFamily::Scheduler => Box::pin(execute::<Scheduler>(&request)).await,
        _ => Box::pin(profiles::run(&request)).await,
    }
}

/// Select the concrete strict model before entering the shared operation engine.
async fn execute<T: DeserializeOwned>(request: &FamilyRequest<'_>) -> FamilyResult {
    execute_model(request, TypedRowModel::new::<T>()).await
}

/// Cleanup executes even when a later operation or typed row fails.
async fn execute_model(request: &FamilyRequest<'_>, model: TypedRowModel) -> FamilyResult {
    let FamilyRequest {
        client,
        version,
        family,
        operations,
        metadata,
    } = *request;
    let started = Instant::now();
    info!(
        router_os_version = version,
        menu = family.menu(),
        "starting checked menu contract"
    );
    let mut context = Context {
        metadata,
        model,
        dependencies: Vec::new(),
        client,
        version,
        family,
        report: SchemaAuditReport::default(),
        commands: BTreeMap::new(),
        failed_commands: BTreeSet::new(),
        calls: 0,
    };
    let mut owned = Vec::new();
    if family == MenuFamily::QkdSettings {
        qkd::exercise(&mut context, operations).await;
    } else if family.settings_values().is_some() {
        settings::exercise(&mut context, operations).await;
    } else if let Err(error) = bind_or_populate(&mut context, &mut owned).await {
        let absent = error.kind == CommandFailureKind::Unsupported
            && error.command == format!("{}/print", family.menu())
            && owned.is_empty();
        context.failed(error);
        if absent {
            probe_absent_menu(&mut context, operations).await;
        }
    } else {
        if matches!(family, MenuFamily::IpsecRsaKey | MenuFamily::LegacyIpsecRsaKey)
            && (operations.contains("export-pub-key") || operations.contains("import"))
            && let Err(error) = ipsec_keys::exchange(&mut context, &mut owned).await
        {
            context.failed(error);
        }
        if family == MenuFamily::IpsecPskKey
            && operations.contains("generate")
            && let Err(error) = ipsec_keys::generate_psk(&mut context, &mut owned).await
        {
            context.failed(error);
        }
        if family == MenuFamily::ScriptEnvironment
            && let Err(error) = root_variables::exercise(&mut context, &owned, operations).await
        {
            context.failed(error);
        }
        for &operation in operations::sequence(family) {
            if !operations.contains(operation) {
                continue;
            }
            if let Err(error) = exercise(&mut context, operation, &owned).await {
                context.failed(error);
            }
        }
    }
    if family.settings_values().is_none() && family != MenuFamily::Ethernet {
        cleanup(&mut context, &owned).await;
    }
    dependencies::cleanup(&mut context).await;
    let commands: Vec<_> = context.commands.into_values().collect();
    let statistics = FamilyStatistics {
        family,
        elapsed_ms: started.elapsed().as_secs_f64() * 1000.0,
        api_calls: context.calls,
        verified_commands: commands.iter().filter(|entry| super::verified(entry)).count(),
        failed_commands: context.failed_commands.len(),
    };
    info!(
        router_os_version = version,
        menu = family.menu(),
        api_calls = statistics.api_calls,
        failures = statistics.failed_commands,
        "completed checked menu contract"
    );
    FamilyResult {
        report: context.report,
        commands,
        statistics,
    }
}

/// Record command-specific absence instead of copying the parent print result.
/// The deliberately invalid property prevents an unexpectedly supported add
/// from creating a row; other outcomes remain unresolved or failed.
async fn probe_absent_menu(context: &mut Context<'_>, operations: &BTreeSet<String>) {
    for operation in operations {
        if operation == "print" {
            continue;
        }
        if let Err(error) = context
            .call(operation, &[("__audit_absent_property__", "invalid".into())])
            .await
        {
            context.failed(error);
        }
    }
}

/// Built-in resources belong exclusively to this fresh isolated guest.
async fn bind_or_populate(context: &mut Context<'_>, owned: &mut Vec<String>) -> Result<(), CommandFailure> {
    if matches!(context.family, MenuFamily::IpsecRsaKey | MenuFamily::LegacyIpsecRsaKey) {
        ipsec_keys::populate(context, owned).await
    } else if context.family == MenuFamily::ScriptEnvironment {
        environment::populate(context, owned).await
    } else if context.family == MenuFamily::Ethernet {
        resources::bind(context, owned).await
    } else {
        populate(context, owned).await
    }
}

/// Reject ownership collisions before adding anything, then validate both created rows.
async fn populate(context: &mut Context<'_>, owned: &mut Vec<String>) -> Result<(), CommandFailure> {
    let before = context.read().await?;
    // A third owned row supplies an explicit restoration destination where append is ignored.
    let count = if matches!(context.family, MenuFamily::RoutingRule | MenuFamily::BridgePort) {
        3
    } else {
        2
    };
    for index in 0..count {
        let attributes = context.attributes(index);
        let marker = attributes
            .iter()
            .find(|(key, _)| *key == context.selector())
            .map(|(_, value)| value);
        if before.iter().any(|row| row.get(context.selector()) == marker) {
            return Err(context.mismatch("add", "fixture ownership marker already exists"));
        }
    }
    // Parent fixtures can nest several typed API operations; keep that future off the worker stack.
    Box::pin(dependencies::prepare(context)).await?;
    let before_ids: BTreeSet<_> = before.iter().filter_map(|row| row.get(".id")).collect();
    for index in 0..count {
        let attributes = context.attributes(index);
        let raw = context.call("add", &attributes).await?;
        let Some(id) = raw.completion.get("ret").filter(|id| id.parse::<RouterOsId>().is_ok()) else {
            return Err(context.mismatch("add", "add did not return a valid owned row ID"));
        };
        if before_ids.contains(id) || owned.contains(id) {
            return Err(context.mismatch("add", "add returned an existing row ID"));
        }
        owned.push(id.clone());
        let rows = context.read().await?;
        if !matches_fields(context.family, &rows, id, &attributes) {
            let fields = attributes
                .iter()
                .filter(|(field, expected)| !matches_fields(context.family, &rows, id, &[(*field, expected.clone())]))
                .map(|(field, _)| *field)
                .collect::<Vec<_>>()
                .join(", ");
            return Err(context.mismatch("add", &format!("created row does not match fixture fields: {fields}")));
        }
        if context.family == MenuFamily::DhcpClient {
            let reply = context
                .call("get", &[("number", id.clone()), ("value-name", "dhcp-options".into())])
                .await?;
            if !reply.rows.is_empty() || !reply.completion.is_empty() {
                return Err(context.mismatch("add", "owned DHCP option list does not have its captured empty reply"));
            }
        }
        if context.family == MenuFamily::User {
            let name = attributes
                .iter()
                .find(|(field, _)| *field == "name")
                .map(|(_, value)| value);
            let password = attributes
                .iter()
                .find(|(field, _)| *field == "password")
                .map(|(_, value)| value);
            match (name, password) {
                (Some(name), Some(password)) => accounts::password(context, id, name, password).await?,
                _ => return Err(context.mismatch("add", "owned account credentials are absent")),
            }
        }
        context.mutation(
            "add",
            if context.family == MenuFamily::User { 3 } else { 2 },
            attributes.iter().map(|(field, _)| *field),
        );
    }
    Ok(())
}

/// Remove only IDs returned by this family's successful add calls, then prove absence.
async fn cleanup(context: &mut Context<'_>, owned: &[String]) {
    if owned.is_empty() {
        return;
    }
    let mut removed = Vec::new();
    for id in owned {
        match context.call("remove", &[("numbers", id.clone())]).await {
            Ok(_) => removed.push(id),
            Err(error) => context.failed(error),
        }
    }
    match context.read().await {
        Ok(rows) if owned.iter().all(|id| find(&rows, id).is_none()) => {
            context.mutation("remove", removed.len(), ["numbers"]);
        }
        Ok(_) => {
            let error = context.mismatch("remove", "owned rows survived cleanup");
            context.failed(error);
        }
        Err(error) => context.failed(error),
    }
}

/// Exact ID selection avoids matching a different row with a similar marker.
fn find<'a>(rows: &'a [Row], id: &str) -> Option<&'a Row> {
    rows.iter().find(|row| row.get(".id").is_some_and(|value| value == id))
}

/// Canonical boolean wire spellings differ between setters and printed rows.
fn matches_fields(family: MenuFamily, rows: &[Row], id: &str, fields: &[(&str, String)]) -> bool {
    find(rows, id).is_some_and(|row| {
        fields.iter().all(|(key, expected)| {
            // Account passwords are never printed; populate separately proves their exact credentials by login.
            if family == MenuFamily::User && *key == "password" {
                return true;
            }
            // An empty configured DHCP option list is omitted from native print replies;
            // populate independently verifies the empty completion before crediting add.
            if family == MenuFamily::DhcpClient && *key == "dhcp-options" && expected.is_empty() {
                return row.get(*key).is_none_or(String::is_empty);
            }
            row.get(*key)
                .is_some_and(|actual| family_wire_matches(family, key, actual, expected))
        })
    })
}

/// Older SSTP print columns include the implicit TLS port, while newer columns omit it.
fn family_wire_matches(family: MenuFamily, field: &str, actual: &str, expected: &str) -> bool {
    if matches!(
        (family, field),
        (MenuFamily::WifiNetworkClearing, "beacon-interval")
            | (MenuFamily::BfdConfigurationOrdering, "min-rx")
            | (MenuFamily::WifiAccessListClearing, "allow-signal-out-of-range")
    ) {
        return actual
            .parse::<RouterOsDuration>()
            .ok()
            .zip(expected.parse::<RouterOsDuration>().ok())
            .is_some_and(|(actual, expected)| actual.as_duration() == expected.as_duration());
    }
    if family == MenuFamily::IpsecPolicyOrdering && field == "template" {
        return actual == expected || matches!((actual, expected), ("true", "yes") | ("false", "no"));
    }
    if matches!(
        (family, field),
        (MenuFamily::IpsecPskKey, "key") | (MenuFamily::KeymatProvider, "hkdf-secret")
    ) {
        return actual.len() == expected.len()
            && actual.bytes().all(|byte| byte.is_ascii_hexdigit())
            && expected.bytes().all(|byte| byte.is_ascii_hexdigit())
            && actual.eq_ignore_ascii_case(expected);
    }
    if wire_matches(field, actual, expected) || policy_wire::boolean_matches(family, field, actual, expected) {
        return true;
    }
    if family == MenuFamily::UserGroup && field == "policy" {
        return policy_wire::group_matches(actual, expected);
    }
    if family == MenuFamily::TrafficPacketTemplate && field == "header-stack" {
        return actual.split([';', ',']).eq(expected.split([';', ',']));
    }
    if family == MenuFamily::Script && field == "policy" {
        return actual.split([';', ',']).eq(expected.split([';', ',']));
    }
    if (family == MenuFamily::Scheduler && field == "interval")
        || (family == MenuFamily::WireGuardPeer && field == "persistent-keepalive")
        || (family == MenuFamily::Radius && matches!(field, "timeout" | "radsec-timeout"))
    {
        return actual
            .parse::<RouterOsDuration>()
            .ok()
            .zip(expected.parse::<RouterOsDuration>().ok())
            .is_some_and(|(actual, expected)| actual.as_duration() == expected.as_duration());
    }
    if family == MenuFamily::Ipv6Address && field == "advertise" {
        return matches!((actual, expected), ("true", "yes") | ("false", "no"));
    }
    if family == MenuFamily::OspfInterfaceTemplate && field == "passive" {
        return matches!(
            (actual, expected),
            ("" | "true" | "yes", "" | "true" | "yes") | ("false" | "no", "false" | "no")
        );
    }
    if family == MenuFamily::OspfRange && field == "advertise" {
        return matches!((actual, expected), ("true", "yes") | ("false", "no"));
    }
    if matches!(
        family,
        MenuFamily::MplsAcceptFilter
            | MenuFamily::MplsAdvertiseFilter
            | MenuFamily::MplsTePath
            | MenuFamily::LegacyTePath
    ) && matches!(field, "accept" | "advertise" | "use-cspf")
    {
        return matches!((actual, expected), ("true", "yes") | ("false", "no"));
    }
    // These two getters format numeric colon-separated RDs as a duration,
    // while print and /routing/bgp/vpn/get return the actual RD spelling.
    // Preserve the endpoint/property boundary; ordinary strings must not coerce.
    if matches!(family, MenuFamily::BgpVpls | MenuFamily::BgpEvpn) && field == "rd" {
        return expected
            .parse::<BgpRouteDistinguisher>()
            .ok()
            .and_then(|_| expected.split_once(':'))
            .and_then(|(administrator, assigned)| administrator.parse::<u32>().ok().zip(assigned.parse::<u32>().ok()))
            .zip(actual.parse::<RouterOsDuration>().ok())
            .is_some_and(|((administrator, assigned), actual)| {
                actual.as_duration() == Duration::from_secs(u64::from(administrator) * 3600 + u64::from(assigned) * 60)
            });
    }
    family == MenuFamily::SstpClient
        && field == "connect-to"
        && actual
            .parse::<SocketAddr>()
            .ok()
            .zip(expected.parse::<IpAddr>().ok())
            .is_some_and(|(actual, expected)| actual.ip() == expected && actual.port() == 443)
}

/// Normalize only known domains; arbitrary strings cannot pass through coercion.
fn wire_matches(field: &str, actual: &str, expected: &str) -> bool {
    if actual == expected {
        return true;
    }
    if matches!(
        field,
        "disabled"
            | "send-targeted"
            | "forbid"
            | "auto-mac"
            | "dhcp-snooping"
            | "vlan-filtering"
            | "add-default-route"
            | "rrm"
            | "client-isolation"
            | "allow-dual-stack-queue"
            | "use-peer-dns"
            | "use-peer-ntp"
    ) {
        return matches!((actual, expected), ("true", "yes") | ("false", "no"));
    }
    if matches!(
        field,
        "auth-timeout"
            | "valid-lifetime"
            | "preferred-lifetime"
            | "reauth-timeout"
            | "reauth-period"
            | "hello-interval"
            | "hold-time"
            | "poll-interval"
    ) {
        return actual
            .parse::<RouterOsDuration>()
            .ok()
            .zip(expected.parse::<RouterOsDuration>().ok())
            .is_some_and(|(actual, expected)| actual.as_duration() == expected.as_duration());
    }
    if field == "ranges" {
        return actual
            .parse::<Ipv4PoolRanges>()
            .ok()
            .zip(expected.parse::<Ipv4PoolRanges>().ok())
            .is_some_and(|(actual, expected)| actual.same_intervals(&expected));
    }
    if matches!(field, "admin-mac" | "mac-address" | "radio-mac" | "forced-mac-address") {
        return actual
            .parse::<MacAddress>()
            .ok()
            .zip(expected.parse::<MacAddress>().ok())
            .is_some_and(|(actual, expected)| actual == expected);
    }
    if matches!(field, "address" | "dst-address" | "src-address" | "prefix") {
        return address_value(actual)
            .zip(address_value(expected))
            .is_some_and(|(actual, expected)| actual == expected);
    }
    false
}

/// `RouterOS` may render a single IPv6 address with its explicit host prefix.
fn address_value(value: &str) -> Option<(IpAddr, u8)> {
    if let Ok(address) = value.parse::<IpAddr>() {
        Some((address, if address.is_ipv4() { 32 } else { 128 }))
    } else {
        value
            .parse::<IpPrefix>()
            .ok()
            .map(|prefix| (prefix.address(), prefix.prefix_length()))
    }
}

/// Both IDs must exist and their relative order must genuinely differ after move.
#[cfg(test)]
fn precedes(rows: &[Row], first: &str, second: &str) -> bool {
    rows.iter()
        .position(|row| row.get(".id").is_some_and(|id| id == first))
        .zip(
            rows.iter()
                .position(|row| row.get(".id").is_some_and(|id| id == second)),
        )
        .is_some_and(|(first, second)| first < second)
}

#[cfg(test)]
mod tests {
    use mikrotik_types::api::interface::BondingInterface;
    use mikrotik_types::deserialize;
    use serde_json::Value;
    use serde_json::from_str;

    use super::*;

    #[test]
    fn keymat_secret_requires_identical_hex_bytes_and_scope() {
        assert!(family_wire_matches(
            MenuFamily::KeymatProvider,
            "hkdf-secret",
            "A5B0",
            "a5b0"
        ));
        assert!(!family_wire_matches(
            MenuFamily::KeymatProvider,
            "hkdf-secret",
            "A5B1",
            "a5b0"
        ));
        assert!(!family_wire_matches(
            MenuFamily::KeymatProvider,
            "hkdf-secret",
            "A5:B0",
            "a5b0"
        ));
        assert!(!family_wire_matches(MenuFamily::Script, "hkdf-secret", "A5B0", "a5b0"));
    }

    #[test]
    fn native_empty_dhcp_option_lists_have_no_scalar_even_with_as_string() {
        let captures: Vec<Value> = from_str(include_str!(
            "../../../../tests/fixtures/chr-dhcp-empty-options-scalars.json"
        ))
        .unwrap();
        assert_eq!(captures.len(), 2);
        assert!(captures[0]["as_string"].is_null());
        assert_eq!(captures[1]["as_string"], "yes");
        for capture in captures {
            assert_eq!(capture["command"], "/ip/dhcp-client/get");
            assert_eq!(capture["property"], "dhcp-options");
            assert!(capture["printed"].is_null());
            assert!(capture["rows"].as_array().unwrap().is_empty());
            assert!(capture["completion"].as_object().unwrap().is_empty());
            assert!(capture["completion"].get("ret").is_none());
        }
    }

    #[test]
    fn captured_bonding_forced_macs_compare_their_typed_addresses() {
        let captures: Value = from_str(include_str!(
            "../../../../tests/fixtures/chr-bonding-forced-mac-rows.json"
        ))
        .unwrap();
        assert_eq!(captures.as_array().unwrap().len(), 2);
        for capture in captures.as_array().unwrap() {
            let row: Row = serde_json::from_value(capture["row"].clone()).unwrap();
            let bond = deserialize::<BondingInterface>(&row).unwrap();
            assert_eq!(bond.forced_mac_address, bond.mac_address);
            let actual = row["forced-mac-address"].as_str();
            assert!(wire_matches("forced-mac-address", actual, "02:00:00:00:fd:91"));
            assert!(!wire_matches("forced-mac-address", actual, "02:00:00:00:fd:92"));
            assert!(!wire_matches("forced-mac-address", actual, "invalid"));
            assert!(!wire_matches("comment", actual, "02:00:00:00:fd:91"));
        }
    }

    #[test]
    fn captured_script_policy_separators_do_not_coerce_other_fields_or_menus() {
        let captures: Value = from_str(include_str!(
            "../../../../tests/fixtures/chr-script-policy-scalars.json"
        ))
        .unwrap();
        for capture in captures.as_array().unwrap() {
            let printed = capture["printed"].as_str().unwrap();
            let scalar = capture["scalar"].as_str().unwrap();
            assert_ne!(printed, scalar);
            assert!(family_wire_matches(MenuFamily::Script, "policy", scalar, printed));
            assert!(!family_wire_matches(MenuFamily::Script, "source", scalar, printed));
            assert!(!family_wire_matches(MenuFamily::Scheduler, "policy", scalar, printed));
            assert!(!family_wire_matches(
                MenuFamily::Script,
                "policy",
                "read;write",
                printed
            ));
        }
    }

    #[test]
    fn captured_scheduler_intervals_compare_as_durations_only_in_their_own_domain() {
        let captures: Value = from_str(include_str!(
            "../../../../tests/fixtures/chr-scheduler-interval-scalars.json"
        ))
        .unwrap();
        for calls in captures.as_array().unwrap().as_chunks::<2>().0 {
            let printed = calls[0]["rows"][0]["interval"].as_str().unwrap();
            let scalar = calls[1]["completion"]["ret"].as_str().unwrap();
            assert_ne!(printed, scalar);
            assert!(family_wire_matches(MenuFamily::Scheduler, "interval", scalar, printed));
            assert!(!family_wire_matches(MenuFamily::Scheduler, "name", scalar, printed));
            assert!(!family_wire_matches(MenuFamily::Scheduler, "interval", "31m", printed));
            assert!(!family_wire_matches(MenuFamily::Bridge, "interval", scalar, printed));
        }
    }

    #[test]
    fn mpls_policy_boolean_rendering_does_not_coerce_other_menus() {
        assert!(family_wire_matches(
            MenuFamily::MplsAdvertiseFilter,
            "advertise",
            "true",
            "yes"
        ));
        assert!(family_wire_matches(
            MenuFamily::MplsAcceptFilter,
            "accept",
            "false",
            "no"
        ));
        assert!(family_wire_matches(MenuFamily::MplsTePath, "use-cspf", "false", "no"));
        assert!(!family_wire_matches(MenuFamily::Ethernet, "advertise", "true", "yes"));
        assert!(!family_wire_matches(
            MenuFamily::MplsAdvertiseFilter,
            "comment",
            "true",
            "yes"
        ));
    }

    #[test]
    fn actual_scalar_duration_formats_are_normalized_only_for_typed_domains() {
        assert!(wire_matches("auth-timeout", "00:01:00", "1m"));
        assert!(!wire_matches("comment", "00:01:00", "1m"));
        assert!(!wire_matches("auth-timeout", "00:01:01", "1m"));
        assert!(family_wire_matches(
            MenuFamily::BgpVpls,
            "rd",
            "384w00:02:00",
            "64512:2"
        ));
        assert!(family_wire_matches(
            MenuFamily::BgpEvpn,
            "rd",
            "384w00:03:00",
            "64512:3"
        ));
        assert!(!family_wire_matches(
            MenuFamily::BgpVpn,
            "rd",
            "384w00:03:00",
            "64512:3"
        ));
        assert!(!family_wire_matches(
            MenuFamily::BgpEvpn,
            "rd",
            "384w00:03:00",
            "64512:2"
        ));
        assert!(!family_wire_matches(
            MenuFamily::BgpEvpn,
            "comment",
            "384w00:03:00",
            "64512:3"
        ));
        assert!(!family_wire_matches(MenuFamily::BgpEvpn, "rd", "1m", "invalid:1"));
    }

    #[test]
    fn sstp_default_port_printing_is_scoped_to_its_actual_address_domain() {
        assert!(family_wire_matches(
            MenuFamily::SstpClient,
            "connect-to",
            "192.0.2.200:443",
            "192.0.2.200"
        ));
        assert!(!family_wire_matches(
            MenuFamily::SstpClient,
            "connect-to",
            "192.0.2.200:444",
            "192.0.2.200"
        ));
        assert!(!family_wire_matches(
            MenuFamily::SstpClient,
            "connect-to",
            "192.0.2.201:443",
            "192.0.2.200"
        ));
        assert!(!family_wire_matches(
            MenuFamily::OvpnClient,
            "connect-to",
            "192.0.2.200:443",
            "192.0.2.200"
        ));
        assert!(!family_wire_matches(
            MenuFamily::SstpClient,
            "comment",
            "192.0.2.200:443",
            "192.0.2.200"
        ));
    }
    #[test]
    fn postconditions_require_owned_ids_changed_values_and_real_order() {
        let rows = vec![
            Row::from([(".id".into(), "*1".into()), ("disabled".into(), "true".into())]),
            Row::from([(".id".into(), "*2".into()), ("disabled".into(), "false".into())]),
        ];
        assert!(matches_fields(
            MenuFamily::Bridge,
            &rows,
            "*1",
            &[("disabled", "yes".into())]
        ));
        assert!(!matches_fields(
            MenuFamily::Bridge,
            &rows,
            "*1",
            &[("disabled", "no".into())]
        ));
        assert!(!matches_fields(
            MenuFamily::Bridge,
            &rows,
            "*3",
            &[("disabled", "yes".into())]
        ));
        assert!(precedes(&rows, "*1", "*2"));
        assert!(!precedes(&rows, "*2", "*1"));
        assert!(!precedes(&rows, "*1", "*3"));
    }
    #[test]
    fn wire_normalization_is_limited_to_the_declared_domain() {
        assert!(wire_matches("ranges", "192.0.2.20/31", "192.0.2.20-192.0.2.21"));
        assert!(!wire_matches("ranges", "192.0.2.20/32", "192.0.2.20-192.0.2.21"));
        assert!(!wire_matches("comment", "true", "yes"));
        assert!(wire_matches("forbid", "true", "yes"));
        assert!(wire_matches("forbid", "false", "no"));
        assert!(!wire_matches("forbid", "false", "yes"));
        assert!(wire_matches("admin-mac", "02:52:00:FF:00:01", "02:52:00:ff:00:01"));
        assert!(!wire_matches("comment", "02:52:00:FF:00:01", "02:52:00:ff:00:01"));
        assert!(!wire_matches("name", "192.0.2.20/31", "192.0.2.20-192.0.2.21"));
    }

    #[test]
    fn host_prefix_readback_preserves_address_and_prefix_length() {
        assert!(wire_matches("src-address", "192.0.2.70", "192.0.2.70/32"));
        assert!(!wire_matches("src-address", "192.0.2.70", "192.0.2.70/24"));
        assert!(wire_matches("address", "2001:db8::30/128", "2001:db8::30"));
        assert!(wire_matches("address", "2001:0db8::30", "2001:db8::30"));
        assert!(!wire_matches("address", "2001:db8::30/64", "2001:db8::30"));
        assert!(!wire_matches("address", "2001:db8::31/128", "2001:db8::30"));
        assert!(!wire_matches("address", "audit.invalid", "2001:db8::30"));
        assert!(!wire_matches("name", "2001:db8::30/128", "2001:db8::30"));
    }
    #[test]
    fn ipv6_prefix_comparison_preserves_network_length_and_address() {
        assert!(wire_matches("prefix", "2001:db8:54::/64", "2001:db8:54:0::/64"));
        assert!(!wire_matches("prefix", "2001:db8:54::/63", "2001:db8:54::/64"));
        assert!(!wire_matches("prefix", "2001:db8:55::/64", "2001:db8:54::/64"));
        assert!(!wire_matches("prefix", "invalid", "2001:db8:54::/64"));
    }
}

#[cfg(test)]
mod contract_tests;
