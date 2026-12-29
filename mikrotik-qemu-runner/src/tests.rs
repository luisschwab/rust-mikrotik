// SPDX-License-Identifier: MIT OR Apache-2.0

use core::num::NonZeroUsize;
use core::time::Duration;
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::process::id;
use std::sync::Arc;
use std::sync::Condvar;
use std::sync::Mutex;
use std::sync::mpsc;
use std::thread;

use mikrotik_client::RawCallResult;
use mikrotik_common::row::Row;
use xshell::Shell;

use super::bootstrap::bootstrap;
use super::bootstrap::response_rows;
use super::bootstrap::wait_for_link_interfaces;
use super::cache::run_bounded_chr_tasks;
use super::launch::allocate_host_ports;
use super::paths::prepare_state_dirs;
use super::paths::run_dir;
use super::paths::socket_dir;
use super::report::csv_field;
use super::report::write_scenario_report;
use super::validation::validate_link_endpoint;
use super::validation::validate_router;
use super::validation::validate_scenario;
use super::*;
use crate::catalog::ChrArch as RuntimeArch;
use crate::chr::IMAGES_DIR;
use crate::qemu::RuntimeTarget;
use crate::test_router::Exchange;
use crate::test_router::Router;

#[test]
fn bootstrap_assertions_receive_scalar_completion_data() {
    let result = RawCallResult {
        rows: vec![Row::from([("name".to_owned(), "router".to_owned())])],
        completion: Row::from([("ret".to_owned(), "router".to_owned())]),
    };
    let rows = response_rows(result);
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[1].get("ret").map(String::as_str), Some("router"));
    assert!(
        response_rows(RawCallResult {
            rows: Vec::new(),
            completion: Row::new(),
        })
        .is_empty()
    );
}

#[test]
fn bounded_chr_tasks_refill_each_available_slot_immediately() {
    let (started_sender, started_receiver) = mpsc::channel();
    let gate = Arc::new((Mutex::new(BTreeSet::new()), Condvar::new()));
    let worker_gate = Arc::clone(&gate);
    let scheduler = thread::spawn(move || {
        run_bounded_chr_tasks(
            0..=MAX_PARALLEL_CHR_DOWNLOADS,
            move |task| {
                started_sender.send(task).unwrap();
                let (released, wake) = &*worker_gate;
                let released = released.lock().unwrap();
                let _released = wake.wait_while(released, |released| !released.contains(&task)).unwrap();
                Ok(())
            },
            |should_wait| {
                if should_wait {
                    thread::sleep(Duration::from_millis(1));
                }
                Ok(())
            },
        )
    });

    let first = (0..MAX_PARALLEL_CHR_DOWNLOADS)
        .map(|_| started_receiver.recv_timeout(Duration::from_secs(1)).unwrap())
        .collect::<BTreeSet<_>>();
    let (released, wake) = &*gate;
    released.lock().unwrap().insert(0);
    wake.notify_all();
    let replacement = started_receiver.recv_timeout(Duration::from_secs(1)).unwrap();

    released.lock().unwrap().extend(0..=MAX_PARALLEL_CHR_DOWNLOADS);
    wake.notify_all();
    scheduler.join().unwrap().unwrap();

    assert_eq!(first, (0..MAX_PARALLEL_CHR_DOWNLOADS).collect());
    assert_eq!(replacement, MAX_PARALLEL_CHR_DOWNLOADS);
}

#[test]
fn api_port_allocation_produces_unique_localhost_sockets() {
    let config = ScenarioConfig::new("ports")
        .with_device(&MikrotikDConfig::new("R01"))
        .with_device(&MikrotikDConfig::new("R02"));

    let mut allocations = allocate_host_ports(&config, "API").unwrap();
    let r01 = allocations.ports.get("R01").unwrap().port;
    let r02 = allocations.ports.get("R02").unwrap().port;

    assert_ne!(r01, r02);
    assert_ne!(r01, 0);
    assert_ne!(r02, 0);
    assert_eq!(allocations.release("R01").unwrap(), r01);
    assert!(allocations.ports.get("R01").unwrap().reservation.is_none());
    assert!(allocations.release("missing").is_err());
}

#[test]
fn config_validation_catches_bad_link_endpoints() {
    let config = ScenarioConfig::new("bad")
        .with_device(&MikrotikDConfig::new("R01"))
        .with_ethernet_link(EthernetLink {
            a: scenario::EthernetEndpoint {
                router: "R01".to_owned(),
                interface: EthernetInterface::new(2).unwrap(),
            },
            b: scenario::EthernetEndpoint {
                router: "missing".to_owned(),
                interface: EthernetInterface::new(2).unwrap(),
            },
        });

    assert!(matches!(validate_scenario(&config), Err(Error::Config(_))));
}

#[test]
fn mikrotikd_config_defaults_match_runner_defaults() {
    let config = MikrotikDConfig::new("R01");

    assert_eq!(config.name, "R01");
    assert_eq!(config.version, DEFAULT_ROUTEROS_VERSION);
    assert_eq!(config.memory_mib, DEFAULT_MEMORY_MIB);
    assert_eq!(config.cpus, DEFAULT_CPUS);
    assert!(config.allow_software_emulation);
    assert!(config.bootstrap.is_empty());
}

#[test]
fn routeros_version_catalog_matches_runner_catalog_order() {
    let versions = ROUTEROS_VERSIONS
        .iter()
        .map(|version| version.as_str())
        .collect::<Vec<_>>();

    assert_eq!(
        versions,
        [
            "7.25.3", "7.25.2", "7.25.1", "7.25", "7.24.8", "7.24.7", "7.24.6", "7.24.5", "7.24.2", "7.24.1", "7.24",
            "7.23.8", "7.23.7", "7.23.5", "7.23.4", "7.23.3", "7.23.2", "7.23.1", "7.23", "7.22.3", "7.22.2", "7.22.1",
            "7.21.5", "7.21.4", "7.20.8", "7.20.7", "6.49.24", "6.49.23", "6.49.22", "6.49.21", "6.49.20", "6.49.19",
            "6.49.18", "6.49.17", "6.49.16", "6.49.15", "6.49.13", "6.49.10",
        ]
    );
}

#[test]
fn target_for_port_uses_default_chr_credentials() {
    let target = MikrotikD::target_for_port(18_728);

    assert_eq!(target.address.to_string(), "127.0.0.1:18728");
    assert_eq!(target.credentials.username, DEFAULT_USERNAME);
    assert_eq!(target.credentials.password.as_deref(), Some(DEFAULT_PASSWORD));
}

#[test]
fn bootstrap_command_debug_redacts_sensitive_attributes() {
    let command = RouterCommand::new("/user/add")
        .with_attribute("name", "observer")
        .with_attribute("password", "highly-secret");

    let debug = format!("{command:?}");
    assert!(debug.contains("observer"));
    assert!(debug.contains("<redacted>"));
    assert!(!debug.contains("highly-secret"));
}

#[test]
fn scenario_validation_rejects_invalid_names_empty_devices_and_duplicate_routers() {
    assert!(validate_scenario(&ScenarioConfig::new("empty")).is_err());

    for name in ["", ".", "..", "bad name", "bad/name"] {
        let config = ScenarioConfig::new(name).with_device(&MikrotikDConfig::new("R01"));
        assert!(validate_scenario(&config).is_err());
    }

    let duplicate = ScenarioConfig::new("duplicate")
        .with_device(&MikrotikDConfig::new("R01"))
        .with_device(&MikrotikDConfig::new("R01"));
    assert!(validate_scenario(&duplicate).is_err());
}

#[test]
fn v6_traffic_generation_activation_is_rejected_before_startup() {
    let config = MikrotikDConfig::new("owned")
        .with_version(RouterOsVersion::V6_49_22)
        .with_traffic_generation(TrafficGenerationActivation::Enable);
    assert!(
        validate_router(&config)
            .unwrap_err()
            .to_string()
            .contains("device mode on RouterOS v6")
    );
}

#[test]
fn isolated_virtual_ports_are_bounded_and_cannot_overlap_link_nics() {
    let router = MikrotikDConfig::new("owned").with_isolated_ethernet_ports(1);
    assert!(validate_router(&router).is_ok());
    assert!(
        validate_router(
            &router
                .clone()
                .with_isolated_ethernet_ports(MAX_ISOLATED_ETHERNET_PORTS + 1)
        )
        .is_err()
    );
    let isolated = ScenarioConfig::new("isolated").with_device(&router);
    assert!(validate_scenario(&isolated).is_ok());
    let peer = MikrotikDConfig::new("peer");
    let interface = EthernetInterface::new(2).unwrap();
    let other = MikrotikDConfig::new("other");
    let separate = isolated
        .clone()
        .with_device(&peer)
        .with_device(&other)
        .with_ethernet_link(EthernetLink::new(&other, interface, &peer, interface));
    validate_scenario(&separate).unwrap();
    let mixed = isolated
        .with_device(&peer)
        .with_ethernet_link(EthernetLink::new(&router, interface, &peer, interface));
    assert!(validate_scenario(&mixed).is_err());
}

#[test]
fn version_stress_profiles_have_ether2_on_every_router() {
    let scenario = ScenarioConfig::parse(include_str!("../scenarios/version-stress-test.toml")).unwrap();
    validate_scenario(&scenario).unwrap();
    for router in &scenario.devices {
        let linked = scenario
            .links
            .iter()
            .flat_map(|link| [&link.a, &link.b])
            .any(|endpoint| endpoint.router == router.name && endpoint.interface.index() == 2);
        assert!(
            linked || router.isolated_ethernet_ports() > 0,
            "{} has no ether2",
            router.name
        );
    }
}

#[test]
fn router_validation_rejects_invalid_resources_and_bootstrap_commands() {
    let invalid_name = MikrotikDConfig::new("bad name");
    assert!(validate_router(&invalid_name).is_err());
    assert!(validate_router(&MikrotikDConfig::new("R01").with_memory_mib(0)).is_err());
    assert!(validate_router(&MikrotikDConfig::new("R01").with_cpus(0)).is_err());
    assert!(validate_router(&MikrotikDConfig::new("R01").with_bootstrap(RouterCommand::new("   "))).is_err());
    assert!(validate_router(&MikrotikDConfig::new("R01_valid.name")).is_ok());
}

#[test]
fn owned_disks_are_bounded_before_guest_startup() {
    let size = OwnedDiskSize::new(MIN_OWNED_DISK_SIZE_MIB).unwrap();
    assert!(validate_router(&MikrotikDConfig::new("owned").with_owned_disks(vec![size; MAX_OWNED_DISKS])).is_ok());
    assert!(validate_router(&MikrotikDConfig::new("owned").with_owned_disks(vec![size; MAX_OWNED_DISKS + 1])).is_err());
}

#[test]
fn scenario_validation_rejects_unknown_self_and_empty_link_endpoints() {
    let r01 = MikrotikDConfig::new("R01");
    let r02 = MikrotikDConfig::new("R02");
    let interface = EthernetInterface::new(2).unwrap();

    let unknown_a = ScenarioConfig::new("unknown-a")
        .with_device(&r02)
        .with_ethernet_link(EthernetLink::new(&r01, interface, &r02, interface));
    assert!(validate_scenario(&unknown_a).is_err());

    let self_link = ScenarioConfig::new("self-link")
        .with_device(&r01)
        .with_ethernet_link(EthernetLink::new(&r01, interface, &r01, interface));
    assert!(validate_scenario(&self_link).is_err());

    let empty_endpoint = scenario::EthernetEndpoint {
        router: "   ".to_owned(),
        interface,
    };
    assert!(validate_link_endpoint(&empty_endpoint).is_err());
}

#[tokio::test]
async fn parallel_bootstrap_keeps_command_order_and_evidence_local_to_each_router() {
    let first = Router::start(vec![
        Exchange::reply("/system/identity/set", &[]),
        Exchange::reply("/disk/print", &[&["!re", "=.id=*1", "=free=1234"]]),
    ])
    .await;
    let second = Router::start(vec![
        Exchange::reply("/disk/print", &[&["!re", "=.id=*2", "=mounted=true"]]),
        Exchange::reply("/system/identity/set", &[]),
    ])
    .await;
    let clients = BTreeMap::from([
        ("first".into(), first.client().await),
        ("second".into(), second.client().await),
    ]);
    let routers = [
        MikrotikDConfig::new("first")
            .with_bootstrap(RouterCommand::new("/system/identity/set").with_attribute("name", "first"))
            .with_bootstrap(RouterCommand::new("/disk/print")),
        MikrotikDConfig::new("second")
            .with_bootstrap(RouterCommand::new("/disk/print"))
            .with_bootstrap(RouterCommand::new("/system/identity/set").with_attribute("name", "second")),
    ];
    let audits = bootstrap(&routers, &clients, NonZeroUsize::new(2).unwrap())
        .await
        .unwrap();
    assert_eq!(first.requests().await[0][1], "=name=first");
    assert_eq!(second.requests().await[1][1], "=name=second");
    assert!(audits["first"][0].observed_fields().contains("free"));
    assert!(audits["second"][0].observed_fields().contains("mounted"));
}

#[tokio::test]
async fn link_waiting_and_bootstrap_report_missing_clients_without_qemu() {
    assert!(wait_for_link_interfaces(&[], &BTreeMap::new()).await.is_ok());
    assert!(bootstrap(&[], &BTreeMap::new(), NonZeroUsize::MIN).await.is_ok());

    let r01 = MikrotikDConfig::new("R01");
    let r02 = MikrotikDConfig::new("R02");
    let interface = EthernetInterface::new(2).unwrap();
    let links = [EthernetLink::new(&r01, interface, &r02, interface)];
    assert!(matches!(
        wait_for_link_interfaces(&links, &BTreeMap::new()).await,
        Err(Error::Config(message)) if message.contains("R01")
    ));
    assert!(matches!(
        bootstrap(&[r01], &BTreeMap::new(), NonZeroUsize::MIN).await,
        Err(Error::Config(message)) if message.contains("R01")
    ));
}

#[test]
fn csv_fields_quote_only_values_that_need_escaping() {
    assert_eq!(csv_field("plain"), "plain");
    assert_eq!(csv_field("a,b"), "\"a,b\"");
    assert_eq!(csv_field("a\"b"), "\"a\"\"b\"");
    assert_eq!(csv_field("a\nb"), "\"a\nb\"");
    assert_eq!(csv_field("a\rb"), "\"a\rb\"");
}

#[test]
fn state_run_and_socket_directories_are_created_under_expected_roots() {
    let root = env::temp_dir().join(format!("mikrotik-qemu-state-test-{}", id()));
    if root.exists() {
        fs::remove_dir_all(&root).unwrap();
    }
    fs::create_dir(&root).unwrap();

    prepare_state_dirs(&root).unwrap();
    assert!(root.join(CACHE_DIR).is_dir());
    assert!(root.join(IMAGES_DIR).is_dir());
    assert!(root.join(RUNS_DIR).is_dir());

    let run = run_dir(&root, "scenario").unwrap();
    assert!(run.is_dir());
    let sockets = socket_dir().unwrap();
    assert!(sockets.is_dir());
    #[cfg(target_os = "macos")]
    assert!(sockets.join("link-999.sock").as_os_str().as_encoded_bytes().len() < 104);
    fs::write(sockets.join("stale"), b"stale").unwrap();
    let other_sockets = socket_dir().unwrap();
    assert_ne!(other_sockets, sockets);
    assert!(sockets.join("stale").exists());

    fs::remove_dir_all(&root).unwrap();
    fs::remove_dir_all(sockets).unwrap();
    fs::remove_dir_all(other_sockets).unwrap();
}

#[test]
fn concurrent_guests_get_distinct_socket_directories() {
    let sockets = (0..32)
        .map(|_| thread::spawn(socket_dir))
        .map(|worker| worker.join().unwrap().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(sockets.iter().collect::<BTreeSet<_>>().len(), sockets.len());
    assert!(sockets.iter().all(|path| path.is_dir()));
    for path in sockets {
        fs::remove_dir_all(path).unwrap();
    }
}

#[test]
fn scenario_report_records_prepared_runtime_targets() {
    let root = env::temp_dir().join(format!("mikrotik-qemu-report-test-{}", id()));
    if root.exists() {
        fs::remove_dir_all(&root).unwrap();
    }
    fs::create_dir_all(&root).unwrap();
    let shell = Shell::new().unwrap();
    let target = RuntimeTarget::detect(&shell, RuntimeArch::Aarch64, RouterOsVersion::V6_49_19, true).unwrap();
    let config = ScenarioConfig::new("report,scenario").with_device(&MikrotikDConfig::new("R01"));
    let prepared = [PreparedRouter {
        index: 0,
        config: config.devices[0].clone(),
        api_port: 18_728,
        http_port: 18_080,
        target,
        qemu_system: "qemu-system-x86_64".to_owned(),
        overlay: root.join("R01.qcow2"),
        owned_disks: Vec::new(),
    }];

    write_scenario_report(&root, &config, &prepared).unwrap();
    let report = fs::read_to_string(root.join(SCENARIO_REPORT_FILENAME)).unwrap();
    assert!(report.starts_with("scenario,routers,links,index"));
    assert!(report.contains(r#""report,scenario""#));
    assert!(report.contains(",1,0,0,R01,7.24.2,"));
    assert!(report.contains("Aarch64,X86_64,tcg,qemu-system-x86_64,18728,18080,0"));
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn state_directory_helpers_report_invalid_roots() {
    let root = env::temp_dir().join(format!("mikrotik-qemu-state-error-test-{}", id()));
    if root.exists() {
        fs::remove_dir_all(&root).unwrap();
    }
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join(CACHE_DIR), b"not a directory").unwrap();
    assert!(prepare_state_dirs(&root).is_err());
    fs::remove_dir_all(root).unwrap();
}
