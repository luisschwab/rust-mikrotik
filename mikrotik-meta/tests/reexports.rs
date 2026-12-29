// SPDX-License-Identifier: MIT OR Apache-2.0

//! Compile checks for the feature-gated workspace crate re-exports.

#[cfg(any(
    feature = "client",
    feature = "common",
    feature = "crawler",
    feature = "graphviz",
    feature = "proto2",
    feature = "qemu-runner",
    feature = "types"
))]
use core::any::type_name;
#[cfg(feature = "common-log")]
use core::any::type_name_of_val;

#[cfg(feature = "client")]
#[test]
fn reexports_client() {
    let _ = type_name::<mikrotik_meta::client::Client>();
    let _ = type_name::<mikrotik_meta::client::ClientBuilder>();
    let _ = type_name::<mikrotik_meta::client::TlsPolicy>();
}

#[cfg(feature = "common")]
#[test]
fn reexports_common() {
    let _ = type_name::<mikrotik_meta::common::row::Row>();
}

#[cfg(feature = "crawler")]
#[test]
fn reexports_crawler() {
    let _ = type_name::<mikrotik_meta::crawler::Crawler>();
    let _ = type_name::<mikrotik_meta::crawler::ServiceError>();
}

#[cfg(feature = "graphviz")]
#[test]
fn reexports_graphviz() {
    let _ = type_name::<mikrotik_meta::graphviz::options::DotExportOptions>();
    let _ = type_name::<mikrotik_meta::graphviz::Layout>();
}

#[cfg(feature = "proto2")]
#[test]
fn reexports_proto2() {
    let _ = type_name::<mikrotik_meta::proto2::Connection>();
}

#[cfg(feature = "proto2-std")]
#[test]
fn forwards_proto2_std() {
    let _: std::collections::HashMap<u8, u8> = mikrotik_meta::proto2::HashMap::new();
}

#[cfg(feature = "qemu-runner")]
#[test]
fn reexports_qemu_runner() {
    let _ = type_name::<mikrotik_meta::qemu_runner::MikrotikD>();
    let _ = type_name::<mikrotik_meta::qemu_runner::ScenarioConfig>();
    let _ = type_name::<mikrotik_meta::qemu_runner::MikrotikDConfig>();
    let _ = type_name::<mikrotik_meta::qemu_runner::audit::BinaryFileAudit>();
}

#[cfg(feature = "types")]
#[test]
fn reexports_types() {
    let _ = type_name::<mikrotik_meta::types::RouterOsId>();
    let _ = type_name::<mikrotik_meta::types::target::DeviceTarget>();
}

#[cfg(feature = "common-log")]
#[test]
fn forwards_common_log() {
    let _ = type_name_of_val(&mikrotik_meta::common::logging::init_tracing);
}
