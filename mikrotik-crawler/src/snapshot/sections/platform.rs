// SPDX-License-Identifier: MIT OR Apache-2.0

//! Platform and management-service snapshot collection.

use mikrotik_client::commands::PrintCommand;
use mikrotik_client::commands::ip::Ip;
use mikrotik_client::commands::service::Service;
use mikrotik_types::device::CapsManSnapshot;
use mikrotik_types::device::CertificateSnapshot;
use mikrotik_types::device::ConsoleSnapshot;
use mikrotik_types::device::DiskSnapshot;
use mikrotik_types::device::FileSnapshot;
use mikrotik_types::device::MplsSnapshot;
use mikrotik_types::device::PartitionsSnapshot;
use mikrotik_types::device::PppSnapshot;
use mikrotik_types::device::RadiusSnapshot;
use mikrotik_types::device::RouterOsSnapshot;
use mikrotik_types::device::SerialSnapshot;

use super::EndpointCollector;
use crate::SnapshotSource;

/// Populate platform sections directly, avoiding a second large snapshot value.
pub(super) async fn collect(collector: &EndpointCollector<'_, impl SnapshotSource>, snapshot: &mut RouterOsSnapshot) {
    Box::pin(collect_services(collector, snapshot)).await;
    Box::pin(collect_resources(collector, snapshot)).await;
}

/// Keep the async frame bounded as endpoint families grow.
async fn collect_services(collector: &EndpointCollector<'_, impl SnapshotSource>, snapshot: &mut RouterOsSnapshot) {
    snapshot.dude = collector.optional_many(command(Service::Dude)).await;
    snapshot.dude_devices = collector.optional_many(command(Service::DudeDevice)).await;
    snapshot.dude_services = collector.optional_many(command(Service::DudeService)).await;
    snapshot.dude_device_types = collector.optional_many(command(Service::DudeDeviceType)).await;
    snapshot.dude_notifications = collector.optional_many(command(Service::DudeNotification)).await;
    snapshot.dude_probes = collector.optional_many(command(Service::DudeProbe)).await;
    snapshot.dude_settings = collector.optional_many(command(Service::DudeSettings)).await;
    snapshot.ip.ip_services = collector.optional_many(PrintCommand::Ip(Ip::IpService)).await;
    snapshot.certificate = CertificateSnapshot {
        certificate_builtin_rows: collector
            .optional_many(PrintCommand::Service(Service::CertificateBuiltin))
            .await,
        certificates: collector.optional_many(command(Service::Certificate)).await,
        certificate_settings: collector.optional_many(command(Service::CertificateSettings)).await,
        revocation_lists: collector.optional_many(command(Service::CertificateCrl)).await,
        scep_servers: collector.optional_many(command(Service::CertificateScepServer)).await,
        scep_requests: collector.optional_many(command(Service::CertificateScepRequest)).await,
        scep_registration_agents: collector.optional_many(command(Service::CertificateScepRa)).await,
        scep_one_time_passwords: collector.optional_many(command(Service::CertificateScepOtp)).await,
    };
    snapshot.console = ConsoleSnapshot {
        console_settings: collector.optional_many(command(Service::ConsoleSettings)).await,
    };
    snapshot.serial = SerialSnapshot {
        special_logins: collector.optional_many(command(Service::SpecialLogin)).await,
        remote_access: collector.optional_many(command(Service::SerialRemoteAccess)).await,
    };
}

/// Keep the async frame bounded as endpoint families grow.
async fn collect_resources(collector: &EndpointCollector<'_, impl SnapshotSource>, snapshot: &mut RouterOsSnapshot) {
    snapshot.disk = DiskSnapshot {
        disks: collector.optional_many(command(Service::Disk)).await,
        disk_settings: collector.optional_many(command(Service::DiskSettings)).await,
    };
    snapshot.file = FileSnapshot {
        files: collector.optional_many(command(Service::File)).await,
    };
    snapshot.partitions = PartitionsSnapshot {
        partitions: collector.optional_many(command(Service::Partition)).await,
    };
    snapshot.caps_man = CapsManSnapshot {
        caps_man_aaa: collector.optional_many(command(Service::CapsManAaa)).await,
        access_list: collector.optional_many(command(Service::CapsManAccessList)).await,
        channels: collector.optional_many(command(Service::CapsManChannel)).await,
        configurations: collector.optional_many(command(Service::CapsManConfiguration)).await,
        datapaths: collector.optional_many(command(Service::CapsManDatapath)).await,
        caps_man_managers: collector.optional_many(command(Service::CapsManManager)).await,
        interfaces: collector.optional_many(command(Service::CapsManInterface)).await,
        caps_man_manager_interfaces: collector.optional_many(command(Service::CapsManManagerInterface)).await,
        provisioning: collector.optional_many(command(Service::CapsManProvisioning)).await,
        rates: collector.optional_many(command(Service::CapsManRates)).await,
        security: collector.optional_many(command(Service::CapsManSecurity)).await,
    };
    snapshot.mpls = MplsSnapshot {
        ldp_neighbors: collector.optional_many(command(Service::MplsLdpNeighbor)).await,
        local_mappings: collector.optional_many(command(Service::MplsLdpLocalMapping)).await,
        remote_mappings: collector.optional_many(command(Service::MplsLdpRemoteMapping)).await,
        legacy_local_bindings: collector.optional_many(command(Service::LegacyMplsLocalBindings)).await,
        legacy_remote_bindings: collector
            .optional_many(command(Service::LegacyMplsRemoteBindings))
            .await,

        settings: collector.optional_many(command(Service::Mpls)).await,
        mpls_ldp_rows: collector.optional_many(PrintCommand::Service(Service::MplsLdp)).await,
        mpls_ldp_interfaces: collector.optional_many(command(Service::MplsLdpInterface)).await,
        mpls_ldp_accept_filters: collector.optional_many(command(Service::MplsLdpAcceptFilter)).await,
        mpls_ldp_advertise_filters: collector.optional_many(command(Service::MplsLdpAdvertiseFilter)).await,
        mpls_mangle_rules: collector.optional_many(command(Service::MplsMangleRule)).await,
        mpls_traffic_eng_paths: collector.optional_many(command(Service::MplsTrafficEngPath)).await,
        legacy_traffic_eng_paths: collector.optional_many(command(Service::LegacyTrafficEngPath)).await,
        traffic_eng_interfaces: collector.optional_many(command(Service::MplsTrafficEngInterface)).await,
        traffic_eng_tunnels: collector.optional_many(command(Service::MplsTrafficEngTunnel)).await,
        legacy_traffic_eng_interfaces: collector
            .optional_many(command(Service::LegacyTrafficEngInterface))
            .await,
        mpls_interface_rows: collector
            .optional_many(PrintCommand::Service(Service::MplsInterface))
            .await,
        mpls_settings: collector.optional_many(command(Service::MplsSettings)).await,
    };
    snapshot.ppp = PppSnapshot {
        ppp_l2tp_secrets: collector.optional_many(command(Service::PppL2tpSecret)).await,
        ppp_secret_rows: collector.optional_many(command(Service::PppSecret)).await,
        active_sessions: collector.optional_many(command(Service::PppActive)).await,
        ppp_aaa: collector.optional_many(command(Service::PppAaa)).await,
        ppp_profiles: collector.optional_many(command(Service::PppProfile)).await,
    };
    snapshot.radius = RadiusSnapshot {
        radius_servers: collector.optional_many(command(Service::RadiusServer)).await,
        radius_incoming: collector.optional_many(command(Service::RadiusIncoming)).await,
    };
}

/// Wrap a platform-service command in the top-level print command.
const fn command(command: Service) -> PrintCommand {
    PrintCommand::Service(command)
}
