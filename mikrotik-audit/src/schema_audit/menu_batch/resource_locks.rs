// SPDX-License-Identifier: MIT OR Apache-2.0

//! Coordinate fixtures whose differently named parents share exclusive `RouterOS` resources.

use std::sync::Arc;

use tokio::sync::Mutex;
use tokio::sync::OwnedMutexGuard;

use super::MenuFamily;

/// Locks are guest-local and held through child and parent cleanup.
#[derive(Clone, Default)]
pub(super) struct ResourceLocks {
    /// Port ownership and bridge membership can invalidate another interface fixture.
    traffic_ports: Arc<Mutex<()>>,
    /// Different routing menus still share one native configuration process.
    routing: Arc<Mutex<()>>,
    /// Clock and manual-offset resets share native clock settings.
    clock: Arc<Mutex<()>>,
    /// Lease placement and graphing parents share the simple-queue inventory.
    queues: Arc<Mutex<()>>,
}

impl ResourceLocks {
    /// Acquire routing before ports consistently when a fixture requires both resources.
    pub(super) async fn acquire(&self, family: MenuFamily) -> Vec<OwnedMutexGuard<()>> {
        let mut guards = Vec::new();
        if matches!(family, MenuFamily::ClockSettings | MenuFamily::ManualClockSettings) {
            guards.push(self.clock.clone().lock_owned().await);
        }
        if family.menu().starts_with("/routing/") {
            guards.push(self.routing.clone().lock_owned().await);
        }
        if matches!(
            family,
            MenuFamily::TrafficGeneratorPort
                | MenuFamily::DhcpClient
                | MenuFamily::TrafficPacketTemplate
                | MenuFamily::TrafficRawPacketTemplate
                | MenuFamily::TrafficGeneratorStream
                | MenuFamily::TrafficGeneratorSettings
                | MenuFamily::BridgeMstOverride
                | MenuFamily::Macsec
                | MenuFamily::Dot1xClient
                | MenuFamily::IsisInterfaceTemplate
                | MenuFamily::Gmp
        ) {
            guards.push(self.traffic_ports.clone().lock_owned().await);
        }
        if matches!(
            family,
            MenuFamily::Queue | MenuFamily::DhcpLease | MenuFamily::GraphingQueue
        ) {
            guards.push(self.queues.clone().lock_owned().await);
        }
        guards
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn lease_and_graphing_parents_preserve_queue_fixture_exclusion() {
        let locks = ResourceLocks::default();
        for family in [MenuFamily::DhcpLease, MenuFamily::Queue, MenuFamily::GraphingQueue] {
            let guard = locks.acquire(family).await;
            assert!(locks.queues.try_lock().is_err());
            assert!(locks.acquire(MenuFamily::DhcpRelay).await.is_empty());
            drop(guard);
            assert!(locks.queues.try_lock().is_ok());
        }
    }

    #[tokio::test]
    async fn manual_and_automatic_clock_fixtures_share_exclusion() {
        let locks = ResourceLocks::default();
        let guard = locks.acquire(MenuFamily::ManualClockSettings).await;
        assert!(!guard.is_empty());
        assert!(locks.clock.try_lock().is_err());
        assert!(locks.acquire(MenuFamily::PackageUpdateSettings).await.is_empty());
        drop(guard);
        let automatic = locks.acquire(MenuFamily::ClockSettings).await;
        assert!(locks.clock.try_lock().is_err());
        drop(automatic);
        assert!(locks.clock.try_lock().is_ok());
    }

    #[tokio::test]
    async fn traffic_parents_share_exclusion_until_cleanup_completes() {
        let locks = ResourceLocks::default();
        for family in [
            MenuFamily::TrafficGeneratorPort,
            MenuFamily::TrafficPacketTemplate,
            MenuFamily::TrafficRawPacketTemplate,
            MenuFamily::TrafficGeneratorStream,
            MenuFamily::BridgeMstOverride,
            MenuFamily::Macsec,
            MenuFamily::Dot1xClient,
        ] {
            let guard = locks.acquire(family).await;
            assert!(!guard.is_empty());
            assert!(locks.clone().traffic_ports.try_lock().is_err());
            assert!(locks.acquire(MenuFamily::WireGuardPeer).await.is_empty());
            drop(guard);
            assert!(locks.traffic_ports.try_lock().is_ok());
        }
        assert!(ResourceLocks::default().traffic_ports.try_lock().is_ok());
    }

    #[tokio::test]
    async fn routing_interface_fixtures_hold_both_resources_until_cleanup() {
        let locks = ResourceLocks::default();
        for family in [MenuFamily::IsisInterfaceTemplate, MenuFamily::Gmp] {
            let guards = locks.acquire(family).await;
            assert_eq!(guards.len(), 2);
            assert!(locks.routing.try_lock().is_err());
            assert!(locks.traffic_ports.try_lock().is_err());
            assert!(ResourceLocks::default().routing.try_lock().is_ok());
            drop(guards);
            assert!(locks.routing.try_lock().is_ok());
            assert!(locks.traffic_ports.try_lock().is_ok());
        }
        let guard = locks.acquire(MenuFamily::RoutingRule).await;
        assert_eq!(guard.len(), 1);
        assert!(locks.routing.try_lock().is_err());
        assert!(locks.traffic_ports.try_lock().is_ok());
    }
}
