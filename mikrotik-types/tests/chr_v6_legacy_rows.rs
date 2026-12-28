// SPDX-License-Identifier: MIT OR Apache-2.0

//! Decode real v6 CHR rows for menus first found through serial command discovery.

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::time::Duration;

use mikrotik_types::Row;
use mikrotik_types::api::interface::BridgePortController;
use mikrotik_types::api::interface::BridgePortExtender;
use mikrotik_types::api::interface::WirelessAlign;
use mikrotik_types::api::interface::WirelessCap;
use mikrotik_types::api::interface::WirelessSniffer;
use mikrotik_types::api::interface::WirelessSnooper;
use mikrotik_types::api::ip::IpAccounting;
use mikrotik_types::api::ip::IpAccountingUncounted;
use mikrotik_types::api::ip::IpAccountingWebAccess;
use mikrotik_types::api::ip::IpRouteCache;
use mikrotik_types::api::ip::IpRouteNexthop;
use mikrotik_types::api::routing::RoutingBfdInterface;
use mikrotik_types::api::routing::RoutingMme;
use mikrotik_types::api::routing::RoutingRip;
use mikrotik_types::api::service::Dude;
use mikrotik_types::api::service::Mpls;
use mikrotik_types::api::service::PortFirmware;
use mikrotik_types::api::system::SystemConsoleScreen;
use mikrotik_types::api::system::SystemHardware;
use mikrotik_types::api::system::SystemResourcePci;
use mikrotik_types::api::system::SystemRouterboardBios;
use mikrotik_types::deserialize;
use serde::de::DeserializeOwned;

#[test]
fn every_new_v6_endpoint_decodes_its_live_chr_rows() {
    let fixtures =
        serde_json::from_str::<BTreeMap<String, Vec<Row>>>(include_str!("fixtures/chr_v6_legacy_rows.json")).unwrap();
    let mut covered = BTreeSet::new();
    macro_rules! check {
        ($path:literal, $model:ty) => {{
            let rows = &fixtures[$path];
            assert!(!rows.is_empty(), "{} has no fixture rows", $path);
            for row in rows {
                deserialize::<$model>(row).unwrap();
            }
            covered.insert($path);
        }};
    }
    check!("/dude/print", Dude);
    check!("/interface/bridge/port-controller/print", BridgePortController);
    check!("/interface/bridge/port-extender/print", BridgePortExtender);
    check!("/interface/wireless/align/print", WirelessAlign);
    check!("/interface/wireless/cap/print", WirelessCap);
    check!("/interface/wireless/sniffer/print", WirelessSniffer);
    check!("/interface/wireless/snooper/print", WirelessSnooper);
    check!("/ip/accounting/print", IpAccounting);
    check!("/ip/accounting/uncounted/print", IpAccountingUncounted);
    check!("/ip/accounting/web-access/print", IpAccountingWebAccess);
    check!("/ip/route/cache/print", IpRouteCache);
    check!("/ip/route/nexthop/print", IpRouteNexthop);
    check!("/mpls/print", Mpls);
    check!("/port/firmware/print", PortFirmware);
    check!("/routing/bfd/interface/print", RoutingBfdInterface);
    check!("/routing/mme/print", RoutingMme);
    check!("/routing/rip/print", RoutingRip);
    check!("/system/console/screen/print", SystemConsoleScreen);
    check!("/system/hardware/print", SystemHardware);
    check!("/system/resource/pci/print", SystemResourcePci);
    check!("/system/routerboard/bios/print", SystemRouterboardBios);
    assert_eq!(covered.len(), fixtures.len());

    let bfd = deserialize::<RoutingBfdInterface>(&fixtures["/routing/bfd/interface/print"][0]).unwrap();
    assert_eq!(bfd.interval.unwrap().as_duration(), Duration::from_millis(200));
    let alignment = deserialize::<WirelessAlign>(&fixtures["/interface/wireless/align/print"][0]).unwrap();
    assert_eq!(alignment.audio_min, Some(-100));
    let pci = deserialize::<SystemResourcePci>(&fixtures["/system/resource/pci/print"][4]).unwrap();
    assert_eq!(pci.memory.len(), 2);
}

#[test]
fn new_v6_models_reject_invalid_typed_values() {
    fn invalid<T: DeserializeOwned>(field: &str, value: &str) {
        let row = Row::from([(field.to_owned(), value.to_owned())]);
        assert!(deserialize::<T>(&row).is_err());
    }
    invalid::<WirelessAlign>("audio-min", "quiet");
    invalid::<IpAccounting>("enabled", "sometimes");
    invalid::<IpRouteNexthop>("address", "not-an-ip");
    invalid::<RoutingBfdInterface>("interval", "0.1234567890");
    invalid::<SystemResourcePci>("irq", "IRQ-10");
}
