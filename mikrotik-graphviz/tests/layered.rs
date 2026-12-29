// SPDX-License-Identifier: MIT OR Apache-2.0

//! Semantic classification and actual Graphviz geometry regression coverage.

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::io::Write;
use std::process::Command;
use std::process::Stdio;

use mikrotik_graphviz::Layout;
use mikrotik_graphviz::classification::AssignmentSource;
use mikrotik_graphviz::classification::LayerOverrides;
use mikrotik_graphviz::classification::classify_layers;
use mikrotik_graphviz::graph::model::NetworkGraph;
use mikrotik_graphviz::options::DotExportOptions;
use mikrotik_graphviz::options::TopologyPresentation;
use mikrotik_graphviz::replay::add_collection_failures_to_graph;
use mikrotik_types::api::interface::WirelessRegistration;
use mikrotik_types::device::DeviceRole;
use mikrotik_types::device::RouterOsSnapshot;
use mikrotik_types::network_layer::NetworkLayer;
use mikrotik_types::topology::NetworkNode;
use mikrotik_types::topology::NetworkNodeStatus;
use mikrotik_types::topology::TopologyLink;
use serde_json::Value;

fn node(key: &str) -> NetworkNode {
    NetworkNode {
        key: key.to_owned().into(),
        status: NetworkNodeStatus::Inferred,
        role: None,
        target_address: None,
        management_addresses: vec![],
        snapshot: None,
        inferred: None,
    }
}

fn link(a: &str, b: &str, protocol: &str) -> TopologyLink {
    TopologyLink {
        local_node: a.to_owned().into(),
        remote_node: b.to_owned().into(),
        local_interface: None,
        remote_interface: None,
        discovered_by: vec![protocol.parse().unwrap()],
        confidence: 100,
    }
}

fn fixture() -> NetworkGraph {
    NetworkGraph {
        nodes: ["bgp:transit", "edge", "aggregation", "access", "customer", "isolated"]
            .map(node)
            .to_vec(),
        edges: vec![
            link("bgp:transit", "edge", "bgp"),
            link("edge", "aggregation", "lldp"),
            link("aggregation", "access", "lldp"),
            link("access", "customer", "lldp"),
            link("edge", "isolated", "fallback"),
        ],
    }
}

#[test]
fn inference_overrides_and_disconnected_nodes() {
    let graph = fixture();
    let a = classify_layers(&graph, &LayerOverrides::new());
    for (key, layer) in [
        ("bgp:transit", NetworkLayer::Upstream),
        ("edge", NetworkLayer::Edge),
        ("aggregation", NetworkLayer::Aggregation),
        ("access", NetworkLayer::Access),
        ("customer", NetworkLayer::FinalCustomer),
        ("isolated", NetworkLayer::Access),
    ] {
        assert_eq!(a[&key.to_owned().into()].layer, layer);
    }
    assert!(a[&"isolated".to_owned().into()].uncertain());
    let overrides = BTreeMap::from([
        ("bgp:transit".to_owned().into(), NetworkLayer::Aggregation),
        ("customer".to_owned().into(), NetworkLayer::Access),
    ]);
    let a = classify_layers(&graph, &overrides);
    assert_eq!(a[&"bgp:transit".to_owned().into()].source, AssignmentSource::Override);
    assert_eq!(a[&"customer".to_owned().into()].layer, NetworkLayer::Access);
}

#[test]
fn internal_bgp_seeds_cycles_and_reordering_do_not_define_edge_roles() {
    let mut graph = fixture();
    graph.nodes.push(node("internal"));
    graph.nodes.last_mut().unwrap().role = Some(DeviceRole::BgpRouter);
    graph.edges.push(link("aggregation", "internal", "bgp"));
    graph.edges.push(link("internal", "access", "lldp"));
    let a = classify_layers(&graph, &LayerOverrides::new());
    assert_ne!(a[&"internal".to_owned().into()].layer, NetworkLayer::Edge);
    let options = DotExportOptions {
        presentation: TopologyPresentation::Layered,
        hide_link_tables: true,
        seed_nodes: vec!["customer".to_owned()],
        ..DotExportOptions::for_layout(Layout::Sfdp)
    };
    let dot = graph.to_graphviz_dot_with_options(&options);
    graph.nodes.reverse();
    graph.edges.reverse();
    assert_eq!(a, classify_layers(&graph, &LayerOverrides::new()));
    assert_eq!(dot, graph.to_graphviz_dot_with_options(&options));
}

fn render(dot: &str) -> Value {
    let mut child = Command::new("dot")
        .arg("-Tjson")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(dot.as_bytes()).unwrap();
    let result = child.wait_with_output().unwrap();
    assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
    serde_json::from_slice(&result.stdout).unwrap()
}

#[test]
#[ignore = "Requires installed Graphviz; run explicitly in rendering verification"]
fn rendered_bands_preserve_nodes_edges_and_geometry() {
    let mut graph = fixture();
    for i in 0..26 {
        graph.nodes.push(node(&format!("customer-{i}")));
        graph.edges.push(link("access", &format!("customer-{i}"), "lldp"));
    }
    graph.edges.push(link("edge", "customer", "lldp")); // bypass remains visible
    let overrides = graph
        .nodes
        .iter()
        .filter(|n| n.key.as_str().starts_with("customer"))
        .map(|n| (n.key.clone(), NetworkLayer::FinalCustomer))
        .collect();
    let mut options = DotExportOptions {
        hide_link_tables: true,
        layer_overrides: overrides,
        ..DotExportOptions::for_layout(Layout::Sfdp)
    };
    let current = render(&graph.to_graphviz_dot_with_options(&options));
    options.presentation = TopologyPresentation::Layered;
    let layered = render(&graph.to_graphviz_dot_with_options(&options));
    let objects = layered["objects"].as_array().unwrap();
    let assignments = classify_layers(&graph, &options.layer_overrides);
    let mut previous_bottom = f64::INFINITY;
    let mut centers = Vec::new();
    for (i, layer) in NetworkLayer::ALL.iter().enumerate() {
        let cluster = objects
            .iter()
            .find(|o| o["name"] == format!("cluster_layer_{i}"))
            .unwrap();
        let bounds = cluster["bb"]
            .as_str()
            .unwrap()
            .split(',')
            .map(|s| s.parse::<f64>().unwrap())
            .collect::<Vec<_>>();
        centers.push((bounds[0] + bounds[2]) / 2.0);
        assert!(bounds[3] < previous_bottom);
        previous_bottom = bounds[1];
        for (key, a) in &assignments {
            if a.layer != *layer {
                continue;
            }
            let n = objects
                .iter()
                .find(|o| o["name"].as_str() == Some(key.as_str()))
                .unwrap();
            let p = n["pos"]
                .as_str()
                .unwrap()
                .split(',')
                .map(|s| s.parse::<f64>().unwrap())
                .collect::<Vec<_>>();
            let w = n["width"].as_str().unwrap().parse::<f64>().unwrap() * 36.0;
            let h = n["height"].as_str().unwrap().parse::<f64>().unwrap() * 36.0;
            assert!(p[0] - w >= bounds[0] && p[0] + w <= bounds[2]);
            assert!(p[1] - h >= bounds[1] && p[1] + h <= bounds[3]);
        }
    }
    assert!(
        centers.iter().all(|center| (center - centers[0]).abs() < 1.0),
        "band centers: {centers:?}"
    );
    let keys = graph.nodes.iter().map(|n| n.key.as_str()).collect::<BTreeSet<_>>();
    let signature = |v: &Value| {
        let names = v["objects"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|o| o["_gvid"].as_u64().map(|id| (id, o["name"].as_str().unwrap())))
            .collect::<BTreeMap<_, _>>();
        let edges = v["edges"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|e| {
                let a = names[&e["tail"].as_u64().unwrap()];
                let b = names[&e["head"].as_u64().unwrap()];
                if !keys.contains(a) || !keys.contains(b) || e["style"] == "invis" {
                    None
                } else {
                    Some(if a < b {
                        (a.to_owned(), b.to_owned())
                    } else {
                        (b.to_owned(), a.to_owned())
                    })
                }
            })
            .collect::<BTreeSet<_>>();
        (
            names
                .values()
                .filter(|n| keys.contains(**n))
                .map(|n| (*n).to_owned())
                .collect::<BTreeSet<_>>(),
            edges,
        )
    };
    assert_eq!(signature(&current), signature(&layered));
}

#[test]
fn radio_access_and_direct_customers_preserve_bypass_links() {
    let mut graph = fixture();
    // Route shortcuts make both radio endpoints appear terminal at equal depth.
    // Registration evidence distinguishes the AP side from a customer station.
    for (key, remote_ap) in [("distribution", false), ("cpe", true), ("backhaul", true)] {
        let mut radio = node(key);
        radio.role = Some(DeviceRole::Radio);
        let mut snapshot = RouterOsSnapshot::default();
        snapshot.interface.wireless_registrations = vec![WirelessRegistration {
            ap: Some(remote_ap),
            ..WirelessRegistration::default()
        }]
        .into();
        radio.snapshot = Some(snapshot);
        graph.nodes.push(radio);
        graph.edges.push(link("aggregation", key, "route"));
    }
    graph.edges.push(link("distribution", "cpe", "wireless-registration"));
    graph.nodes.push(node("behind-backhaul"));
    graph.edges.push(link("backhaul", "behind-backhaul", "lldp"));
    graph.nodes.push(node("direct-customer"));
    graph.edges.push(link("aggregation", "direct-customer", "lldp"));
    let a = classify_layers(&graph, &LayerOverrides::new());
    for (key, expected) in [
        ("distribution", NetworkLayer::Access),
        ("cpe", NetworkLayer::FinalCustomer),
        ("direct-customer", NetworkLayer::FinalCustomer),
        ("backhaul", NetworkLayer::Access),
    ] {
        assert_eq!(a[&key.to_owned().into()].layer, expected);
    }
    let overrides = BTreeMap::from([("distribution".to_owned().into(), NetworkLayer::FinalCustomer)]);
    assert_eq!(
        classify_layers(&graph, &overrides)[&"distribution".to_owned().into()].source,
        AssignmentSource::Override
    );
    let before = graph.edges.clone();
    let options = DotExportOptions {
        presentation: TopologyPresentation::Layered,
        hide_link_tables: true,
        ..DotExportOptions::default()
    };
    let dot = graph.to_graphviz_dot_with_options(&options);
    assert!(dot.contains("\"direct-customer\""));
    assert_eq!(graph.edges, before);
}

#[test]
#[ignore = "Requires installed Graphviz; run explicitly in rendering verification"]
fn connected_customer_groups_align_with_their_serving_devices() {
    let graph = NetworkGraph {
        nodes: [
            "parent-a",
            "parent-b",
            "customer-a",
            "customer-b",
            "customer-y",
            "customer-z",
        ]
        .map(node)
        .to_vec(),
        edges: vec![
            link("parent-a", "customer-y", "lldp"),
            link("parent-a", "customer-z", "lldp"),
            link("parent-b", "customer-a", "lldp"),
            link("parent-b", "customer-b", "lldp"),
        ],
    };
    let options = DotExportOptions {
        presentation: TopologyPresentation::Layered,
        hide_link_tables: true,
        layer_overrides: graph
            .nodes
            .iter()
            .map(|n| {
                (
                    n.key.clone(),
                    if n.key.as_str().starts_with("parent") {
                        NetworkLayer::Aggregation
                    } else {
                        NetworkLayer::FinalCustomer
                    },
                )
            })
            .collect(),
        ..DotExportOptions::default()
    };
    let output = render(&graph.to_graphviz_dot_with_options(&options));
    let x = |key: &str| {
        output["objects"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["name"] == key)
            .unwrap()["pos"]
            .as_str()
            .unwrap()
            .split(',')
            .next()
            .unwrap()
            .parse::<f64>()
            .unwrap()
    };
    let direction = x("parent-b") - x("parent-a");
    // Every pair of customer links follows the same left-to-right parent order.
    for left in ["customer-y", "customer-z"] {
        for right in ["customer-a", "customer-b"] {
            assert!(direction * (x(right) - x(left)) > 0.0);
        }
    }
}

#[test]
#[ignore = "Requires installed Graphviz; run explicitly in rendering verification"]
fn failure_panel_preserves_links_and_groups_all_collection_failures() {
    let mut graph = fixture();
    for (index, key) in ["customer", "access", "aggregation"].iter().enumerate() {
        graph
            .nodes
            .iter_mut()
            .find(|n| n.key.as_str() == *key)
            .unwrap()
            .target_address = Some(format!("192.0.2.{}:8728", index + 1).parse().unwrap());
    }
    // A previously collected node must move too, without losing its stored data.
    graph
        .nodes
        .iter_mut()
        .find(|n| n.key.as_str() == "customer")
        .unwrap()
        .snapshot = Some(RouterOsSnapshot::default());
    add_collection_failures_to_graph(
        &mut graph,
        vec![
            ("192.0.2.1:8728".to_owned(), "connection timeout".to_owned(), None),
            ("192.0.2.2:8728".to_owned(), "invalid credentials".to_owned(), None),
            ("192.0.2.3:8728".to_owned(), "connection refused".to_owned(), None),
        ],
    );
    let options = DotExportOptions {
        presentation: TopologyPresentation::Layered,
        hide_link_tables: true,
        layer_overrides: BTreeMap::from([("customer".to_owned().into(), NetworkLayer::Aggregation)]),
        ..DotExportOptions::default()
    };
    let dot = graph.to_graphviz_dot_with_options(&options);
    let output = render(&dot);
    let objects = output["objects"].as_array().unwrap();
    let panel = objects.iter().find(|o| o["name"] == "cluster_layer_5").unwrap();
    assert_eq!(panel["label"], "Collection failures");
    let members = panel["nodes"].as_array().unwrap();
    for key in ["customer", "access", "aggregation", "isolated"] {
        let n = objects.iter().find(|o| o["name"] == key).unwrap();
        assert_eq!(members.contains(&n["_gvid"]), key != "isolated");
    }
    let customer_band = objects.iter().find(|o| o["name"] == "cluster_layer_4").unwrap();
    let bottom = customer_band["bb"]
        .as_str()
        .unwrap()
        .split(',')
        .nth(1)
        .unwrap()
        .parse::<f64>()
        .unwrap();
    let top = panel["bb"]
        .as_str()
        .unwrap()
        .split(',')
        .nth(3)
        .unwrap()
        .parse::<f64>()
        .unwrap();
    assert!(top < bottom);
    let customer = objects.iter().find(|o| o["name"] == "customer").unwrap()["_gvid"].clone();
    assert!(
        output["edges"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["style"] != "invis" && (e["head"] == customer || e["tail"] == customer))
    );
    assert!(
        !fixture()
            .to_graphviz_dot_with_options(&options)
            .contains("cluster_layer_5")
    );
}
