// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

#[test]
fn graphviz_dot_contains_nodes_and_edges() {
    let mut r1 = snapshot("10.0.0.1", "r1", "s1", [neighbor("ether1", "10.0.0.2", "r2")]);
    r1.ip.addresses.data = vec![address("10.0.0.1/30", "ether1")];
    let mut r2 = snapshot("10.0.0.2", "r2", "s2", [neighbor("ether2", "10.0.0.1", "r1")]);
    r2.ip.addresses.data = vec![address("10.0.0.2/30", "ether2")];
    let local_node = r2.topology_node_key();
    let graph = build_graph_with_neighbor_evidence(
        vec![r1, r2],
        [InferredNeighborEvidence {
            neighbor: neighbor("ether1", "10.0.0.1", "r1"),
            local_node,
            local_interface: Some("ether1".parse().unwrap()),
        }],
        [],
    );

    let dot = graph.to_graphviz_dot();

    assert!(dot.contains("digraph mikrotik_topology"));
    assert!(dot.contains("layout=twopi"));
    assert!(dot.contains("outputorder=edgesfirst"));
    assert!(dot.contains("overlap=prism"));
    assert!(dot.contains("overlap_scaling=0"));
    assert!(dot.contains("sep=\"+12\""));
    assert!(dot.contains("color=\"#94a3b8\""));
    assert!(dot.contains("penwidth=0.85"));
    assert!(!dot.contains("rankdir=LR"));
    assert!(dot.contains("\"s1\" [label=\"r1\\ns1\""));
    assert!(dot.contains("\"s2\" [label=\"r2\\ns2\""));
    assert!(dot.contains("\"__link_0\" [shape=plain, margin=0, label=<"));
    assert!(dot.contains(
        "tooltip=\"LINK TYPE: UNKNOWN\\n\\nNAME: r1\\nINTERFACE: ether1\\nADDRESSES: [10.0.0.1/30]\\n\\nNAME: r2\\nINTERFACE: ether2\\nADDRESSES: [10.0.0.2/30]\""
    ));
    assert!(dot.contains(
        "<TD ALIGN=\"LEFT\"><FONT FACE=\"Berkeley Mono\" POINT-SIZE=\"10\">r1</FONT></TD><TD ALIGN=\"LEFT\"><FONT FACE=\"Berkeley Mono\" POINT-SIZE=\"10\">ether1</FONT></TD><TD ALIGN=\"LEFT\"><FONT FACE=\"Berkeley Mono\" POINT-SIZE=\"10\">10.0.0.1/30</FONT></TD><TD ALIGN=\"LEFT\"><FONT FACE=\"Berkeley Mono\" POINT-SIZE=\"10\">unknown</FONT></TD>"
    ));
    assert!(dot.contains(
        "<TD ALIGN=\"LEFT\"><FONT FACE=\"Berkeley Mono\" POINT-SIZE=\"10\">r2</FONT></TD><TD ALIGN=\"LEFT\"><FONT FACE=\"Berkeley Mono\" POINT-SIZE=\"10\">ether2</FONT></TD><TD ALIGN=\"LEFT\"><FONT FACE=\"Berkeley Mono\" POINT-SIZE=\"10\">10.0.0.2/30</FONT></TD><TD ALIGN=\"LEFT\"><FONT FACE=\"Berkeley Mono\" POINT-SIZE=\"10\">unknown</FONT></TD>"
    ));
    assert!(dot.contains("\"s1\" -> \"__link_0\" [weight=4, color=\"#6b7280\", penwidth=0.85, tooltip=\"\"]"));
    assert!(dot.contains("\"__link_0\" -> \"s2\" [weight=4, color=\"#6b7280\", penwidth=0.85, tooltip=\"\"]"));
    assert_eq!(dot.matches("\"s1\" -> \"s2\"").count(), 0);
    assert_eq!(dot.matches("\"s2\" -> \"s1\"").count(), 0);

    let layered_dot = graph.to_graphviz_dot_with_options(&DotExportOptions::for_layout(Layout::Layered));
    assert!(layered_dot.contains("rankdir=TB"));
    assert!(layered_dot.contains("\"__link_0\" [shape=plain, margin=0, label=<"));
    assert!(
        layered_dot.contains("\"s1\":e -> \"__link_0\":w [weight=4, color=\"#6b7280\", penwidth=0.85, tooltip=\"\"]")
    );
    assert!(
        layered_dot.contains("\"__link_0\":e -> \"s2\":w [weight=4, color=\"#6b7280\", penwidth=0.85, tooltip=\"\"]")
    );

    let typed_radial_dot = graph.to_graphviz_dot_with_options(&DotExportOptions::for_layout(Layout::TypedRadial));
    assert!(typed_radial_dot.contains("layout=neato"));
    assert!(typed_radial_dot.contains("overlap=false"));
    assert!(typed_radial_dot.contains("pos=\"0.00,0.00!\", pin=true"));

    let tableless_dot = graph.to_graphviz_dot_with_options(&DotExportOptions {
        hide_link_tables: true,
        ..DotExportOptions::default()
    });
    assert!(!tableless_dot.contains("__link_0"));
    assert!(
        tableless_dot
            .contains("\"s1\" -> \"s2\" [color=\"#6b7280\", penwidth=0.85, tooltip=\"LINK TYPE: UNKNOWN\\n\\nNAME: r1\\nINTERFACE: ether1\\nADDRESSES: [10.0.0.1/30]\\n\\nNAME: r2\\nINTERFACE: ether2\\nADDRESSES: [10.0.0.2/30]\"];")
    );
}

#[test]
fn graphviz_link_table_uses_extra_address_rows() {
    let mut r1 = snapshot("10.0.0.1", "r1", "s1", [neighbor("ether1", "10.0.0.2", "r2")]);
    r1.ip.addresses.data = vec![
        address("10.0.0.1/30", "ether1"),
        address("203.0.114.10/32", "ether1"),
        address("203.0.114.11/32", "ether1"),
    ];
    let mut r2 = snapshot("10.0.0.2", "r2", "s2", [neighbor("ether2", "10.0.0.1", "r1")]);
    r2.ip.addresses.data = vec![address("10.0.0.2/30", "ether2")];
    let local_node = r2.topology_node_key();
    let r1 = GraphSnapshot::from(r1);
    let mut r2 = GraphSnapshot::from(r2);
    r2.role = DeviceRole::CustomerRouter;
    let graph = build_graph_with_neighbor_evidence(
        vec![r1, r2],
        [InferredNeighborEvidence {
            neighbor: neighbor("ether1", "10.0.0.1", "r1"),
            local_node,
            local_interface: Some("ether1".parse().unwrap()),
        }],
        [],
    );

    let dot = graph.to_graphviz_dot();

    assert!(dot.contains(
        "<TD ALIGN=\"LEFT\"><FONT FACE=\"Berkeley Mono\" POINT-SIZE=\"10\">r1</FONT></TD><TD ALIGN=\"LEFT\"><FONT FACE=\"Berkeley Mono\" POINT-SIZE=\"10\">ether1</FONT></TD><TD ALIGN=\"LEFT\"><FONT FACE=\"Berkeley Mono\" POINT-SIZE=\"10\">10.0.0.1/30</FONT></TD><TD ALIGN=\"LEFT\"><FONT FACE=\"Berkeley Mono\" POINT-SIZE=\"10\">customer</FONT></TD>"
    ));
    assert!(dot.contains(
        "<TD ALIGN=\"LEFT\"><FONT FACE=\"Berkeley Mono\" POINT-SIZE=\"10\">&#160;</FONT></TD><TD ALIGN=\"LEFT\"><FONT FACE=\"Berkeley Mono\" POINT-SIZE=\"10\">&#160;</FONT></TD><TD ALIGN=\"LEFT\"><FONT FACE=\"Berkeley Mono\" POINT-SIZE=\"10\">203.0.114.10/32</FONT></TD><TD ALIGN=\"LEFT\"><FONT FACE=\"Berkeley Mono\" POINT-SIZE=\"10\">&#160;</FONT></TD>"
    ));
    assert!(dot.contains(
        "<TD ALIGN=\"LEFT\"><FONT FACE=\"Berkeley Mono\" POINT-SIZE=\"10\">&#160;</FONT></TD><TD ALIGN=\"LEFT\"><FONT FACE=\"Berkeley Mono\" POINT-SIZE=\"10\">&#160;</FONT></TD><TD ALIGN=\"LEFT\"><FONT FACE=\"Berkeley Mono\" POINT-SIZE=\"10\">203.0.114.11/32</FONT></TD><TD ALIGN=\"LEFT\"><FONT FACE=\"Berkeley Mono\" POINT-SIZE=\"10\">&#160;</FONT></TD>"
    ));
}

#[test]
fn graph_connects_failed_neighbor_when_address_matches_local_l3_prefix() {
    let mut r1 = snapshot("10.0.0.1", "r1", "s1", []);
    r1.ip.addresses.data = vec![address("10.0.0.1/30", "ether1")];
    let local_node = r1.topology_node_key();
    let graph = build_graph(
        vec![r1],
        [FailedNeighborCrawl {
            neighbor: neighbor("ether1", "10.0.0.2", "r2"),
            local_node,
            local_interface: Some("ether1".parse().unwrap()),
            failure: InferredDeviceFailure::WrongCredentials,
        }],
    );

    assert_eq!(graph.nodes.len(), 2);
    assert_eq!(graph.edges.len(), 1);
    let edge = &graph.edges[0];
    if edge.local_node == "s1".to_owned().into() {
        assert_eq!(edge.local_interface, Some("ether1".parse().unwrap()));
        assert_eq!(edge.remote_interface, None);
    } else {
        assert_eq!(edge.remote_node, "s1".to_owned().into());
        assert_eq!(edge.remote_interface, Some("ether1".parse().unwrap()));
        assert_eq!(edge.local_interface, None);
    }
    let dot = graph.to_graphviz_dot();
    assert!(dot.contains("r2\\nERROR: BAD CREDENTIALS"));
    assert!(dot.contains("ADDRESSES: [10.0.0.2]"));
}

#[test]
fn graph_does_not_infer_l3_topology_from_broad_management_prefixes() {
    let mut customer = snapshot("10.100.0.220", "customer", "customer-serial", []);
    customer.ip.addresses.data = vec![address("10.100.0.220/24", "ether1")];
    let mut core = snapshot("10.100.0.155", "core", "core-serial", []);
    core.ip.addresses.data = vec![address("10.100.0.155/24", "sfp1")];

    let graph = build_graph(vec![customer, core], []);

    assert_eq!(graph.nodes.len(), 2);
    assert!(graph.edges.is_empty());
}

#[test]
fn graph_uses_neighbor_fallback_for_otherwise_unconnected_collected_nodes() {
    let mut customer = snapshot("10.100.0.220", "customer", "customer-serial", []);
    customer.ip.addresses.data = vec![address("10.100.0.220/24", "ether1")];
    let mut core = snapshot("10.100.0.155", "core", "core-serial", []);
    core.ip.addresses.data = vec![address("10.100.0.155/24", "sfp1")];
    let local_node = core.topology_node_key();

    let graph = build_graph_with_neighbor_evidence(
        vec![customer, core],
        [InferredNeighborEvidence {
            neighbor: neighbor("ether1", "10.100.0.220", "customer"),
            local_node,
            local_interface: Some("sfp1".parse().unwrap()),
        }],
        [],
    );

    assert_eq!(graph.nodes.len(), 2);
    assert_eq!(graph.edges.len(), 1);
    assert_eq!(graph.edges[0].local_node, "core-serial".to_owned().into());
    assert_eq!(graph.edges[0].local_interface, Some("sfp1".parse().unwrap()));
    assert_eq!(graph.edges[0].remote_node, "customer-serial".to_owned().into());
    assert_eq!(graph.edges[0].remote_interface, Some("ether2".parse().unwrap()));
    assert_eq!(graph.edges[0].confidence, 25);
    assert!(graph.edges[0].is_fallback());
    assert_eq!(graph.filtered_edges(LinkFilter::Routing).len(), 1);
    assert_eq!(graph.filtered_edges(LinkFilter::PhysicalOnly).len(), 0);
}

#[test]
fn graph_does_not_add_neighbor_fallback_for_already_connected_nodes() {
    let mut customer = snapshot("10.100.0.220", "customer", "customer-serial", []);
    customer.ip.addresses.data = vec![address("10.100.0.220/30", "ether1")];
    let mut core = snapshot("10.100.0.221", "core", "core-serial", []);
    core.ip.addresses.data = vec![address("10.100.0.221/30", "sfp1")];
    let local_node = core.topology_node_key();

    let graph = build_graph_with_neighbor_evidence(
        vec![customer, core],
        [InferredNeighborEvidence {
            neighbor: neighbor("ether1", "10.100.0.220", "customer"),
            local_node,
            local_interface: Some("sfp1".parse().unwrap()),
        }],
        [],
    );

    assert_eq!(graph.nodes.len(), 2);
    assert_eq!(graph.edges.len(), 1);
    assert!(!graph.edges[0].is_management());
}

#[test]
fn graph_adds_fallback_for_failed_neighbor_nodes() {
    let mut r1 = snapshot("10.0.0.1", "r1", "s1", []);
    r1.interface.interfaces.data = vec![interface("bridge", InterfaceType::Bridge)];
    r1.ip.addresses.data = vec![address("10.0.0.1/24", "bridge")];

    let local_node = r1.topology_node_key();
    let graph = build_graph_with_neighbor_evidence(
        vec![r1],
        [InferredNeighborEvidence {
            neighbor: neighbor("ether1", "10.0.0.2", "r2"),
            local_node: local_node.clone(),
            local_interface: Some("ether1".parse().unwrap()),
        }],
        [FailedNeighborCrawl {
            neighbor: neighbor("ether1", "10.0.0.2", "r2"),
            local_node,
            local_interface: Some("ether1".parse().unwrap()),
            failure: InferredDeviceFailure::WrongCredentials,
        }],
    );

    assert_eq!(graph.nodes.len(), 2);
    assert_eq!(graph.edges.len(), 1);
    assert!(graph.edges[0].is_fallback());
    assert_eq!(graph.filtered_edges(LinkFilter::Routing).len(), 1);
    let dot = graph.to_graphviz_dot();
    assert!(dot.contains("LINK TYPE: FALLBACK"));
    assert!(!dot.contains("LINK TYPE: MANAGEMENT"));
}

#[test]
fn graph_keeps_unreachable_neighbor_nodes_connected_with_fallback_edges() {
    let mut r1 = snapshot("10.0.0.1", "r1", "s1", []);
    r1.interface.interfaces.data = vec![interface("bridge", InterfaceType::Bridge)];
    r1.ip.addresses.data = vec![address("10.0.0.1/24", "bridge")];

    let local_node = r1.topology_node_key();
    let graph = build_graph_with_neighbor_evidence(
        vec![r1],
        [InferredNeighborEvidence {
            neighbor: neighbor("ether4", "192.168.1.31", "mikrotik-hq"),
            local_node: local_node.clone(),
            local_interface: Some("ether4".parse().unwrap()),
        }],
        [FailedNeighborCrawl {
            neighbor: neighbor("ether4", "192.168.1.31", "mikrotik-hq"),
            local_node,
            local_interface: Some("ether4".parse().unwrap()),
            failure: InferredDeviceFailure::Unreachable,
        }],
    );

    assert_eq!(graph.nodes.len(), 2);
    assert_eq!(graph.edges.len(), 1);
    assert!(graph.edges[0].is_fallback());
    let dot = graph.to_graphviz_dot();
    assert!(dot.contains("mikrotik-hq\\nERROR: UNREACHABLE"));
    assert!(dot.contains("LINK TYPE: FALLBACK"));
    assert!(!dot.contains("LINK TYPE: MANAGEMENT"));
    assert!(dot.contains("MANAGEMENT ADDRESS: 192.168.1.31"));
}

#[test]
fn graph_labels_refused_api_neighbor_as_api_refused() {
    let mut r1 = snapshot("10.0.0.1", "r1", "s1", []);
    r1.interface.interfaces.data = vec![interface("bridge", InterfaceType::Bridge)];
    r1.ip.addresses.data = vec![address("10.0.0.1/24", "bridge")];

    let local_node = r1.topology_node_key();
    let graph = build_graph_with_neighbor_evidence(
        vec![r1],
        [InferredNeighborEvidence {
            neighbor: neighbor("ether1", "10.0.0.2", "r2"),
            local_node: local_node.clone(),
            local_interface: Some("ether1".parse().unwrap()),
        }],
        [FailedNeighborCrawl {
            neighbor: neighbor("ether1", "10.0.0.2", "r2"),
            local_node,
            local_interface: Some("ether1".parse().unwrap()),
            failure: InferredDeviceFailure::ApiRefused,
        }],
    );

    assert_eq!(graph.edges.len(), 1);
    assert!(graph.edges[0].is_fallback());
    let dot = graph.to_graphviz_dot();
    assert!(dot.contains("r2\\nERROR: API REFUSED"));
    assert!(dot.contains("ERROR: API REFUSED"));
    assert!(dot.contains("LINK TYPE: FALLBACK"));
    assert!(dot.contains("MANAGEMENT ADDRESS: 10.0.0.2"));
}

#[test]
fn graph_adds_bgp_edges_from_collected_sessions() {
    let mut r1 = snapshot("127.0.0.1:5001", "r1", "s1", []);
    r1.ip.addresses.data = vec![address("10.0.0.1/30", "ether2")];
    r1.routing.bgp_sessions.data = vec![BgpSession {
        remote_address: Some("10.0.0.2".parse().unwrap()),
        established: Some(true),
        ..BgpSession::default()
    }];
    let mut r2 = snapshot("127.0.0.1:5002", "r2", "s2", []);
    r2.ip.addresses.data = vec![address("10.0.0.2/30", "ether3")];

    let graph = build_graph(vec![r1, r2], []);

    assert_eq!(graph.edges.len(), 1);
    assert_eq!(graph.edges[0].local_interface, Some("ether2".parse().unwrap()));
    assert_eq!(graph.edges[0].remote_interface, Some("ether3".parse().unwrap()));
    assert_eq!(graph.edges[0].confidence, 95);
}

#[test]
fn graph_adds_bgp_edges_from_configured_connections() {
    let mut r1 = snapshot("127.0.0.1:5001", "r1", "s1", []);
    r1.ip.addresses.data = vec![address("10.0.0.1/30", "ether2")];
    r1.routing.bgp_connections.data = vec![BgpConnection {
        remote_address: Some("10.0.0.2/32".parse().unwrap()),
        disabled: Some(false),
        ..BgpConnection::default()
    }];
    let mut r2 = snapshot("127.0.0.1:5002", "r2", "s2", []);
    r2.ip.addresses.data = vec![address("10.0.0.2/30", "ether3")];

    let graph = build_graph(vec![r1, r2], []);

    assert_eq!(graph.edges.len(), 1);
    assert_eq!(graph.edges[0].local_interface, Some("ether2".parse().unwrap()));
    assert_eq!(graph.edges[0].remote_interface, Some("ether3".parse().unwrap()));
    assert_eq!(graph.edges[0].confidence, 90);
    assert!(graph.edges[0].is_bgp());
}

#[test]
fn graph_ignores_disabled_bgp_connections() {
    let mut r1 = snapshot("127.0.0.1:5001", "r1", "s1", []);
    r1.ip.addresses.data = vec![address("10.0.0.1/30", "ether2")];
    r1.routing.bgp_connections.data = vec![BgpConnection {
        remote_address: Some("198.51.100.1/32".parse().unwrap()),
        disabled: Some(true),
        ..BgpConnection::default()
    }];

    let graph = build_graph(vec![r1], []);

    assert!(graph.edges.is_empty());
    assert!(!graph.nodes.iter().any(|node| node.key.as_str() == "bgp:198.51.100.1"));
}

#[test]
fn graph_adds_bgp_edges_from_enabled_v6_peers() {
    let mut r1 = snapshot("127.0.0.1:5001", "r1", "s1", []);
    r1.ip.addresses.data = vec![address("10.100.0.155/24", "ether2")];
    r1.routing.bgp_peers.data = vec![BgpPeer {
        name: Some("Rt_BORDERv1".to_owned()),
        remote_address: Some("10.100.0.157".parse().unwrap()),
        remote_as: Some(65001),
        disabled: Some(false),
        established: None,
        ..BgpPeer::default()
    }];

    let graph = build_graph(vec![r1], []);

    assert_eq!(graph.edges.len(), 1);
    let edge = &graph.edges[0];
    if edge.local_node.as_str() == "s1" {
        assert_eq!(edge.local_interface, Some("ether2".parse().unwrap()));
        assert_eq!(edge.remote_node, "bgp:10.100.0.157".to_owned().into());
        assert_eq!(edge.remote_interface, None);
    } else {
        assert_eq!(edge.local_node, "bgp:10.100.0.157".to_owned().into());
        assert_eq!(edge.local_interface, None);
        assert_eq!(edge.remote_node, "s1".to_owned().into());
        assert_eq!(edge.remote_interface, Some("ether2".parse().unwrap()));
    }
    assert_eq!(graph.edges[0].confidence, 70);
    assert!(graph.edges[0].is_bgp());
    assert!(
        graph
            .nodes
            .iter()
            .any(|node| { node.key.as_str() == "bgp:10.100.0.157" && node.label() == "Rt_BORDERv1\n10.100.0.157" })
    );
}

#[test]
fn graph_ignores_disabled_v6_bgp_peers() {
    let mut r1 = snapshot("127.0.0.1:5001", "r1", "s1", []);
    r1.ip.addresses.data = vec![address("10.100.0.155/24", "ether2")];
    r1.routing.bgp_peers.data = vec![BgpPeer {
        name: Some("Rt_BORDERv1".to_owned()),
        remote_address: Some("10.100.0.157".parse().unwrap()),
        remote_as: Some(65001),
        disabled: Some(true),
        established: None,
        ..BgpPeer::default()
    }];

    let graph = build_graph(vec![r1], []);

    assert!(graph.edges.is_empty());
    assert!(!graph.nodes.iter().any(|node| node.key.as_str() == "bgp:10.100.0.157"));
}

#[test]
fn graph_adds_route_next_hop_edges_to_collected_routers() {
    let mut core = snapshot("10.100.0.208", "core", "core-serial", []);
    core.ip.addresses.data = vec![address("10.100.0.208/24", "mgmt")];
    core.ip.routes.data = vec![Route {
        dst_address: Some("10.10.10.0/24".parse().unwrap()),
        immediate_gw: Some("10.100.0.147%mgmt".parse().unwrap()),
        active: Some(true),
        connect: Some(false),
        disabled: Some(false),
        ..Route::default()
    }];
    let mut customer = snapshot("10.100.0.147", "customer", "customer-serial", []);
    customer.ip.addresses.data = vec![
        address("10.100.0.147/24", "ether4_WAN"),
        address("10.10.10.254/24", "lan"),
    ];

    let graph = build_graph(vec![core, customer], []);

    assert_eq!(graph.edges.len(), 1);
    assert_eq!(graph.edges[0].local_node, "core-serial".to_owned().into());
    assert_eq!(graph.edges[0].local_interface, Some("mgmt".parse().unwrap()));
    assert_eq!(graph.edges[0].remote_node, "customer-serial".to_owned().into());
    assert_eq!(graph.edges[0].remote_interface, Some("ether4_WAN".parse().unwrap()));
    assert_eq!(graph.edges[0].confidence, 80);
}

#[test]
fn graph_ignores_routes_that_are_not_explicitly_active() {
    let mut core = snapshot("10.100.0.208", "core", "core-serial", []);
    core.ip.addresses.data = vec![address("10.100.0.208/24", "mgmt")];
    core.ip.routes.data = vec![
        Route {
            dst_address: Some("10.10.10.0/24".parse().unwrap()),
            immediate_gw: Some("10.100.0.147%mgmt".parse().unwrap()),
            active: None,
            connect: Some(false),
            disabled: Some(false),
            ..Route::default()
        },
        Route {
            dst_address: Some("10.10.20.0/24".parse().unwrap()),
            immediate_gw: Some("10.100.0.148%mgmt".parse().unwrap()),
            active: Some(false),
            connect: Some(false),
            disabled: Some(false),
            ..Route::default()
        },
        Route {
            dst_address: Some("10.10.30.0/24".parse().unwrap()),
            immediate_gw: Some("10.100.0.149%mgmt".parse().unwrap()),
            active: Some(true),
            inactive: Some(true),
            connect: Some(false),
            disabled: Some(false),
            ..Route::default()
        },
        Route {
            dst_address: Some("10.10.40.0/24".parse().unwrap()),
            immediate_gw: Some("10.100.0.150%mgmt".parse().unwrap()),
            active: Some(true),
            connect: Some(false),
            disabled: Some(true),
            ..Route::default()
        },
    ];
    let customer1 = snapshot("10.100.0.147", "customer1", "customer-serial-1", []);
    let customer2 = snapshot("10.100.0.148", "customer2", "customer-serial-2", []);
    let customer3 = snapshot("10.100.0.149", "customer3", "customer-serial-3", []);
    let customer4 = snapshot("10.100.0.150", "customer4", "customer-serial-4", []);

    let snapshots = vec![core, customer1, customer2, customer3, customer4];
    let graph = build_graph(snapshots, []);

    assert!(graph.edges.is_empty());
}
