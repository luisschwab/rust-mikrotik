// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

#[tokio::test]
async fn dhcp_client_physical_response() {
    let row = replay::<DhcpClient>("/ip/dhcp-client/print", &[(".about", "Example diagnostic")]).await;
    assert!(row.about.is_some());
}

#[tokio::test]
async fn dhcp_lease_physical_response() {
    let row = replay::<DhcpLease>(
        "/ip/dhcp-server/lease/print",
        &[
            ("always-broadcast", "true"),
            ("comment", "example"),
            ("src-mac-address", "02:00:00:00:00:01"),
            ("use-src-mac", "true"),
        ],
    )
    .await;
    assert!(row.src_mac_address.is_some());
}

#[tokio::test]
async fn dhcp_server_physical_response() {
    let row = replay::<DhcpServer>(
        "/ip/dhcp-server/print",
        &[
            (".about", "No IP address on interface"),
            ("dhcp-option-set", "example"),
            ("invalid", "true"),
            ("name", "example-dhcp"),
            ("relay", "192.0.2.1"),
        ],
    )
    .await;
    assert_eq!(row.about.as_deref(), Some("No IP address on interface"));
    assert_eq!(row.invalid, Some(true));
}

#[tokio::test]
async fn dhcp_server_network_physical_response() {
    let row = replay::<DhcpServerNetwork>(
        "/ip/dhcp-server/network/print",
        &[
            ("dhcp-option", "option-66"),
            ("dhcp-option-set", "example"),
            ("ntp-server", "192.0.2.1,192.0.2.2"),
        ],
    )
    .await;
    assert_eq!(row.dhcp_option, ["option-66"]);
}

#[tokio::test]
async fn dns_cache_entry_physical_response() {
    let row = replay::<DnsCacheEntry>(
        "/ip/dns/cache/print",
        &[
            ("data", "192.0.2.1"),
            ("name", "example.test"),
            ("static", "true"),
            ("type", "A"),
        ],
    )
    .await;
    assert_eq!(row.static_entry, Some(true));
}

#[tokio::test]
async fn firewall_connection_physical_response() {
    let row = replay::<FirewallConnection>(
        "/ip/firewall/connection/print",
        &[
            ("connection-mark", "example"),
            ("connection-type", "example"),
            ("icmp-code", "0"),
            ("icmp-id", "21834"),
            ("icmp-type", "8"),
        ],
    )
    .await;
    assert!(row.icmp_code.is_some());
}

#[tokio::test]
async fn firewall_rule_physical_response() {
    let row = replay::<FirewallRule>(
        "/ip/firewall/nat/print",
        &[
            (".about", "Example diagnostic"),
            ("connection-mark", "example"),
            ("dst-address-type", "example"),
            ("hotspot", "example"),
            ("hw-offload", "true"),
            ("icmp-options", "0:0"),
            ("jump-target", "example"),
            ("limit", "5,2:packet"),
            ("log-prefix", "example"),
            ("new-dscp", "46"),
            ("new-packet-mark", "example"),
            ("new-priority", "1"),
            ("packet-mark", "example"),
            ("src-address-type", "example"),
        ],
    )
    .await;
    assert!(row.about.is_some());
    assert!(row.log_prefix.is_some());
}

#[tokio::test]
async fn hotspot_profile_physical_response() {
    let row = replay::<HotspotProfile>(
        "/ip/hotspot/profile/print",
        &[
            ("nas-port-type", "example"),
            ("radius-accounting", "true"),
            ("radius-interim-update", "received"),
            ("radius-mac-format", "example"),
        ],
    )
    .await;
    assert!(row.nas_port_type.is_some());
}

#[tokio::test]
async fn ip_cloud_physical_response() {
    let row = replay::<IpCloud>(
        "/ip/cloud/print",
        &[
            ("dns-name", "example.sn.mynetname.net"),
            ("status", "updated"),
            ("warning", "Router is behind a NAT"),
        ],
    )
    .await;
    assert_eq!(row.dns_name.as_deref(), Some("example.sn.mynetname.net"));
}

#[tokio::test]
async fn ipsec_policy_physical_response() {
    let row = replay::<IpsecPolicy>("/ip/ipsec/policy/print", &[("ph2-state", "example")]).await;
    assert!(row.ph2_state.is_some());
}

#[tokio::test]
async fn ipv6_address_physical_response() {
    let row = replay::<Ipv6Address>(
        "/ipv6/address/print",
        &[("comment", "example"), ("from-pool", "example")],
    )
    .await;
    assert!(row.comment.is_some());
}

#[tokio::test]
async fn ipv6_route_physical_response() {
    let row = replay::<Ipv6Route>(
        "/ipv6/route/print",
        &[
            ("check-gateway", "example"),
            ("gateway-status", "example"),
            ("ospf", "true"),
            ("ospf-metric", "11"),
            ("ospf-type", "example"),
        ],
    )
    .await;
    assert!(row.gateway_status.is_some());
}

#[tokio::test]
async fn neighbor_physical_response() {
    let row = replay::<Neighbor>("/ip/neighbor/print", &[("running", "example")]).await;
    assert!(row.running.is_some());
}

#[tokio::test]
async fn neighbor_discovery_settings_physical_response() {
    let row =
        replay::<NeighborDiscoverySettings>("/ip/neighbor/discovery-settings/print", &[("lldp-poe-power", "true")])
            .await;
    assert!(row.lldp_poe_power.is_some());
}

#[tokio::test]
async fn route_physical_response() {
    let row = replay::<Route>(
        "/ip/route/print",
        &[
            ("check-gateway", "example"),
            ("ospf", "true"),
            ("ospf-metric", "11"),
            ("ospf-type", "example"),
            ("routing-mark", "customer-table"),
        ],
    )
    .await;
    assert_eq!(row.routing_mark.unwrap().to_string(), "customer-table");
}

#[tokio::test]
async fn vrf_physical_response() {
    let row = replay::<Vrf>("/ip/vrf/print", &[("comment", "example")]).await;
    assert!(row.comment.is_some());
}

#[tokio::test]
async fn bgp_connection_physical_response() {
    let row = replay::<BgpConnection>(
        "/routing/bgp/connection/print",
        &[
            (".about", "Example diagnostic"),
            ("cisco-vpls-nlri-len-fmt", "example"),
            ("listen", "true"),
            ("local.address", "192.0.2.1"),
            ("multihop", "true"),
            ("remote.port", "179"),
            ("templates", "example"),
            ("use-bfd", "true"),
        ],
    )
    .await;
    assert!(row.about.is_some());
}
