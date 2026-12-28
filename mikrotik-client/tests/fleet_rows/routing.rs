// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

#[tokio::test]
async fn bgp_peer_physical_response() {
    let row = replay::<BgpPeer>(
        "/routing/bgp/peer/print",
        &[
            ("in-filter", "example"),
            ("out-filter", "example"),
            ("tcp-md5-key", "example-secret"),
            ("ttl", "default"),
            ("as4-capability", "true"),
            ("refresh-capability", "true"),
            ("keepalive-time", "1m"),
            ("local-address", "192.0.2.1"),
            ("remote-id", "192.0.2.2"),
            ("remote-hold-time", "3m"),
            ("state", "established"),
            ("uptime", "1w2d"),
            ("used-hold-time", "3m"),
            ("used-keepalive-time", "1m"),
            ("prefix-count", "12"),
            ("updates-received", "100"),
            ("updates-sent", "90"),
            ("withdrawn-received", "2"),
            ("withdrawn-sent", "1"),
            ("update-source", "example"),
        ],
    )
    .await;
    assert_eq!(row.ttl, Some(BgpTtl::Default));
}

#[tokio::test]
async fn bgp_template_physical_response() {
    let row = replay::<BgpTemplate>(
        "/routing/bgp/template/print",
        &[
            ("disabled", "false"),
            ("inactive", "true"),
            ("output.network", "example"),
            ("output.redistribute", "example"),
            ("router-id", "192.0.2.1"),
        ],
    )
    .await;
    assert!(row.disabled.is_some());
}

#[tokio::test]
async fn routing_id_physical_response() {
    let row = replay::<RoutingId>("/routing/id/print", &[("disabled", "false"), ("id", "192.0.2.1")]).await;
    assert!(row.disabled.is_some());
}

#[tokio::test]
async fn routing_route_physical_response() {
    let row = replay::<RoutingRoute>(
        "/routing/route/print",
        &[
            ("check-gateway", "example"),
            ("ospf", "true"),
            ("ospf.metric", "11"),
            ("ospf.tag", "0"),
            ("ospf.type", "example"),
            ("pref-src", "192.0.2.1"),
        ],
    )
    .await;
    assert!(row.check_gateway.is_some());
}

#[tokio::test]
async fn routing_stats_origin_physical_response() {
    let row = replay::<RoutingStatsOrigin>(
        "/routing/stats/origin/print",
        &[("owner", "1"), ("owner-dead", "false")],
    )
    .await;
    assert!(row.owner.is_some());
}

#[tokio::test]
async fn routing_stats_process_physical_response() {
    let row = replay::<RoutingStatsProcess>("/routing/stats/process/print", &[("retired", "14")]).await;
    assert!(row.retired.is_some());
}

#[tokio::test]
async fn routing_stats_step_physical_response() {
    let row = replay::<RoutingStatsStep>("/routing/stats/step/print", &[("procid", "0")]).await;
    assert!(row.procid.is_some());
}

#[tokio::test]
async fn routing_table_physical_response() {
    let row = replay::<RoutingTable>("/routing/table/print", &[("disabled", "false")]).await;
    assert!(row.disabled.is_some());
}
