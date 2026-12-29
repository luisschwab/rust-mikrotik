# Crawling a RouterOS network

The [crawler](../mikrotik-crawler/README.md) reads RouterOS snapshots and builds a topology from
device, interface and routing data. To try a one-shot crawl on local QEMU guests, run these commands
from the workspace root.

```sh
just qemu-deps
just crawl
```

The default [ISP scenario](../mikrotik-qemu-runner/scenarios/isp-network.toml) uses forwarded API
ports. Pass a different scenario with `just crawl PATH`. For live networks, use read-only
credentials and seed each owned router that neighbor discovery cannot reach. The CLI accepts
repeated `--seed IP:PORT` arguments.

## Connecting to a router

API-SSL verifies the target IP against the certificate's subject alternative names. For a private
CA, pass a PEM bundle or DER certificate with `--ca-cert`. Add `--ca-cert-only` to exclude public
roots. Both options apply to every router in a crawl. See the [client guide](../mikrotik-client/)
for the equivalent Rust APIs.

```sh
cargo rbmt with --toolchain stable --lockfile recent -- \
    cargo run --locked -p mikrotik-crawler --bin crawler -- \
    --seed 192.0.2.1:8729 --user observer --ca-cert ./router-ca.pem --ca-cert-only
```

The CLI accepts a password with `--password`. Command-line arguments can appear in process listings
and shell history. Use the library to supply credentials in memory. Reserve `--insecure-tls` for
isolated labs. The optional `--allow-plaintext-fallback` permits plaintext login only after a TCP
refusal. A TLS or authentication failure ends the attempt.

## How a one-shot crawl expands

Seeds start at depth zero. Each successful snapshot supplies MikroTik neighbors from `/ip/neighbor`.
The crawler filters by address family, skips known targets and resolves management addresses through
`TargetResolver`. Discovered targets inherit credentials from the router that reported them.

- `--max-depth` stops further expansion while retaining the last router's neighbor rows.
- `--max-devices` caps collected devices. `--max-concurrency` limits simultaneous jobs.
- `--connect-retries` allows one extra attempt by default for refusals, resets, timeouts and
  unreachable networks. Delays start at 250 ms and double up to five seconds.

Inspect `CrawlReport.failed_targets` for seed and neighbor failures. A successful crawl can still
have incomplete snapshots. Check endpoint errors before treating a row as absent.

## Continuous collection and recovery

Use `--mode continuous` for periodic collection. The default discovery interval is 30 seconds and
the snapshot interval is 60 seconds. A service projection reports each address's `TargetStatus`.

| Status | Meaning |
| :--- | :--- |
| `Pending` | A registered or manually resumed target awaits collection. |
| `Healthy` | The latest collection succeeded. |
| `Retrying` | The schedule gives the consecutive failure count and remaining delay. |
| `Paused` | Collection stops until the operator intervenes. |

Timeouts and resets start a one-minute delay. Refusals and unreachable networks start at five
minutes. Repeated failures of the same kind double the delay up to 15 minutes. Collection resumes
on the first eligible pass. Repeated timeouts also increase the connection and command limits
independently up to 30 seconds, preserving higher configured limits.

Other failures pause the target. After correcting a server-side problem, call
`CrawlerHandle::retry_target(address)`. Use `upsert_target` to replace credentials or restart the
service to load a new trust policy. Removing a target drops its snapshots and retry state.
Discovery can register it again. A stale collection cannot overwrite a newer registration.

Subscribe to `SnapshotEvent::StatusChanged` for transitions. On a missed event, read
`CrawlerHandle::projection()` to recover the latest statuses and failures. A `TargetFailure`
includes a category, diagnostic and the command when available.

## Reading the graph

Collected nodes carry snapshots. Inferred nodes retain only observed details, such as an unreachable
neighbor's address or an external BGP peer's identity.

| Link evidence | How to interpret it |
| --- | --- |
| Interface prefix | Devices share a non-bridge subnet (IPv4 /29–/31 or IPv6 /126–/127). |
| Route | An active, enabled, non-connected route points to a known next hop. |
| BGP | An enabled peer maps to a collected router or an inferred external node. |
| Wireless | Registration rows identify active radio associations. |
| Fallback | A neighbor anchors an isolated node without proving a routed link. |

For routes, check `immediate-gw` before `gateway`. For BGP, verify the session state separately.

The renderer combines reciprocal evidence into one visual edge. When a link looks wrong, check both
endpoints' prefixes, scoped gateways and session state. A shared management /24 alone does not
create a point-to-point link.

For a missing route, check whether its next hop resolves to another node. For a missing wireless
link, inspect registration rows on both devices. For a missing BGP router, seed its management
address explicitly. An inferred peer alone does not supply its routing table.

## Inspecting output

The CLI prints artifact paths and target failures. Use `--outdir` to choose a directory. Inspect
`topology.dot` for graph structure and `topology.interactive.html` for node and link details. If a
device is missing, check the seed list, depth, address family and API reachability before debugging
the renderer.

By default, the CLI writes timestamped runs under `mikrotik-crawler/src/bin/runs/live` or
`mikrotik-crawler/src/bin/runs/scenario`. The `latest` symlink points to the most recent run.
Graphviz renders SVG and interactive HTML from DOT. Use `--png` for a PNG export. Treat the
artifacts as private network data even when passwords have been redacted.
