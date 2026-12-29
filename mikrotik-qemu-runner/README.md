# mikrotik-qemu-runner

[![crates.io][crates-io-badge]][crates-io-url]
[![docs.rs][docs-rs-badge]][docs-rs-url]
[![license-mit-apache][license-badge]][license-url]
[![simulation][simulation-badge]][simulation-url]

[crates-io-badge]: https://img.shields.io/crates/v/mikrotik-qemu-runner.svg
[crates-io-url]: https://crates.io/crates/mikrotik-qemu-runner
[docs-rs-badge]: https://img.shields.io/badge/docs.rs-mikrotik--qemu--runner-blue
[docs-rs-url]: https://docs.rs/mikrotik-qemu-runner
[license-badge]: https://img.shields.io/badge/License-MIT%2FApache--2.0-red.svg
[license-url]: https://github.com/luisschwab/rust-mikrotik/blob/master/LICENSE-MIT
[simulation-badge]: https://github.com/luisschwab/rust-mikrotik/actions/workflows/simulation.yml/badge.svg
[simulation-url]: https://github.com/luisschwab/rust-mikrotik/actions/workflows/simulation.yml

Rust-first QEMU-powered MikroTik CHR simulation harness.

The `version-stress-test.toml` scenario applies a shared configuration suite to
every cataloged CHR release. Its `common`, `v6`, and `v7` bootstrap profiles cover
system settings, users, bridges, VLANs, tunnels, DHCP, DNS, firewall actions,
IPsec, PPP, hotspot, queues, SNMP, certificates, and tools. The version-specific
profiles use legacy BGP peers on v6 and add IPv6, WireGuard, VRFs, routing tables,
and BGP connections on v7. Enabled, disabled, static, timed, list-valued, and
action-specific settings exercise different API response shapes.

Run `just scenario version_stress_test_scenario` from the workspace root.
The test runs up to 16 guests at a time, locally and in CI. The first batch
keeps the linked routers together. Each batch shuts down before the next starts.

Within a batch, the test uses the smaller of `max_parallel_boots = 16` and the
number of CPUs available to the process. This limits concurrent image preparation,
disk setup, isolated device-mode activation, boots through API login, bootstrap
sequences, and API checks. A four-CPU runner boots up to four guests at once.
The checks on each router still run in order.

Commands on each router run in manifest order. Leave `max_parallel_boots` at its
default of 1 when a router needs another router's bootstrap to finish first.

Profiles are named command arrays under `[bootstrap_profiles]`. A router's
`profiles = ["common", "v7"]` expands those arrays in order, before its own
`bootstrap` commands. Unknown profile names and failed bootstrap commands stop
the run. Shared fixtures use `audit-` names and virtual interfaces so that they
also work when the crawler boots each version independently.

Disposable storage fixtures can request `owned_disks_mib = [64, 64]` in a
router entry. Each capacity must be 64–1,024 MiB, with at most four disks.
The runner creates fresh blank images in its ignored run directory, never
accepts host media paths, and keeps those images across guest reboots.
`owned_disk_bus = "nvme"` selects independent NVMe controllers; SATA remains
the default. Both layouts reserve their PCI slots and preserve boot ordering.
Guest-visible serials are `audit-data-0`, `audit-data-1`, and so on; select
these serials before destructive guest storage operations. Native storage
fixtures are still being validated; see [CHR coverage progress](../doc/CHR_COVERAGE_PROGRESS.md).

The focused storage auditor uses distinct 64/96 MiB disks. v7 identifies the
owned serials and capacities; v6 requires exactly two matching emulated SATA
rows with distinct configured capacities and IDs. It verifies the resulting
filesystem and an unchanged peer before recording command execution. Run all
catalog releases locally with `just chr-storage-audit /tmp/chr-storage.json`.
The auditor supports `--version`, `--jobs 1..4`, and fingerprinted checkpoints;
failed attempts remain saved and are retried instead of treated as complete.
Read benchmarks default to `--pattern random`; `--pattern sequential` reproduces
the separate native failure cases. Checkpoints include the selected pattern.
Each owned storage contract runs independently after formatting, preserving
successful monitor, counter-reset and alias evidence beside benchmark failures.
Use `--contract trim` or `--contract eject-scan` to omit unrelated operations and
read benchmarks. The selected contract has its own checkpoint identity.
The recipe accepts the contract as its optional second argument, for example
`just chr-storage-audit /tmp/chr-eject.json eject-scan`. Its separate
`target/chr-audit` build directory preserves native audit artifacts across MSRV
verification. Runtime `.chr-cache` reports do not invalidate source checkpoints.
Trim assertions poll actual discard counters because the native operation is
asynchronous; only the fourteen catalog releases with observed support include
the trim stress profile. Owned qcow2 disks forward discard into their private
images, with explicit SATA discard granularity.

The stress scenario requests distinct media on every release. v7 disk progress
steps can opt into `sample = { seconds = 20, max_rows = 8 }`: the client sends
tagged cancellation when its own bound is reached. `expect` can combine
`count = 1, at_least = true` with `positive_fields = ["bytes", "iops", "rate"]`
to require actual I/O from matching samples. Sampling is bounded to 1–30 seconds
and 1–1,024 rows and is accepted only for disk test/monitor commands. Ordinary
assertions keep exact row counts. Read-only print polling strictly decodes every
native frame and retains field-name metadata from all validated polls.

`audit_bootstrap <manifest.toml> <output.json>` validates extracted asserted
profiles without collecting unrelated endpoints. `inspect_owned_storage` captures
one-shot monitoring and a bounded read diagnostic on the blank peer; it accepts
only a fresh v7 manifest with distinct 64/96 MiB disks. Native benchmark failures
remain tracked in the coverage progress file, rather than counted as success.

Run the populated version audit from the workspace root:

```sh
cargo run -p mikrotik-audit --example schema_audit -- \
  --manifest mikrotik-qemu-runner/scenarios/version-stress-test.toml \
  --output /tmp/routeros-version-audit.json
```

The report detects unmodeled fields, incompatible field values, and missing row
evidence for modeled menus populated with `add` or `set`. A successful empty
response cannot satisfy that last check. `just schema-audit` also checks the
representative linked configuration fixtures against the field baseline; update
the baseline only after inspecting newly observed data.

This suite covers configuration responses rather than every possible RouterOS
state. Hardware-specific Wi-Fi, LTE, switch-chip and sensor data require physical
fixtures. Established BGP sessions, active VPN clients and traffic-derived data
need live peers or traffic. Stock v6 CHR images disable the optional IPv6 package,
which needs a separate enable/reboot fixture. Menus without a response model do
not count toward schema coverage. The linked scenarios supplement these isolated
configuration fixtures.

Run the long catalog BGP peer regression with
`just chr-peers bgp /tmp/chr-bgp-matrix.json`. It strictly decodes established
sessions, active learned routes, and populated advertisements from both owned
peers; checks refresh/resend counters and v6 all-peer controls; and verifies v7
stop/clear recovery plus saved-advertisement file creation and removal.
For a focused run, use the `audit_throughput_peers` example with `--mode bgp`
and repeated `--version` options. Other peer modes are `throughput`,
`traffic-generator`, `diagnostics`, `dhcp`, and `dhcpv6`. The long DHCP matrix is
`just chr-peers dhcp /tmp/chr-dhcp-matrix.json`; it checks bound options, active
lease ownership, renewed lifetime, release/rebinding, and static conversion.
The DHCPv6 equivalent is `just chr-peers dhcpv6 /tmp/chr-dhcpv6-matrix.json`;
it activates the installed v6 IPv6 package on the owned guests and requires
matching delegated prefixes, dynamic pools, bindings, routes, and control effects.

Run the disposable software API regressions with `just software-api`. These
tests send IPv4/IPv6 traffic over linked CHRs and strictly decode dynamic ARP
and neighbor rows; require an established BGP session; round-trip comments
containing whitespace, commas, equals signs and Unicode while checking an
invalid argument is rejected; sample `/interface/listen` with a row/deadline
bound and tagged `/cancel`; and reboot a guest before checking that the API and
configured identity recover. The suite also compares typed binary API rows to
RouterOS REST on the same guest for identity and a configured bridge. The
linked fixtures currently use RouterOS 7.23.1. They are ignored during
ordinary `just test` because they start QEMU.
The command inventory reports populated and empty reads separately, and counts
assertions independently from successful fixture calls.

For a complete command-tree inventory and explicit command/field exercise gaps,
run `just schema-discover /tmp/routeros-api-coverage.json`. See
[the CHR audit guide](../doc/ROUTEROS_API_DISCOVERY.md) for report checks and replay.

The owned `throughput-peers.toml` topology supports a separate sequential catalog
matrix: `just schema-throughput-peers /tmp/chr-throughput-peers.json`. It requires
all speed-test phases and four measured rates, observes populated TCP/UDP server
sessions concurrently with finite traffic, and checks those sessions disappear
after completion. Reports keep field names and verification results. Run this
long matrix for PR verification; focused releases can be selected with repeated
`--version` arguments to the `audit_throughput_peers` example in `mikrotik-audit`.

The traffic-generator variant runs with `just schema-traffic-peers /tmp/chr-traffic-peers.json`.
It activates device mode on owned v7 clients, sends finite low-rate traffic across
the private peer link, strictly decodes populated statistics, verifies start/stop
state, and compares stopped counters with scalar getters. Histogram getters that
return no scalar remain explicit failures. Select a focused subset with the
`audit_throughput_peers` example in `mikrotik-audit` by passing
`--mode traffic-generator` and repeated `--version` arguments.

## Local QKD KME fixture

The [Rust KME](src/qkd_runtime/kme/mod.rs) runs inside the QEMU runner.
It serves the status, key generation, and lookup operations from
[ETSI GS QKD 014](https://www.etsi.org/deliver/etsi_gs/QKD/001_099/014/01.01.01_60/gs_qkd014v010101p.pdf)
on a dynamically allocated IPv4 loopback port. Its deterministic keys are test
data only. The fixture requires OpenSSL on the host for certificate generation.

Each guest gets a private CA, a server certificate for the guest's management
host address and `audit-owned-kme`, and a client certificate for
`audit-owned-sae`. The server requires mutual TLS and accepts only the exact
client certificate issued for that guest. Requests must target
`audit-owned-peer-sae` and may include `audit-owned-additional-sae`.

The in-memory request ledger contains only the HTTP method, operation, requested
key count and size, and additional-SAE count. Only authenticated requests reach
the ledger. The runner shuts down the listener and connections and removes
the temporary certificate directory at the end of the audit.

Run the legacy QKD catalog sequentially from the workspace root with

```sh
cargo rbmt with --toolchain stable --lockfile recent -- \
    cargo run --locked -p mikrotik-qemu-runner --example audit_qkd_tls -- \
    mikrotik-qemu-runner/scenarios/qkd-tls.toml
```

For a focused audit, use the
[`audit_owned_regressions` example](../mikrotik-audit/examples/audit_owned_regressions.rs)
in `mikrotik-audit`. Select `--mode qkd-tls` or `--mode qkd-provider`, pass a
single-guest manifest, and specify each supported release with `--version`.
Both audits compare private responses and verify guest cleanup. A legacy QKD
reset preserves the cumulative received-key counter. Fixture unit tests alone
do not establish native CHR coverage.

## Scenario regression assertions

Bootstrap profiles may mix command strings with checked read commands:

```toml
[bootstrap_profiles]
regression = [
  "/interface/bridge/add name=fixture protocol-mode=none",
  { command = "/interface/bridge/print", expect = { select = { name = "fixture" }, count = 1, fields = [".id"], values = { disabled = "false" } } },
  "/interface/bridge/disable numbers=fixture",
  { command = "/interface/bridge/print", expect = { select = { name = "fixture" }, count = 1, values = { disabled = "true" } } },
  "/interface/bridge/remove numbers=fixture",
  { command = "/interface/bridge/print", expect = { select = { name = "fixture" }, count = 0 } },
]
```

Selectors match exact wire values. `count` is the exact number of matching rows;
`fields` requires presence on every selected row, `absent_fields` requires omission,
`values` requires equality, and `different_values` requires a present field whose
value differs from the given value. This allows reset checks across releases with
different defaults. An absent field differs from an empty or false
value. Required and absent fields cannot overlap.
A zero-row assertion cannot also claim field/value evidence. Failures stop that
guest and identify the router, command, and failing field without showing values.
Assertions run whenever the scenario is bootstrapped, including schema audits.
CSR generation, certificate import, SCEP OTP generation, finite ping, traceroute,
flood ping, fetch, identity/note/DNS/proxy, and OVPN/PPPoE/VPLS print replies also undergo
strict typed decoding during bootstrap. This uses the actual reply and rejects
unknown fields without issuing the command again. Guests expose field-name-only
metadata through `bootstrap_response_audits()`; schema reports include that
evidence without retaining generated credentials.

When a RouterOS menu requires an internal row ID, use a `target` on a structured
mutation command. The runner selects exactly one row and supplies its `.id` as
`numbers`; zero or multiple matches fail the scenario:

```toml
{ command = "/ip/vrf/set name=fixture-updated", target = { command = "/ip/vrf/print", select = { name = "fixture" } } }
```

Use `attribute_sources` when an API argument must come from a generated row,
such as a SCEP one-time password:

```toml
{ command = "/certificate/add-scep template=fixture scep-url=http://127.0.0.1/scep/audit", attribute_sources = [{ argument = "challenge-password", command = "/certificate/scep-server/otp/print", select = { used = "false", expired = "false" }, field = "password" }] }
```

Each source must select exactly one row from a finite `/print` command. The
runner passes the field value directly as a binary API argument; it does not
insert the value into command text or save it in configuration. Missing or
ambiguous rows, missing fields, duplicate source arguments, and conflicts with
constant arguments fail the scenario. Source selector values are hidden in debug
output.

Structured commands also accept `attributes = { source = ":delay 100ms" }` for
values containing spaces. This keeps the legacy command string format available
for simple attributes.

For asynchronous state, a checked `print` can set `within_seconds = 30`. The
runner polls that read until the complete assertion passes or the deadline
expires. Mutating commands cannot opt into polling. Certificate fixtures use
this to wait for signing before attempting dependent commands.

The version stress scenario includes temporary-object mutation sequences on
all catalog versions, plus permanent field variants for typed collection. The
`roundtrip` profile is shared by v6 and v7; `roundtrip_v7` covers newer interface
and routing menus. Hardware-only cases remain outside this CHR matrix.

For isolated owned guests, `power_cycle()` restarts the same overlay and ports,
waits for API readiness, and does not replay bootstrap commands. Existing API
clients must be replaced. The manifest option `activate_traffic_generation = true`
confirms the v7 device-mode update before bootstrap; v6 rejects this option.
Linked scenarios prepare activation on an isolated boot of each requested overlay.
Only an update that was actually sent and verified produces command evidence.

Read exact public CLI syntax from one locally owned guest with an explicit
single-router manifest:

```sh
cargo rbmt -p mikrotik-qemu-runner run -- run --example inspect_command_grammar -- \
  mikrotik-qemu-runner/scenarios/menu-batch.toml \
  interface,wifi,access-list,unset,value-name \
  interface,wifi,provisioning,unset,value-name
```

The example accepts additional comma-separated console paths, checks each
native metadata row against `ConsoleSyntax`, and prints the original rows as
JSONL. Each syntax query has a ten-second deadline. The manifest selects the
release and supplies any bootstrap configuration. V6 has no `/console/inspect`;
its grammar audit uses the existing local-console completion workflow.
