# mikrotik-crawler

[![crates.io][crates-io-badge]][crates-io-url]
[![docs.rs][docs-rs-badge]][docs-rs-url]
[![license-mit-apache][license-badge]][license-url]

[crates-io-badge]: https://img.shields.io/crates/v/mikrotik-crawler.svg
[crates-io-url]: https://crates.io/crates/mikrotik-crawler
[docs-rs-badge]: https://img.shields.io/badge/docs.rs-mikrotik--crawler-blue
[docs-rs-url]: https://docs.rs/mikrotik-crawler
[license-badge]: https://img.shields.io/badge/License-MIT%2FApache--2.0-red.svg
[license-url]: https://github.com/luisschwab/rust-mikrotik/blob/master/LICENSE-MIT

Read-only RouterOS discovery and snapshot collection. See the [crawl guide](../doc/CRAWLING.md)
for one-shot and continuous collection, recovery and graph interpretation.

This crate keeps a target registry in memory, refreshes `CollectedSnapshot` values
with Tokio background tasks, and emits snapshot events for observers.

State and update events share immutable snapshots through `Arc<CollectedSnapshot>`.
One-shot reports and continuous snapshot events carry the same `TargetFailure`.
It includes the failure `kind`, a diagnostic (`error`), and the API `command` when known.
Older reports without a kind load as `Other`.

The crawler retries only transient network failures. One-shot crawls use
`--connect-retries` additional attempts with exponential backoff. Continuous crawls
back off between passes. Correct permanent failures such as `TlsCertificate`,
`TlsHandshake`, `InvalidCredentials` or `PermissionDenied` before calling
`CrawlerHandle::retry_target(address)`. Use `upsert_target` to change credentials.

Read `CrawlerHandle::projection().await.statuses` for each address's `TargetStatus`.
A retry schedule exposes the consecutive failure count and `remaining()` delay.
Subscribe to `SnapshotEvent::StatusChanged` to track recovery. Removing a target
forgets its snapshots and retry state. Discovery may add it again.

The default `cli` feature builds the live crawler binary. Library consumers can
set `default-features = false` to omit argument parsing, signal handling and file
logging. Enable `qemu` for the CLI with local scenarios. Both `just crawl` and
`just crawler-scenario` select it automatically.

The CLI accepts IP addresses with explicit ports, such as `--seed 192.0.2.1:8729`.
API-SSL verifies the certificate against the target IP by default. For a private CA,
pass `--ca-cert ./router-ca.pem` with a PEM bundle or a single DER certificate.
Both modes read the file once at startup and trust those CAs alongside Mozilla's roots.
Each router certificate must include its target IP in the subject alternative names.
To exclude public roots, supply `--ca-cert-only` along with `--ca-cert`.

```sh
crawler --seed 192.0.2.1:8729 --user observer --ca-cert ./router-ca.pem --ca-cert-only
```

Both CA modes require API-SSL and conflict with `--insecure-tls`.

Use `--insecure-tls` only on isolated lab networks. `--allow-plaintext-fallback` permits plaintext login
only after a refused TCP connection, never after TLS or authentication failure.
Use `--protocol api` for plaintext CHR scenarios.

`CrawlerService::start(config)` validates intervals and timeouts before spawning workers.
Monitor `completed()` alongside your shutdown signal to catch worker failures.

See [mikrotik-audit](../mikrotik-audit) for CHR evidence collection and replay.
