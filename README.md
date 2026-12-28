<div align="center">
    <h1>Rust MikroTik</h1>
</div>

<div align="center">
    <img src="./assets/image/rust-mikrotik.png" width="300" />
    <p>A suite of Rust crates for simulating, interacting and managing MikroTik™ devices</p>
</div>

<div align="center">

[![rustc][rustc-badge]][rustc-url]
[![license-mit-apache][license-badge]][license-url]
[![rust][rust-badge]][rust-url]
[![simulation][simulation-badge]][simulation-url]
[![codecov][coverage-badge]][coverage-url]

</div>

[rustc-badge]: https://img.shields.io/badge/rustc-1.95.0%2B-orange.svg?label=MSRV
[rustc-url]: https://blog.rust-lang.org/2026/04/16/Rust-1.95.0/
[license-badge]: https://img.shields.io/badge/License-MIT%2FApache--2.0-red.svg
[license-url]: https://github.com/luisschwab/rust-mikrotik/blob/master/LICENSE-MIT
[rust-badge]: https://github.com/luisschwab/rust-mikrotik/actions/workflows/rust.yml/badge.svg
[rust-url]: https://github.com/luisschwab/rust-mikrotik/actions/workflows/rust.yml
[simulation-badge]: https://github.com/luisschwab/rust-mikrotik/actions/workflows/simulation.yml/badge.svg
[simulation-url]: https://github.com/luisschwab/rust-mikrotik/actions/workflows/simulation.yml
[coverage-badge]: https://img.shields.io/codecov/c/github/luisschwab/rust-mikrotik/master?label=Coverage
[coverage-url]: https://codecov.io/github/luisschwab/rust-mikrotik

> [!NOTE]
> This project is independent of, and has no affiliation with [_SIA Mikrotīkls_](https://mikrotik.com/).

# Crates

The client converts RouterOS binary replies into typed rows. The crawler collects those rows into
snapshots and builds a network graph. The QEMU runner starts disposable CHR routers for testing,
and the audit crate compares their replies with the models.

- [Connect with a private CA](./mikrotik-client/README.md#private-certificate-authorities)
- [Crawl a network or a local scenario](./doc/CRAWLING.md)
- [Run a schema audit](./doc/ROUTEROS_API_DISCOVERY.md) and [review coverage](./doc/CHR_COVERAGE_PROGRESS.md)
- [Set up the workspace and run checks](./CONTRIBUTING.md)

| Crate                                            | Description                                                        |
| :----------------------------------------------- | :----------------------------------------------------------------- |
| [`mikrotik-audit`](./mikrotik-audit)             | RouterOS schema audit, CHR coverage and offline replay             |
| [`mikrotik-client`](./mikrotik-client)           | Binary RouterOS API client for MikroTik devices                    |
| [`mikrotik-common`](./mikrotik-common)           | Shared utilities for `rust-mikrotik`'s crates                      |
| [`mikrotik-crawler`](./mikrotik-crawler)         | MikroTik network crawler and snapshot collector                    |
| [`mikrotik-graphviz`](./mikrotik-graphviz)       | Graphviz constructor and exporter for MikroTik device snapshots    |
| [`mikrotik-meta`](./mikrotik-meta)               | Re-exports runtime crates                                          |
| [`mikrotik-proto2`](./mikrotik-proto2)           | Sans-IO protocol implementation for MikroTik's RouterOS binary API |
| [`mikrotik-qemu-runner`](./mikrotik-qemu-runner) | QEMU-powered MikroTik CHR simulation harness                       |
| [`mikrotik-types`](./mikrotik-types)             | Versionless data models for MikroTik's API                         |

## Minimum Supported Rust Version

This set of libraries should compile with any combination of features on
[Rust 1.95.0](https://blog.rust-lang.org/2026/04/16/Rust-1.95.0/).

Run `just test-msrv` from the workspace root to test with the minimum supported dependencies.

## License

The [protocol crate](./mikrotik-proto2/LICENSE) uses AGPL-3.0-only. The other crates are licensed under either of

- Apache License, Version 2.0, ([LICENSE-APACHE](LICENSE-APACHE) or <https://www.apache.org/licenses/LICENSE-2.0>)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or <https://opensource.org/licenses/MIT>)
at your option.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in the work by you, as defined in the Apache-2.0
license, shall be dual licensed as above, without any additional terms or
conditions.
