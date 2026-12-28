# mikrotik-client

[![crates.io][crates-io-badge]][crates-io-url]
[![docs.rs][docs-rs-badge]][docs-rs-url]
[![license-mit-apache][license-badge]][license-url]

[crates-io-badge]: https://img.shields.io/crates/v/mikrotik-client.svg
[crates-io-url]: https://crates.io/crates/mikrotik-client
[docs-rs-badge]: https://img.shields.io/badge/docs.rs-mikrotik--client-blue
[docs-rs-url]: https://docs.rs/mikrotik-client
[license-badge]: https://img.shields.io/badge/License-MIT%2FApache--2.0-red.svg
[license-url]: https://github.com/luisschwab/rust-mikrotik/blob/master/LICENSE-MIT

Tokio client for the RouterOS binary API.

This crate uses the sans-IO `mikrotik-proto2` protocol implementation with a
Tokio TCP/TLS transport. It exposes raw command execution and typed print
commands that deserialize rows into `mikrotik-types`.

## Protocol Support

The default, `Protocol::ApiSsl` (port 8729), verifies the server name and certificate
chain against Mozilla’s trust roots. Use the DNS name or IP address on the certificate.
For isolated lab routers, `with_tls_policy(TlsPolicy::Insecure)` disables server
authentication. `Protocol::Api` (port 8728) sends credentials and commands in plaintext.

## Private certificate authorities

For a router signed by your own CA, pass the CA's public certificate to the builder.
The router certificate must cover the DNS name or IP address used to connect.

```rust,no_run
use std::fs;

use mikrotik_client::Client;
use mikrotik_client::ClientBuilder;
use mikrotik_client::Protocol;
use mikrotik_client::types::target::Credentials;

# async fn example(credentials: Credentials) -> mikrotik_client::Result<()> {
let ca = fs::read("router-ca.pem")?;
let config = ClientBuilder::new("router.example.test", Protocol::ApiSsl, credentials)
    .with_trusted_ca_pem(&ca)?;
let client = Client::connect(config).await?;
# Ok(())
# }
```

Use `with_trusted_ca_der` for a single DER certificate. By default, adding a CA keeps
Mozilla's public roots. To trust only your own CAs, select `TlsPolicy::VerifyOnly`.

```rust,no_run
use mikrotik_client::ClientBuilder;
use mikrotik_client::Protocol;
use mikrotik_client::TlsPolicy;
use mikrotik_client::TrustedCas;

# fn example(credentials: mikrotik_client::types::target::Credentials) -> mikrotik_client::Result<()> {
let cas = TrustedCas::from_pem(&std::fs::read("router-ca.pem")?)?;
let config = ClientBuilder::new("router.example.test", Protocol::ApiSsl, credentials)
    .with_tls_policy(TlsPolicy::VerifyOnly(cas));
# Ok(())
# }
```

Both `VerifyWith` and `VerifyOnly` check the target name and certificate chain.
Adding more CAs preserves the selected root policy. Calling `with_tls_policy` replaces it.

## Usage

```rust,no_run
use mikrotik_client::ClientBuilder;
use mikrotik_client::Protocol;
use mikrotik_client::Client;
use mikrotik_client::commands;
use mikrotik_client::types::target::Credentials;

# async fn example() -> mikrotik_client::Result<()> {
let client = Client::connect(ClientBuilder::new(
    "router.example.com",
    Protocol::ApiSsl,
    Credentials {
        username: "admin".to_owned(),
        password: Some("password".to_owned()),
    },
))
.await?;

let identity = client.call("/system/identity/print", &[]).await?;
println!("identity rows: {identity:?}");

let interfaces = client
    .print::<mikrotik_client::types::api::interface::Interface>(
        commands::PrintCommand::Interface(commands::interface::Interface::Interface),
    )
    .await?;
println!("interfaces: {}", interfaces.len());
# Ok(())
# }
```

For an account with an empty password, pass `password: Some(String::new())`.
`None` means no password was supplied to the login configuration.

## Typed Print Commands

Typed print calls use command enums instead of stringly-typed inventory:

```rust,no_run
# use mikrotik_client::commands;
# use mikrotik_client::Client;
# async fn example(client: &Client) -> mikrotik_client::Result<()> {
let rows = client
    .print::<mikrotik_client::types::api::system::Resource>(
        commands::PrintCommand::System(commands::system::System::Resource),
    )
    .await?;
println!("resource rows: {}", rows.len());
# Ok(())
# }
```

Use `Client::call` when you need a command that does not yet have a typed
wrapper.

## Logging and Readiness

`Client::connect_once` performs a single attempt using the configured attempt timeout.
Use it when the caller owns the retry budget, as the crawler does.

`Client::connect` retries transient connection failures and logs an optional label from
`ClientBuilder::with_log_label`. The default retry timings are conservative for real
devices. The QEMU runner uses local port-forwarded RouterOS boots.

The integration-heavy behavior is exercised by `mikrotik-qemu-runner`, which runs
real RouterOS CHR images under QEMU.
