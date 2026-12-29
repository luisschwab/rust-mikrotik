# Contributing

Run development commands from the workspace root. The repository uses
[`cargo-rbmt`](https://crates.io/crates/cargo-rbmt) to apply the same tasks to the workspace crates
and `just` as the concise command interface.

## Setup

Use rustup's `cargo` and `rustc` proxies so RBMT can select the compiler. Install the version pinned
in `[workspace.metadata.rbmt]` in the root `Cargo.toml` from the workspace root.

```sh
cargo install cargo-rbmt --version '=0.6.1' --locked
```

For a checkout that must retain its toolchain pins, run `cargo rbmt toolchains`, `just tools`, and
`just qemu-deps`. To also update the stable and nightly pins, run the full setup recipe.

```text
just setup
```

The component recipes can also be run independently:

```text
just toolchains
just tools
just qemu-deps
```

On macOS, `just qemu-deps` installs QEMU through Homebrew. On other hosts it checks for `qemu-img`
and `qemu-system-x86_64`. On NixOS, include `pkgs.qemu` in `environment.systemPackages` or run the
recipes inside `nix-shell -p qemu`.

### Toolchain management

The root `Cargo.toml` defines the MSRV in `workspace.package.rust-version` and pins stable and
nightly in `workspace.metadata.rbmt.toolchains`. Use stable for routine tests, the MSRV for
compatibility checks, and nightly for formatting, linting, and documentation.

## `cargo rbmt`

The primary workspace tasks are:

```text
cargo rbmt fmt
cargo rbmt fmt --check
cargo rbmt lint
cargo rbmt test
cargo rbmt docs
cargo rbmt docs --open
cargo rbmt lock
```

Restrict a task to one crate with `-p`:

```text
cargo rbmt -p mikrotik-crawler test
cargo rbmt -p mikrotik-graphviz lint
```

Use `with` for interactive commands that need a selected toolchain and lockfile with direct terminal
output.

```sh
cargo rbmt with --toolchain stable --lockfile recent -- cargo build
```

### Lockfile management

The root `[workspace.metadata.rbmt.lock]` table declares three lockfiles.

| Lockfile | Purpose |
| :--- | :--- |
| `Cargo-minimal.lock` | Check minimum dependency versions. |
| `Cargo-recent.lock` | Test recent compatible dependencies. |
| `Cargo-maximum.lock` | Check maximum dependency versions. |

Run `just lock` to regenerate all declared lockfiles. To refresh a subset, use
`cargo rbmt lock --lockfiles minimal,recent`. The flag filters each workspace's declared set.

RBMT also discovers independent nested workspaces. To exclude one from lockfile generation, set
`lockfiles = []` in its `[workspace.metadata.rbmt.lock]` table. Ordinary workspace members share the
root configuration.

### Test matrix

Bare `cargo rbmt test` defaults to the oldest configured toolchain and minimum declared lockfile.
Use `just test` for stable Rust with recent dependencies and `just test-msrv` for the minimum
supported versions. Run `just test-all` to exercise all four combinations below.

```text
cargo rbmt test --toolchain msrv --lockfile minimal
cargo rbmt test --toolchain stable --lockfile minimal
cargo rbmt test --toolchain stable --lockfile recent
cargo rbmt test --toolchain stable --lockfile maximum
```

## Justfile recipes

Prefer these recipes for routine work:

| Recipe                         | Purpose                                                        |
| :----------------------------- | :------------------------------------------------------------- |
| `just fmt`                     | Format all workspace crates.                                   |
| `just check`                   | Check formatting, run Clippy, and build documentation.         |
| `just test`                    | Run the feature matrix on stable with recent dependencies.     |
| `just test-msrv`               | Test the MSRV with minimal dependencies.                       |
| `just test-all`                | Run all four toolchain and lockfile combinations.              |
| `just tools`                   | Install pinned development tools.                              |
| `just docs`                    | Build documentation.                                           |
| `just docs-open`               | Build and open documentation.                                  |
| `just lock`                    | Regenerate the workspace lockfiles.                            |
| `just audit`                   | Audit all generated lockfiles.                                 |
| `just zizmor`                  | Audit workflow definitions with Zizmor.                        |
| `just pre-push`                | Run the aggregate pre-push verification sequence.              |
| `just pkg <package> <task>`    | Run one rbmt task for one package.                             |
| `just run <package> <args...>` | Run one package through rbmt with application arguments.       |
| `just examples <package>`      | Test every example belonging to one package.                   |
| `just scenario <test>`         | Run one ignored QEMU scenario test.                            |
| `just crawler-scenario`        | Crawl the default QEMU scenario example.                       |
| `just crawl [scenario]`        | Run the crawler against a scenario manifest.                   |
| `just one-device`              | Spawn one RouterOS CHR.                                        |
| `just two-devices`             | Spawn two linked RouterOS CHRs.                                |

Frequently used aliases are `just f`, `just c`, `just t`, `just l`, `just a`, `just z`, and
`just p`. Run `just --list` for the authoritative recipe list.

## Before submitting

At minimum, format and verify the workspace:

```text
just fmt
just check
just test
```

Run `just test-msrv` for feature changes or compatibility-sensitive code. After changing dependency
versions or constraints, run the following sequence. It includes the MSRV checks.

```sh
just lock
just test-all
just audit
```

Do not commit runtime databases, keys, backup archives, or other files from a crate's ignored `data`
directory.

## Code style

### Types

- Prefer using domain-specific types instead of generics (e.g. use `DeviceSerial`instead of
  `String`).

### Structure

- Keep crates modular and responsibilities atomic.
- Split large features into focused modules and submodules.
- Use `name/mod.rs` for modules with child files and `name.rs` for leaf modules. Keep crate entry
  points in `lib.rs` or `main.rs`. When adding a child to a leaf, move the parent into the directory
  and update relative fixture paths.
- Keep directory modules focused on documentation, shared attributes, child declarations and
  re-exports. Put implementations in focused leaf files. Preserve public import paths when changing
  private file layout.
- Group response types by RouterOS menu. For example, `mikrotik-types/src/api/ip/dhcp/lease.rs`
  defines `mikrotik_types::api::ip::DhcpLease`. Avoid catch-all filenames such as `additional.rs` or
  `legacy.rs`.
- Reuse domain types when wire formats match. Preserve unknown values in extensible enums and
  distinguish absent fields from explicit sentinels. Verify changed decoders against captured rows
  and malformed input.
- Keep backend and frontend concerns separate.
- Put module-wide attributes in the nearest common `mod.rs` instead of repeating identical
  attributes in every child module.
- Keep shared domain types in the lowest appropriate crate. RouterOS API data belongs in
  `mikrotik-types`, collection envelopes and crawler behavior belong in `mikrotik-crawler`.
- Avoid compatibility layers for unreleased interfaces unless they are explicitly required.

### Imports

- Put imports at the top of the module.
- Do not use fully qualified paths such as `std::time::Duration` in function bodies when a normal
  import is appropriate.
- Prefer `core` over `std` for APIs available in `core` and supported by the workspace MSRV.
- Import one item per line and let `rustfmt` group and order imports.
- Use anonymous trait imports such as `use core::fmt::Write as _;` when the trait name itself is not
  referenced.

### MSRV compatibility

- The workspace MSRV is defined by `workspace.package.rust-version` in the root `Cargo.toml`.
- All production code, tests, examples, build scripts, and documentation examples must compile with
  the MSRV toolchain.
- Stable and nightly are additional RBMT verification toolchains; they do not define the minimum
  supported Rust version.
- Do not introduce language features, standard-library APIs, dependency versions, or Cargo features
  requiring Rust newer than the declared MSRV.
- Changes to the workspace MSRV must be deliberate and made explicitly in the root `Cargo.toml`.
- Run `just test-msrv` before submitting compatibility-sensitive changes.

### Formatting and linting

- Follow the repository `rustfmt.toml`: 120-column code and comments, formatted code in
  documentation comments, item-level import granularity, and grouped standard-library,
  external-crate, and local imports.
- Run `just fmt`; do not manually fight `rustfmt`.
- Treat Clippy warnings as errors.
- Keep lint exceptions narrow and explain every exception with a `reason`.
- Put a shared lint exception on the nearest common module instead of duplicating it in multiple
  files.

### Documentation

- Wrap Markdown at 100 characters per line, except in `README.md` files.
- Document public items and non-obvious private behavior.
- Explain why a workaround or unusual implementation exists, not merely what it does.
- Include `# Errors`, `# Panics`, and `# Safety` sections where applicable.
- Keep documentation links valid; broken rustdoc links fail verification.
- Spell product names consistently, including `MikroTik`, `RouterOS`, and `RouterBOARD`.

### Types and APIs

- Prefer typed domain models over loosely structured JSON or string maps.
- Keep transport data, collected metadata, and fleet state distinct.
- Group RouterOS data by its RouterOS section.
- Preserve endpoint-local failures alongside endpoint data instead of silently replacing failures
  with empty results.
- Use enums for closed sets of states rather than magic strings.
- Prefer constructors and focused methods over repeated direct struct manipulation.
- Derive traits only when they are meaningful for the type.
- Keep secrets out of `Debug`, `Display`, logs, errors, and serialized public responses.

### Error handling

- Return structured errors with useful context.
- Include the exact RouterOS command that caused a command failure.
- Distinguish transport, timeout, authentication, permission, unsupported-command, decoding, and
  RouterOS trap failures.
- Do not silently discard errors.
- Avoid `unwrap` and `expect` outside tests unless an invariant makes failure impossible and the
  invariant is documented.

### Configuration

- Do not use environment variables for application configuration.
- Read application configuration from TOML.
- Application binaries requiring configuration must require an explicit configuration path.
- Define defaults as constants so omitted TOML fields are populated consistently.
- Resolve relative paths against the configuration file's directory.
- Persist WebUI configuration changes to both SQLite and the TOML file.

### Dependencies

- Declare managed lockfiles in workspace metadata and regenerate them with `just lock`. Do not edit
  generated lockfiles by hand.
- Prefer workspace dependencies where available.
- Write external dependencies using table syntax:

```toml
rand = { version = "0.10.2" }
```

- Avoid duplicate major versions or dependency aliases unless required.
- Put deliberately pinned transitive dependencies below normal dependencies under a
  `# Pinned transitive deps:` comment.
- Add a short `# blame:` comment explaining the dependency chain requiring each transitive pin.
- Keep dependencies current without violating the workspace MSRV.

### Tests and verification

- Add tests with every behavioral change or regression fix.
- Test successful data and endpoint-local failure cases.
- Prefer realistic typed snapshot fixtures.
- Use `just` recipes for routine repository operations.
- Select toolchains and lockfiles explicitly in recipes and CI jobs that require a specific
  combination. Keep shared test cases consistent.
- Follow the [pre-submission checks](#before-submitting).
