alias a := audit
alias c := check
alias f := fmt
alias l := lock
alias p := pre-push
alias t := test-stable
alias test := test-stable
alias ta := test-all
alias z := zizmor

alias cr := crawler-scenario
alias od := one-device
alias td := two-devices

stable := `cargo rbmt toolchains --stable`
export RBMT_LOG_LEVEL := env("RBMT_LOG_LEVEL", "progress")

_default:
    @echo "> rust-mikrotik"
    @echo "> A suite of Rust crates for simulating and interacting with MikroTik devices\n"
    @just --list

# Quality

[doc("Run cargo-audit across all lockfiles")]
[group("Quality")]
audit:
    @echo "Auditing Cargo.lock"
    cargo audit --file Cargo.lock
    @echo "\nAuditing Cargo-recent.lock"
    cargo audit --file Cargo-recent.lock
    @echo "\nAuditing Cargo-minimal.lock"
    cargo audit --file Cargo-minimal.lock
    @echo "\nAuditing Cargo-maximum.lock"
    cargo audit --file Cargo-maximum.lock

[doc("Check formatting, linting, and documentation")]
[group("Quality")]
check:
    cargo rbmt fmt --check
    cargo rbmt lint
    cargo rbmt docs

[doc("Format code")]
[group("Quality")]
fmt:
    cargo rbmt fmt

[doc("Run pre-push checks")]
[group("Quality")]
pre-push:
    @just lock
    @just check
    @just test
    @just shellcheck
    @just zizmor
    @just audit

[doc("Run ShellCheck")]
[group("Quality")]
shellcheck:
    @command -v shellcheck >/dev/null 2>&1 || { echo "shellcheck was not found on \$PATH" && exit 1; }
    find . -name '*.sh' -print -exec shellcheck {} +

[doc("Run Zizmor")]
[group("Quality")]
zizmor:
    zizmor .

# Documentation

[doc("Generate documentation")]
[group("Documentation")]
docs:
    cargo rbmt docs

[doc("Generate and open documentation")]
[group("Documentation")]
docs-open:
    cargo rbmt docs --open

# Testing

[doc("Generate code coverage (pass `open` to open the HTML report)")]
[env("CARGO_LLVM_COV_SETUP", "yes")]
[group("Testing")]
coverage open="":
    cargo +{{ stable }} llvm-cov {{ if open == "" { "" } else { "--open" } }} \
        --all-features \
        --html \
        --ignore-filename-regex '(^|/)test[.]rs$'
    cargo +{{ stable }} llvm-cov report \
        --lcov \
        --output-path target/llvm-cov/lcov.info \
        --ignore-filename-regex '(^|/)test[.]rs$'

[doc("Check catalog coverage and official CHR image availability")]
[group("Testing")]
chr-catalog-check:
    cargo rbmt -p mikrotik-qemu-runner run -- test --test scenarios version_stress_manifest_covers_catalog_exactly -- --exact
    cargo rbmt -p mikrotik-qemu-runner run -- run --example check_chr_catalog

[doc("Build native CHR audit tools with compact reproducible development artifacts")]
[group("Testing")]
chr-audit-build:
    cargo rbmt -p mikrotik-audit run --toolchain stable --lockfile minimal -- build --target-dir target/chr-audit --config 'profile.dev.debug=0' --config 'profile.dev.incremental=false' --example audit_menu_batch --example audit_throughput_peers --example audit_owned_regressions --example audit_owned_storage --example replay_chr_responses

[doc("Audit one owned software menu family across every local CHR release")]
[group("Testing")]
chr-menu-audit family output:
    cargo run --target-dir target/chr-audit --config 'profile.dev.debug=0' --config 'profile.dev.incremental=false' -p mikrotik-audit --example audit_menu_batch -- --manifest mikrotik-qemu-runner/scenarios/menu-batch.toml --mode menu --family {{quote(family)}} --catalog --jobs 4 --output {{quote(output)}}

[doc("Audit filesystem operations on fresh owned media for every local CHR release")]
[group("Testing")]
chr-storage-audit output contract="all":
    cargo run --target-dir target/chr-audit --config 'profile.dev.debug=0' --config 'profile.dev.incremental=false' -p mikrotik-audit --example audit_owned_storage -- --manifest mikrotik-qemu-runner/scenarios/owned-storage.toml --catalog --jobs 4 --contract {{quote(contract)}} --output {{quote(output)}}

[doc("Audit live IKEv2 peers and association controls across every local CHR release")]
[group("Testing")]
chr-ipsec-audit output:
    cargo run --target-dir target/chr-audit --config 'profile.dev.debug=0' --config 'profile.dev.incremental=false' -p mikrotik-audit --example audit_throughput_peers -- --manifest mikrotik-qemu-runner/scenarios/ipsec-peers.toml --catalog --jobs 2 --mode ipsec --output {{quote(output)}}

[doc("Verify dynamic DNS cache eviction and recovery against owned peers on every CHR release")]
[group("Testing")]
chr-dns-audit output:
    cargo run --target-dir target/chr-audit --config 'profile.dev.debug=0' --config 'profile.dev.incremental=false' -p mikrotik-audit --example audit_throughput_peers -- --manifest mikrotik-qemu-runner/scenarios/dns-peers.toml --catalog --jobs 2 --mode dns --output {{quote(output)}}

[doc("Verify private binary file copying and cleanup on every local CHR release")]
[group("Testing")]
chr-file-audit output:
    cargo run --target-dir target/chr-audit --config 'profile.dev.debug=0' --config 'profile.dev.incremental=false' -p mikrotik-audit --example audit_owned_regressions -- --manifest mikrotik-qemu-runner/scenarios/menu-batch.toml --catalog --jobs 4 --mode files --output {{quote(output)}}

[doc("Run all examples for one package")]
[group("Testing")]
examples package:
    cargo test -p {{ package }} --examples

[doc("Run one ignored QEMU runner scenario test")]
[group("Testing")]
scenario test:
    cargo rbmt -p mikrotik-qemu-runner run -- test --test scenarios {{ test }} -- --ignored --exact --nocapture

[doc("Exercise CHR API values, streams, lifecycle, linked traffic and BGP")]
[group("Testing")]
software-api:
    just scenario api_value_roundtrips_and_invalid_field_rejection
    just scenario api_listener_is_bounded_and_cancelled
    just scenario api_reboot_recovers_configured_identity
    just scenario api_and_rest_agree_on_configured_rows
    just scenario linked_router_traffic_decodes_dynamic_rows
    just scenario linked_router_bgp_decodes_established_sessions

[doc("Audit CHR response fields and command evidence against checked-in baselines")]
[group("Testing")]
schema-audit:
    cargo run -p mikrotik-audit --example schema_audit -- --discover

[doc("Validate a saved full CHR command and response audit report")]
[group("Testing")]
schema-report-check report:
    cargo run -p mikrotik-audit --example schema_audit -- --discover --report {{quote(report)}}

[doc("Require complete CHR software command evidence in a saved catalog report")]
[group("Testing")]
schema-coverage-check report:
    cargo run -p mikrotik-audit --example schema_audit -- --report {{quote(report)}} --require-complete

[doc("Refresh the supported CHR response-field baseline after inspection")]
[group("Testing")]
schema-audit-update:
    cargo run -p mikrotik-audit --example schema_audit -- --update

[doc("Discover CHR command trees and report command/field exercise gaps")]
[group("Testing")]
schema-discover output:
    cargo run -p mikrotik-audit --example schema_audit -- --discover --manifest mikrotik-qemu-runner/scenarios/version-stress-test.toml --output {{quote(output)}}

[doc("Reprobe fresh CHRs using complete v6 command trees from a saved audit")]
[group("Testing")]
schema-discover-reuse prior output:
    cargo run -p mikrotik-audit --example schema_audit -- --discover --reuse-discovery {{quote(prior)}} --output {{quote(output)}}

[doc("Read configured CHR fixture fields without command discovery or mutations")]
[group("Testing")]
schema-fixture-fields manifest output:
    cargo run -p mikrotik-audit --example schema_audit -- --fixture-only --manifest {{quote(manifest)}} --output {{quote(output)}}

[doc("Audit completed speed tests and active sessions across owned virtual peers on every CHR release (long PR check)")]
[group("Testing")]
schema-throughput-peers output:
    cargo run -p mikrotik-audit --example audit_throughput_peers -- --manifest mikrotik-qemu-runner/scenarios/throughput-peers.toml --catalog --output {{quote(output)}}

[doc("Audit finite traffic generation, runtime statistics, and getters on every CHR release (long PR check)")]
[group("Testing")]
schema-traffic-peers output:
    cargo run -p mikrotik-audit --example audit_throughput_peers -- --manifest mikrotik-qemu-runner/scenarios/throughput-peers.toml --mode traffic-generator --catalog --output {{quote(output)}}

[doc("Verify reboot, reset, and shutdown on clean disposable CHRs from a manifest")]
[group("Testing")]
schema-lifecycle manifest output:
    cargo run -p mikrotik-audit --example schema_audit -- --lifecycle-only --manifest {{quote(manifest)}} --output {{quote(output)}}

[doc("Refresh getter and monitor command evidence after a full CHR catalog run")]
[group("Testing")]
schema-command-update output:
    cargo run -p mikrotik-audit --example schema_audit -- --discover --update-commands --manifest mikrotik-qemu-runner/scenarios/version-stress-test.toml --output {{quote(output)}}

[doc("Run tests")]
[env("RBMT_LOG_LEVEL", "verbose")]
[group("Testing")]
test-stable:
    cargo rbmt test --toolchain stable --lockfile recent

[doc("Test the MSRV with minimal dependencies")]
[env("RBMT_LOG_LEVEL", "verbose")]
[group("Testing")]
test-msrv:
    cargo rbmt test --toolchain msrv --lockfile minimal

[doc("Run tests with lockfile and toolchain combinations")]
[env("RBMT_LOG_LEVEL", "verbose")]
[group("Testing")]
test-all:
    cargo rbmt test --toolchain msrv --lockfile minimal
    cargo rbmt test --toolchain stable --lockfile minimal
    cargo rbmt test --toolchain stable --lockfile recent
    cargo rbmt test --toolchain stable --lockfile maximum

# Dependencies

[doc("Regenerate lockfiles")]
[group("Dependencies")]
lock:
    cargo rbmt lock

# Development

[doc("Run one rbmt task for one package")]
[group("Development")]
pkg package task:
    cargo rbmt -p {{ package }} {{ task }}

[doc("Run one cargo command through rbmt for one package")]
[group("Development")]
run package +args:
    cargo rbmt -p {{ package }} run -- {{ args }}

# Simulation

[doc("Run the crawler binary against a scenario manifest")]
[group("Simulation")]
crawl scenario="mikrotik-qemu-runner/scenarios/isp-network.toml":
    cargo run -p mikrotik-crawler --features qemu --bin crawler -- \
        --run-kind scenario --scenario {{quote(scenario)}} \
        --mode one-shot --protocol api --user admin

[doc("Run the crawler against the default QEMU runner scenario example")]
[group("Simulation")]
crawler-scenario:
    cargo run -p mikrotik-crawler --features qemu --example qemu_runner_crawl

[doc("Spawn one CHR device through mikrotik-qemu-runner")]
[group("Simulation")]
one-device:
    cargo run -p mikrotik-qemu-runner --example one_device

[doc("Spawn two linked CHR devices through mikrotik-qemu-runner")]
[group("Simulation")]
two-devices:
    cargo run -p mikrotik-qemu-runner --example two_devices

# Setup

[doc("Install QEMU on macOS or check for it on other hosts")]
[group("Setup")]
qemu-deps:
    @if [ "{{os()}}" = macos ]; then \
        brew install qemu; \
    elif ! command -v qemu-img >/dev/null || ! command -v qemu-system-x86_64 >/dev/null; then \
        echo "{{ if path_exists("/etc/NIXOS") == "true" { "Add pkgs.qemu to environment.systemPackages or run nix-shell -p qemu" } else { "Install qemu-img and qemu-system-x86_64 with your package manager" } }}" >&2; \
        exit 1; \
    fi

[doc("Install Rust and QEMU development dependencies")]
[group("Setup")]
setup:
    @just toolchains
    @just tools
    @just qemu-deps

[doc("Update stable and nightly toolchains")]
[group("Setup")]
toolchains:
    cargo rbmt toolchains --update-stable
    cargo rbmt toolchains --update-nightly

[doc("Install cargo-rbmt tools")]
[group("Setup")]
tools:
    cargo rbmt tools

# CHR Audit

[doc("Audit owned create, change and remove notifications across the catalog")]
[group("CHR Audit")]
chr-change-events output:
    cargo rbmt with --toolchain stable --lockfile recent -- \
        cargo run --locked -p mikrotik-audit --example audit_change_events -- \
        --manifest mikrotik-qemu-runner/scenarios/change-events.toml \
        --catalog \
        --output {{quote(output)}}

[doc("Audit linked guests across the catalog (diagnostics, bgp, dhcp, dhcpv6, pppoe, sniffer)")]
[group("CHR Audit")]
chr-peers mode output:
    @case {{quote(mode)}} in \
        diagnostics|bgp|dhcp|dhcpv6|pppoe|sniffer) ;; \
        *) echo "Invalid chr-peers mode:" {{quote(mode)}} >&2; exit 1 ;; \
    esac
    cargo rbmt with --toolchain stable --lockfile recent -- \
        cargo run --locked -p mikrotik-audit --example audit_throughput_peers -- \
        --manifest mikrotik-qemu-runner/scenarios/throughput-peers.toml \
        --mode {{quote(mode)}} \
        --catalog \
        --jobs {{if mode == "pppoe" { "2" } else { "1" }}} \
        --output {{quote(output)}}

[doc("Audit menus (focused, menu, missing-commands, empty-unset, empty-get, availability, root-values)")]
[group("CHR Audit")]
[positional-arguments]
chr-menu mode output *args:
    #!/usr/bin/env bash
    set -eu
    mode="$1"
    output="$2"
    shift 2
    releases=(--catalog)
    defaults=()
    case "$mode" in
        focused) mode=menu; releases=(--version 6.49.22 --version 7.24.5) ;;
        missing-commands|empty-unset) defaults=(--jobs 4 --menu-jobs 8) ;;
        empty-get) defaults=(--jobs 4 --menu-jobs 4) ;;
        menu|availability|root-values) ;;
        *) echo "Invalid chr-menu mode: $mode" >&2; exit 1 ;;
    esac
    for arg in "$@"; do
        case "$arg" in
            --version|--catalog) releases=() ;;
        esac
    done
    exec cargo rbmt with --toolchain stable --lockfile recent -- \
        cargo run --locked -p mikrotik-audit --example audit_menu_batch -- \
        --manifest mikrotik-qemu-runner/scenarios/menu-batch.toml \
        --mode "$mode" --output "$output" \
        "${releases[@]}" "${defaults[@]}" "$@"

[doc("Audit isolated guests (socks-faults, system-controls, ssh-host-keys, user-keys, wireguard-exchange)")]
[group("CHR Audit")]
chr-owned mode output:
    @case {{quote(mode)}} in \
        socks-faults|system-controls|ssh-host-keys|user-keys|wireguard-exchange) ;; \
        *) echo "Invalid chr-owned mode:" {{quote(mode)}} >&2; exit 1 ;; \
    esac
    scenario={{if mode == "socks-faults" { "socks-native-faults" } else { "menu-batch" }}} && \
    cargo rbmt with --toolchain stable --lockfile recent -- \
        cargo run --locked -p mikrotik-audit \
        --target-dir target/chr-audit \
        --config 'profile.dev.debug=0' \
        --config 'profile.dev.incremental=false' \
        --example audit_owned_regressions -- \
        --manifest "mikrotik-qemu-runner/scenarios/$scenario.toml" \
        --mode {{quote(mode)}} \
        --catalog \
        --jobs {{if mode == "socks-faults" { "3" } else { "4" }}} \
        --output {{quote(output)}}

[doc("Exercise reusable menu, owned and peer fixtures on controls or selected releases")]
[group("CHR Audit")]
[positional-arguments]
chr-coverage output *args:
    shift && cargo rbmt with --toolchain stable --lockfile recent -- \
        cargo run --locked -p mikrotik-audit --example audit_coverage -- \
        --owned-manifest mikrotik-qemu-runner/scenarios/coverage-owned.toml --owned \
        --peer-manifest mikrotik-qemu-runner/scenarios/throughput-peers.toml \
        --output {{quote(output)}} "$@"

[doc("Compare isolated and reused CHR audits on selected releases")]
[group("CHR Audit")]
[positional-arguments]
chr-benchmark *args:
    cargo rbmt with --toolchain stable --lockfile recent -- \
        cargo build --locked --target-dir target -p mikrotik-audit \
        --example audit_owned_regressions \
        --example audit_throughput_peers \
        --example benchmark_chr_audits
    target/debug/examples/benchmark_chr_audits "$@"

[doc("Strictly replay sanitized responses without starting QEMU")]
[group("CHR Audit")]
chr-replay input output:
    cargo rbmt with --toolchain stable --lockfile recent -- \
        cargo run --locked -p mikrotik-audit --example replay_chr_responses -- \
        --input {{quote(input)}} \
        --output {{quote(output)}}

[doc("Plan or resume verified CHR contracts from the saved inventory")]
[group("CHR Audit")]
[positional-arguments]
chr-audit-resume *args:
    cargo rbmt with --toolchain stable --lockfile recent -- \
        cargo build --locked --target-dir target -p mikrotik-audit \
        --example audit_resume \
        --example audit_owned_regressions
    target/debug/examples/audit_resume \
        --base mikrotik-qemu-runner/.chr-cache/audit-evidence/aggregate-b932edb3f4425880.json \
        --state mikrotik-qemu-runner/.chr-cache/resume "$@"
