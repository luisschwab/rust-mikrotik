# RouterOS CHR audits

Use the [coverage table](CHR_COVERAGE_PROGRESS.md) to find open commands and the
[field register](CHR_FIELD_GAPS.md) to choose a fixture for an unseen response field. Run the
recipes from the workspace root. Live audits use disposable local QEMU guests and can change router
state. Run one audit at a time so guest limits stay effective.

## Start from a fresh checkout

Run `just qemu-deps` to check QEMU. Choose a focused run for a change or full discovery to inventory
the catalog. Use a new output directory for independent runs.

```sh
results=$(mktemp -d)
just chr-menu focused "$results/menu.json" --version 7.24.5
just schema-discover "$results/catalog.json"
just schema-report-check "$results/catalog.json"
just schema-coverage-check "$results/catalog.json"
```

The last two commands read the saved report offline. The first checks the baselines. The second
requires a complete command tree for every release and fails on unresolved software commands. See
the [open commands](CHR_COVERAGE_PROGRESS.md#open-commands) before interpreting a failure.

RouterOS v7 exposes menu syntax through `/console/inspect`. On v6 the runner walks serial console
help without executing the listed commands. Use `just schema-discover-reuse PRIOR OUTPUT` to reuse
complete same-release v6 trees while probing fresh guests.

- Discovery identifies commands, arguments and readable properties. Verify mutations with a state
  assertion. A checked rejection or no-op proves only that behavior.
- Count a row field when a native response contains it. Scalar getters, menu names and empty reads
  cannot establish row coverage. Record the release, command and projection.
- Exercise conditional fields with populated fixtures. Check the concrete Rust model with strict
  replay and add a sanitized regression case before updating baselines.
- Refresh baselines from a complete catalog report. Keep one-off fixture evidence separate from
  commands that must pass on every repeat run.

## Resume from local evidence

Keep `audit-evidence/`, `handoff/` and `resume/` together under `mikrotik-qemu-runner/.chr-cache/`
when moving machines. Git excludes this cache. The resume recipe requires
`audit-evidence/aggregate-b932edb3f4425880.json`.

```sh
just chr-audit-resume --plan
just chr-audit-resume --plan --update-progress
just chr-audit-resume --version 6.49.22 --fixture backup
just chr-audit-resume --jobs 4
```

Both planning commands run without guests. Only the second refreshes the Markdown table. Live runs
refresh it at startup and after each verified checkpoint. Inspect `resume/progress.json` for open
commands, pending inventories and `field_gaps`. Filters narrow the jobs while retaining catalog
totals.

The coordinator runs one guest per release and fixture, with four concurrent guests by default
(1–16). It supports `backup`, `wireguard-exchange`, `user-keys` and `ssh-host-keys`. Other gaps need
separate fixtures. Rerun the same command to retry unfinished jobs. Only clean native results with
the expected paths and passing replay enter `resume/aggregate.json`. Preserve the original aggregate
and failed reports.

## Run focused checks

| Task | Recipe |
| --- | --- |
| Exercise reusable fixtures on control releases | `just chr-coverage OUTPUT` |
| Limit a menu run to one release | `just chr-menu menu OUTPUT --version 7.24.5` |
| Retry missing commands | `just chr-menu missing-commands OUTPUT --prior REPORT` |
| Exercise a linked router pair | `just chr-peers bgp OUTPUT` |
| Check an owned router | `just chr-owned wireguard-exchange OUTPUT` |
| Check change notifications | `just chr-change-events OUTPUT` |

Use `just --list` for other modes. For `chr-coverage`, repeat `--family` or `--version` to narrow
the run, or pass `--catalog` for all releases. Reuse requires restoring state between fixtures. Use
`--fresh` to bypass completed checkpoints and `--capture PATH` to append sanitized responses from
new work.

## Replay without QEMU

Run the checked-in regression cases without a guest cache.

```sh
cargo rbmt with --toolchain stable --lockfile recent -- \
    cargo test --locked -p mikrotik-audit --test chr_field_replay \
    -p mikrotik-types --test chr_empty_disk_kid_calea_fields
```

For the full local corpus, run the following with the transferred cache.

```sh
audit_dir=mikrotik-qemu-runner/.chr-cache/handoff/phase18-23
just chr-replay "$audit_dir/public.jsonl" "$(mktemp -d)/replay.json"
```

The 2026-12-24 replay passed 32,818 eligible rows. To verify the transferred corpus, use the digests
in `audit-evidence/field-audit-96c91d0fbf5891e3.json` relative to `handoff/phase18-23/`. The
[checked-in fixture](../mikrotik-audit/tests/fixtures/chr-field-replay.json) contains 17 minimal
samples.

Replay checks decoding against captured rows. Only live probes count toward command execution. Keep
raw captures private. Exclude credentials, scripts, file contents and packet payloads. General file
replay stays disabled. See the [audit crate](../mikrotik-audit/README.md) for stable model
identifiers.

## Benchmark guest reuse

```sh
just chr-benchmark
just chr-benchmark --version 7.24.5 --output-dir /tmp/chr-control
```

The default run covers 6.49.22, 7.20.7 and 7.24.5. Repeat `--version` to select releases. Each
release compares four isolated peer runs and three single-router runs with their two reuse groups.
Command sets and asserted commands must match, and reuse must preserve observed modeled fields.
Avoid other builds and audits during timing. Reports, logs, `results.json` and `comparisons.json`
default to `/tmp/chr-audit-speed-benchmark`.
