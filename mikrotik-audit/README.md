# mikrotik-audit

This crate owns RouterOS schema discovery, CHR fixtures, coverage reports and
offline replay. Import audit APIs from `mikrotik_audit::schema_audit`. The
audit recorder implements the crawler’s `SnapshotSource` so that both paths
use the same snapshot collection logic.

Live audits return `mikrotik_audit::Result<T>`. Match `mikrotik_audit::Error`
to distinguish client failures, command deadlines, empty endpoints, assertion
failures, guest startup or execution errors, snapshot failures and I/O errors.
The report retains endpoint-local evidence even when other probes fail.

Owned catalog runs restore both the aggregate and per-release reports from
completed checkpoints. Peer runs write only the aggregate report.

Run these commands from the workspace root. Replay uses existing captures
and does not start guests.

```sh
just chr-replay public.jsonl replay.json
cargo rbmt -p mikrotik-audit test
```

Replay reports identify registered models by stable IDs such as `ip.address`.
The reader also accepts historical Rust type paths. Keep existing IDs when
moving or renaming models.

Run `cargo rbmt -p mikrotik-audit run -- run --example schema_audit -- --help`
for the schema audit CLI. Baseline fixtures live in `tests/fixtures`.

## Regression baselines

In `tests/fixtures/`, `routeros-commands.json` (format 4) and `routeros-fields.json`
(format 2) group identical evidence under an explicit `versions` list. Each release
expands to its own row before comparison. A new release inherits no evidence.
Review changes to version membership as well as properties, assertions and fields.

Use the [audit guide](../doc/ROUTEROS_API_DISCOVERY.md) to validate a full report
before refreshing either baseline. The grouped format applies only to baselines.
Live reports and captured responses retain their individual release identifiers.

## Serial inspection

Inspect several unset property grammars in one owned local guest, including v6
which lacks `/console/inspect`:

```sh
cargo rbmt -p mikrotik-audit run -- run --example inspect_serial_unset_grammar -- \
  path/to/single-guest.toml /caps-man/access-list /ip/upnp/interfaces \
  /tool/traffic-generator/raw-packet-template
```

The explicit manifest selects the release and must contain one fresh router,
no links, and no bootstrap. The example uses a local QEMU serial socket and
removes its temporary console account by the ID returned from `/user/add`.
Its JSON contains literal completion names only. Parent-menu verbs are retained
as unresolved grammar, and inspection alone grants no execution coverage.
