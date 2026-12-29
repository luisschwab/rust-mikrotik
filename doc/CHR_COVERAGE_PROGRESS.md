# CHR API coverage progress

<!-- chr-progress:start -->

**CHR command coverage is 99.95% resolved across 38 of 38 releases.**

| RouterOS  | Verified | Unavailable |    Open | Missing |   Total | Resolved |
| :-------- | -------: | ----------: | ------: | ------: | ------: | -------: |
| 7.25.3    |    3,724 |         916 |       2 |       0 |   4,642 |   99.96% |
| 7.25.2    |    3,724 |         916 |       2 |       0 |   4,642 |   99.96% |
| 7.25.1    |    3,724 |         917 |       2 |       0 |   4,643 |   99.96% |
| 7.25      |    3,724 |         917 |       2 |       0 |   4,643 |   99.96% |
| 7.24.8    |    3,689 |         950 |       3 |       0 |   4,642 |   99.94% |
| 7.24.7    |    3,689 |         950 |       3 |       0 |   4,642 |   99.94% |
| 7.24.6    |    3,689 |         951 |       3 |       0 |   4,643 |   99.94% |
| 7.24.5    |    3,713 |       1,009 |       3 |       0 |   4,725 |   99.94% |
| 7.24.2    |    3,713 |       1,009 |       3 |       0 |   4,725 |   99.94% |
| 7.24.1    |    3,713 |       1,009 |       3 |       0 |   4,725 |   99.94% |
| 7.24      |    3,713 |       1,009 |       3 |       0 |   4,725 |   99.94% |
| 7.23.8    |    3,682 |         958 |       3 |       0 |   4,643 |   99.94% |
| 7.23.7    |    3,706 |       1,016 |       3 |       0 |   4,725 |   99.94% |
| 7.23.5    |    3,706 |       1,016 |       3 |       0 |   4,725 |   99.94% |
| 7.23.4    |    3,706 |       1,016 |       3 |       0 |   4,725 |   99.94% |
| 7.23.3    |    3,706 |       1,016 |       3 |       0 |   4,725 |   99.94% |
| 7.23.2    |    3,706 |       1,016 |       3 |       0 |   4,725 |   99.94% |
| 7.23.1    |    3,704 |       1,018 |       3 |       0 |   4,725 |   99.94% |
| 7.23      |    3,714 |       1,008 |       3 |       0 |   4,725 |   99.94% |
| 7.22.3    |    3,690 |       1,032 |       3 |       0 |   4,725 |   99.94% |
| 7.22.2    |    3,690 |       1,032 |       3 |       0 |   4,725 |   99.94% |
| 7.22.1    |    3,687 |       1,035 |       3 |       0 |   4,725 |   99.94% |
| 7.21.5    |    3,640 |       1,082 |       3 |       0 |   4,725 |   99.94% |
| 7.21.4    |    3,650 |       1,072 |       3 |       0 |   4,725 |   99.94% |
| 7.20.8    |    3,562 |       1,160 |       3 |       0 |   4,725 |   99.94% |
| 7.20.7    |    3,562 |       1,160 |       3 |       0 |   4,725 |   99.94% |
| 6.49.24   |    2,806 |       1,836 |       1 |       0 |   4,643 |   99.98% |
| 6.49.23   |    2,806 |       1,836 |       1 |       0 |   4,643 |   99.98% |
| 6.49.22   |    2,870 |       1,851 |       1 |       0 |   4,722 |   99.98% |
| 6.49.21   |    2,867 |       1,854 |       1 |       0 |   4,722 |   99.98% |
| 6.49.20   |    2,867 |       1,854 |       1 |       0 |   4,722 |   99.98% |
| 6.49.19   |    2,867 |       1,854 |       1 |       0 |   4,722 |   99.98% |
| 6.49.18   |    2,867 |       1,854 |       1 |       0 |   4,722 |   99.98% |
| 6.49.17   |    2,867 |       1,854 |       1 |       0 |   4,722 |   99.98% |
| 6.49.16   |    2,867 |       1,854 |       1 |       0 |   4,722 |   99.98% |
| 6.49.15   |    2,867 |       1,854 |       1 |       0 |   4,722 |   99.98% |
| 6.49.13   |    2,867 |       1,854 |       1 |       0 |   4,722 |   99.98% |
| 6.49.10   |    2,867 |       1,854 |       1 |       0 |   4,722 |   99.98% |
| **Total** |  130,211 |      48,399 |      86 |       0 | 178,696 |   99.95% |

<!-- chr-progress:end -->

**Resolved** includes verified commands and commands confirmed unavailable on that release. **Open**
includes missing pairs. Pending releases need a full inventory and are excluded from the total.
Hardware-only and terminal-only commands are outside the software gate.

Live coordinator runs update this table after each verified fixture. Refresh it offline with
`just chr-audit-resume --plan --update-progress`. The starting aggregate is
`mikrotik-qemu-runner/.chr-cache/audit-evidence/aggregate-b932edb3f4425880.json`.

**Observed modeled fields: 93.33%** (4,938 of 5,291 unique model/field pairs across 444 observed row
models, with 353 still unseen). This denominator covers the current observed models, not every
possible RouterOS response field.

## Open commands

The 2026-12-24 checkpoint left four commands open. The table above updates automatically. Review
these observations against `resume/progress.json` after a new release or fixture.

| Command | Releases | Last observation |
| :------ | -------: | :--------------- |
| `/routing/nexthop/dump-dot` | 26 | Internal RouterOS error (3) even with active routes |
| `/tool/memory-test` | 12 | RouterOS timeout (13) with a responsive second session |
| `/ipv6/export` | 26 | Session closed without a verified file |
| `/routing/pimsm/igmp-interface-template/find` | 22 | Internal RouterOS error (3) |
| **Total** | **86** | |

A timeout, internal error or disconnected session leaves a command open. A verified rejection or
no-op counts only for the behavior tested. Retry these cases when a new release or fixture can
distinguish the cause.

See the [audit guide](ROUTEROS_API_DISCOVERY.md) for discovery, resume and replay, and the
[field register](CHR_FIELD_GAPS.md) for the remaining model fields.
