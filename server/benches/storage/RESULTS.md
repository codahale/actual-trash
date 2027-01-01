# Log and directory storage measurements

The main gain came from sharing durable writes across requests. With 32
callers, grouping on redb increased admission throughput 11.5×. Moving
that grouped path to SQLite added another 1.82×. Faster admission can
leave a substantial backlog for the publisher. See the subsequent
[checkpoint publication benchmarks](PUBLICATION.md) for changes to
certification throughput and inclusion latency.

## HTTP admission

Each cell is the median of three runs of `load 512 32 0`, rotating the
order of the four builds. Latencies are milliseconds. RSS is process
peak MiB including fixture generation. Retries count 503 responses.

| Storage | Unique/s (range) | Entries/group | Retries | Ack p50 / p95 / p99 | Revoke ack p99 | Inclusion p99 | RSS |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| redb | 68 (67–68) | 1 | 36,017 | 239 / 1498 / 4184 | 1551 | 5402 | 26.0 |
| redb grouped | 782 (781–796) | 15.48 | 21 | 28 / 98 / 123 | 123 | 654 | 30.1 |
| SQLite, cap 1 | 88 (86–88) | 1 | 16 | 346 / 379 / 392 | 371 | 559 | 23.9 |
| SQLite grouped | 1424 (1421–1437) | 15.48 | 22 | 18 / 60 / 76 | 76 | 547 | 31.1 |

The baseline holds verification permits until commit. The grouped handler
returns them on enqueue, including in the SQLite cap 1 control. This
affects retry pressure and latency. Only the two SQLite rows isolate
grouping on the same handler.

Each run submits 511 unique events and 32 duplicate requests through
the production router in process. Clients retry 503 after 2 ms for up to
30 s. Acknowledgement includes retries and duplicate requests. Throughput
counts unique events over elapsed submission time. A local witness
certifies a prefix after each 50 ms wait and drains the remainder at the
end. Inclusion runs from the first send to completion of the covering
round, including that drain. The harness checks the final size, event
positions, duplicate success and rejection of a withheld event at quota.

All other measurements below are single runs.

* With one caller and 5 ms pacing, median acknowledgement took 13.6 ms
  on redb, 15.6 ms on grouped redb, 8.7 ms on SQLite cap 1 and 10.6 ms
  on grouped SQLite.
* With 128 callers and 16,383 unique events plus 1,024 duplicates, grouped
  redb achieved 2,628/s and grouped SQLite 4,311/s. Acknowledgement p99
  fell from 289 to 236 ms. Inclusion p99 rose from 25.62 to 26.47 s.
  The runs needed 38 and 37 publication rounds and 8,398 and 9,205 retries
  respectively. Measure publication lag separately when sizing the service.
* With 128 callers and the short fixture, SQLite caps of 8, 32, 128
  and 256 at 1 ms gave 650, 2,940, 4,977 and 5,078/s. At cap 128,
  waits of 0 and 4 ms gave 5,172 and 5,128/s. Keep 128 and 1 ms as
  a bounded opportunity to combine arrivals. There is little evidence
  for increasing either limit. The delay starts at the oldest queued entry.

## Storage and reads

The serial run verifies and admits 4,096 events directly with one durable
commit per event. It publishes every 256 events. Times for publication,
reopen and offline audit are separate from admission.

| Operation | redb | SQLite |
| --- | ---: | ---: |
| Direct admissions/s | 73.16 | 112.75 |
| Direct p50 / p99, ms | 13.84 / 17.89 | 8.99 / 10.05 |
| Publication total, s | 6.93 | 6.58 |
| Log reopen / audit, s | 3.21 / 3.21 | 2.99 / 3.08 |
| Read 256 events p50 / p99, ms | 1.60 / 1.92 | 1.39 / 1.52 |
| Log peak, MB | 46.5 | 59.3 |

The mixed run replays 8,192 events in signed intervals of 256, advances
the clock 60 s per interval and prunes after each interval. The held run
pins the midpoint snapshot and checks the same bucket response after
each subsequent prune. Throughput includes pruning and excludes separate
read probes. Space is sampled allocated bytes after each interval, including
sidecars, in decimal MB. These samples can miss transient peaks.

| Directory | Events/s | Prune total, ms | Reopen, ms | Peak MB | WAL peak MB | Closed MB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| redb | 1401 | 372 | 53 | 112 | — | 112 |
| redb held | 1426 | 376 | 52 | 344 | — | 344 |
| SQLite | 1466 | 277 | 29 | 133 | 32 | 101 |
| SQLite held | 1439 | 243 | 30 | 132 | 31 | 101 |

With only background checkpoints, SQLite reached 1,642/s but the WAL
grew to 403 MB in the ordinary run and 336 MB with a held snapshot.
A passive checkpoint after each replay transaction traded about 11% of
ordinary replay throughput for much earlier WAL reuse. These are observed
sizes. A busy reader or writer can still delay a checkpoint.

Median held bucket time was 21.13 ms on redb and 21.37 ms on SQLite.
On the ordinary run, median times for a 76-target witness proof, group
proof, first opening with event and history were respectively 33.33,
1.22, 0.46 and 0.023 ms on redb and 33.42, 1.22, 0.46 and 0.024 ms on
SQLite. The harness checks proofs, event bytes and history against the
fixture. The small probe counts mainly detect large regressions.

## Final verification after cleanup

One additional release run per workload used the production defaults.
Queue time measures enqueue to selection for commit, excluding coalesced
retries. It includes time behind an earlier group. Scheduling and lock
contention can also extend the observed wait beyond the 1 ms fill delay.

| Callers | Unique/s | Entries/group | Mean queue, ms | Ack p99, ms | Inclusion p99, ms |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1, paced | 48 | 1.00 | 1.50 | 24 | 183 |
| 32, burst | 1433 | 15.48 | 10.04 | 80 | 580 |
| 128, sustained | 4271 | 63.25 | 10.64 | 246 | 26587 |

The serial run reached 112.41 admissions/s, reopened in 3.01 s and
audited in 3.10 s. Replay and pruning took 1,578 events/s with a
12.9 MB WAL peak on that fixture. On the 8,192-event fixture they
reached 1,469/s with a 29.7 MB WAL peak and 1,477/s with a 32.8 MB
WAL peak while holding the midpoint snapshot. Total sampled directory
space peaked at 131 and 134 MB respectively.

The final configuration allows 32 concurrent read transactions and
retains up to four idle connections per database. Page cache targets
are 4 MiB per reader and 8 MiB per writer or checkpoint connection.
These are budgets for the tested configuration. The measurements do
not establish optimal pool or cache sizes.

## Reproduction

Apple M4 Pro, 14 cores, 48 GiB, macOS 27.3.1, local APFS SSD, stable
Rust 1.101.0, release builds. Both log files shared a volume for timing.
The experiment excludes network and TLS costs, remote witness delays
and physical power loss. Fixtures are signed before timing.

Use the baseline harness at 3f9f885, grouped redb at 6583b7b and SQLite
at 2bc27da for the log and background-only comparison. The directory
table includes the replay checkpoint change accompanying this report.
Run one benchmark at a time without other builds. For RSS, run the
compiled benchmark executable under `/usr/bin/time -l` on macOS.

```sh
cargo bench --locked -p actual-trash-server --bench storage -- load 512 32 0
cargo bench --locked -p actual-trash-server --bench storage -- load 512 1 5000
cargo bench --locked -p actual-trash-server --bench storage -- load 16384 128 0
cargo bench --locked -p actual-trash-server --bench storage -- serial 4096
cargo bench --locked -p actual-trash-server --bench storage -- mixed 8192
GROUP_CAP=1 GROUP_US=0 cargo bench --locked -p actual-trash-server --bench storage -- load 512 32 0
GROUP_CAP=128 GROUP_US=1000 cargo bench --locked -p actual-trash-server --bench storage -- load 512 128 0
```

The last two commands use benchmark controls on builds with grouping.
