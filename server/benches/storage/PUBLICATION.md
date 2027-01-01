# Checkpoint publication benchmarks

The benchmark measures HTTP admission and publication of the certified log
prefix separately. Inclusion here ends at the log. Directory polling, replay
and client refresh can add further delay.

## Final comparison

The two builds ran sequentially with stage timings disabled. Each cell is
from one run. The baseline is the benchmark build at `cdb46a4`. All four
workloads were rerun after cleanup. The live baseline checked growth every
50 ms to make the comparison practical. Its CLI default was 60 seconds.
The new publisher waits up to 50 ms after idle and drains outstanding
work continuously once the first uploads have obtained capacity.

| Local workload | Baseline | Final |
| --- | ---: | ---: |
| Preloaded 4,095 events, certified/s | 624 | 3,340 |
| 16,383 unique events, admitted/s | 4,327 | 4,462 |
| Certified/s from first submission through drain | 538 | 2,344 |
| Ack p50 / p95 / p99, ms | 21 / 37 / 247 | 23 / 57 / 63 |
| Inclusion p50 / p95 / p99, s | 11.96 / 25.39 / 26.73 | 2.04 / 3.26 / 3.39 |
| Revocation inclusion p99, s | 26.73 | 3.39 |
| Backlog at last acknowledgement | 14,224 | 8,296 |
| Drain after last acknowledgement, s | 26.67 | 3.32 |
| HTTP 503 retries | 8,740 | 9,443 |
| Process user / system CPU, s | 31.82 / 1.56 | 15.61 / 2.57 |
| Peak process RSS, MB | 228 | 233 |
| Sampled peak disk / WAL, MB | 471 / 303 | 528 / 359 |

All rows after the first use `load 16384 128 0` with 1,024 duplicate
requests. Both runs required 37 rounds. Process figures from macOS
`/usr/bin/time -l` include generation and postchecks. Allocated disk bytes
are sampled after publication and can miss transient peaks. The final run
had a larger WAL, more 503 retries and higher median and p95 acknowledgement
times. Budget for active writers delaying WAL reuse. The admission rate
still exceeds the certification rate under overload.

| Live workload | Build | Certified/s | Ack p99, ms | Inclusion p99, ms | Revoke inclusion p99, ms | Drain, s |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| 4,096 events at 500/s | Baseline | 421 | 246 | 2,273 | 2,267 | 1.25 |
| 4,096 events at 500/s | Final | 487 | 91 | 434 | 434 | 0.19 |
| 2,048 events at 1,000/s, outage | Baseline | 459 | 263 | 2,589 | 2,597 | 2.40 |
| 2,048 events at 1,000/s, outage | Final | 875 | 87 | 515 | 518 | 0.28 |

All four live runs admitted every submission. During each outage test
one witness missed 500 ms of advances and subsequently accepted a catch-up
proof. The baseline records when the observer sees the new size. The final
build timestamps the publication immediately after syncing the independent
record and sends it to observers without waiting for them.

## Sustained rates and batch delay

Each row used 16,384 scheduled submissions to the final build, a 50 ms
batch delay and four available witnesses. The driver did not retry 503s.
The latency percentiles cover accepted events only.

| Offered/s | Accepted | HTTP 503 | Backlog halfway / at last ack | Inclusion p99, ms | Certified/s | Drain, s |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1,000 | 16,377 | 7 | 401 / 459 | 660 | 976 | 0.38 |
| 1,250 | 16,376 | 8 | 528 / 1,197 | 1,252 | 1,164 | 0.94 |
| 1,500 | 16,362 | 22 | 673 / 2,383 | 2,005 | 1,277 | 1.88 |

At 1,000/s both backlog samples were roughly one full batch. At the two
higher rates, backlog more than doubled between samples. The workload
switches from registrations to shuffled updates and revocations halfway
through. These short runs cannot establish a steady-state capacity limit.

With 512 events at 100/s, batch delays of 10, 50 and 100 ms yielded p99
inclusion of 441, 329 and 324 ms over 34, 36 and 36 rounds respectively.
All submissions succeeded. We kept 50 ms as the default. It performed
similarly to 100 ms here and starts publication sooner after idle. The
timer does not bound inclusion latency or throttle a continuous backlog.

## Reproduction

Run a release build on local storage. Each invocation starts fresh and generates
the signed fixture before timing. Counts must be multiples of 512. For example,

```sh
cargo bench --locked -p actual-trash-server --bench storage -- drain 4096 128 0
cargo bench --locked -p actual-trash-server --bench storage -- load 16384 128 0
cargo bench --locked -p actual-trash-server --bench storage -- live 4096 500 50 0
cargo bench --locked -p actual-trash-server --bench storage -- live 2048 1000 50 500
cargo bench --locked -p actual-trash-server --bench storage -- live 16384 1000 50 0
```

* `drain` preloads the log with publication stopped and measures just the time
  to certify the backlog. `load` runs local publication concurrently, with a
  50 ms wait between rounds during admission and no intentional wait after it.
  Both use the real submission router, a local signing key and the production
  preparation and installation code. They omit witness validation and transport.
  The last two arguments set concurrency and pacing in microseconds. One
  publication is withheld for a quota check. Every sixteenth event is submitted
  twice. HTTP 503 retries count toward acknowledgement and inclusion latency.
* `live` submits unique events at a scheduled rate to the router in process.
  The production publisher contacts four independent validating witness stores
  over loopback HTTP, requiring three signatures. Arguments after the fixture
  size give events/s, batch delay in ms and the fourth witness's outage in ms.
  During the outage that witness returns 503 on growth requests. A successful
  catch-up proof is reported separately. The submission driver counts rejected
  requests without retrying. Latencies start at scheduled arrival, including
  any generator delay. Report rejections alongside latency percentiles.
* Admission rate ends at the last acknowledgement. Certification rate includes
  drain to the last covering checkpoint. Backlog measures acknowledged events
  minus the certified prefix at the observation time. HTTP acknowledgement is
  the client-side observation of durable admission. The separate
  acknowledgement-to-inclusion metric floors negative intervals at zero.

Measurements used the same Apple M4 Pro (14 cores, 48 GiB), local APFS SSD,
macOS 27.3.1 and stable Rust 1.101.0 as the [storage comparison](RESULTS.md).
The database and rollback record share a volume here for timing. The tests
exclude remote witness latency, TLS and physical power loss.

## Where time went

These intermediate runs used temporary timing probes during the 16,383-event
load. The stages overlap within selection. Installation excludes the transaction
commit and independent sync. All five runs published 37 growth checkpoints.

| Build | Path loads | Paths, s | Proofs, s | Apply, s | Independent validation, s | Install, s | Inclusion p99, s |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Baseline | 72 | 6.00 | 4.85 | 5.12 | 4.07 | 8.42 | 26.73 |
| Stage changes before quorum | 72 | 6.09 | 4.88 | 5.10 | 4.10 | 0.28 | 19.62 |
| Cache unranked summaries | 72 | 5.98 | 0.44 | 2.51 | 3.51 | 0.28 | 11.88 |
| Reuse paths when shortening | 37 | 3.22 | 0.44 | 2.55 | 3.55 | 0.28 | 9.27 |
| Parallel checks and hashing | 37 | 0.69 | 0.50 | 0.84 | 1.83 | 0.32 | 3.61 |

The same trace measured p99 from durable admission to durable publication at
26.71 s initially and 3.57 s with all optimizations. The log independently
validates the encoded batch before reservation in every configuration.
The scheduling change applies to the live publisher. The local signing
harness keeps its own timing policy throughout.

An isolated check alternated 64 new connections with 64 requests over a
shared connection for the same cached genesis response. Median loopback HTTP
time fell from 0.334 to 0.245 ms. The publisher still reuses a session for
retries within a round. Recheck connection setup costs with real network and
TLS conditions before changing cross-round pooling.
