# Fixed-build software campaign

Frozen source: `f1cf2ab8e88de27c6004729f2771a41bc0c0a6ab`. The
[Docker regression receipt](docker-test-results.txt) records **743 passed, zero skips** in 240.27 seconds.
It includes the F01 MQTT rollouts, cold TLS re-establishment, the socket-cleanup regression and
benchmark accounting tests.

[Fixed-build component PDF](Objective3-Fixed-Build-Components.pdf) ·
[Software checklist](../../Objective3-Layered-Evaluation-Execution-Plan.md#software-evaluation-completion-checklist)

See the [socket cleanup follow-up](../socket-cleanup.md) for the earlier fleet failure and why the
campaign was restarted on this production build. The
[expanded pre-fix component results](../software-8deb9a9/README.md) are a separate dataset.

The fixed schedule keeps isolated timings, resource probes, and the primary combined timing separate.
The primary uses 1,000 timed attempts in each of 12 cells. Final results will use the frozen
build's complete ledgers. The [software checklist](../../Objective3-Layered-Evaluation-Execution-Plan.md#software-evaluation-completion-checklist)
distinguishes this validated regression from the remaining campaign and final report.

## Isolated TLS timing

All 400 timed attempts succeeded in the requested mode, 100 per role and mode. Directional encrypted
byte counters stop at the client TLS completion milestone. CONNACK time starts at connection start.

| Role and mode | Median TLS, ms | p95 TLS, ms | Median CONNACK, ms | Client to broker, B | Broker to client, B |
|---|---:|---:|---:|---:|---:|
| Device full | 0.819 | 1.579 | 1.664 | 2,480 | 2,395 |
| Device resumed | 0.506 | 0.844 | 1.229 | 2,220 | 1,329 |
| Utility full | 0.906 | 1.681 | 3.587 | 2,476 | 2,395 |
| Utility resumed | 0.599 | 1.042 | 4.747 | 2,220 | 1,329 |

The fixed-build utility probe again completed the TLS operation faster on resume, while reaching
CONNACK later. The persisted cache clear was 1.334 ms at the median on resume. The full case started
with an empty cache. Read the [TLS summary](tls/summary.json) alongside the [manifest](tls/manifest.json)
and [raw attempts](tls/attempts.jsonl).

## Direct E2E timing

All 300 timed attempts succeeded, 100 per mode. Wall time starts after simulated device boot, device
CPU includes boot, and the byte counts exclude MQTT and TLS.

| Mode | E2E payload, B | Median exchange, ms | p95 exchange, ms | Device CPU, ms | Utility CPU, ms | Exchange programmed, B |
|---|---:|---:|---:|---:|---:|---:|
| Full disabled | 4,998 | 2.519 | 4.702 | 0.463 | 0.697 | 24 |
| Full enrollment | 5,053 | 2.702 | 5.051 | 0.596 | 0.759 | 206 |
| PSK_KEM resume | 2,757 | 2.357 | 3.771 | 0.427 | 0.630 | 239 |

[E2E summary](e2e/summary.json) · [manifest](e2e/manifest.json) · [raw attempts](e2e/attempts.jsonl)

## Isolated TLS process and storage resources

All 120 timed resource probes succeeded, 30 per role and mode. These are medians from the separate
resource run. RSS refers to sampled Linux process memory. The device program counts are simulated flash
bytes. The utility transaction count is the change in its persisted fence sequence.

| Role and mode | Baseline client RSS, MiB | Sampled client peak RSS, MiB | Sampled broker peak RSS, MiB | Encoded cache, B | Device programmed, B | Utility fenced writes |
|---|---:|---:|---:|---:|---:|---:|
| Device full | 48.04 | 49.36 | 9.64 | 1,300 | 1,396 | — |
| Device resumed | 48.04 | 49.37 | 9.65 | 1,299.5 | 1,427.5 | — |
| Utility full | 48.83 | 50.23 | 9.64 | 1,300 | — | 1 |
| Utility resumed | 48.73 | 50.16 | 9.65 | 1,299.5 | — | 2 |

[TLS resources summary](tls-resources/summary.json) · [manifest](tls-resources/manifest.json) ·
[raw RSS samples](tls-resources/resources.jsonl)

## Bounded local fleet and retained-credential loss

All nine local fleet batches succeeded on this build. The burst sizes were 1, 10 and 100 DER test
clients, with three batches per size. The driver runs up to 16 concurrent device recovery tasks and
includes waiting in that queue in recovery latency. It shares a Python process with the utility.

| Offered devices | Successful batches | Acknowledged per successful batch | Median batch throughput, devices/s | Median of batch offered-to-ACK medians, ms |
|---|---:|---:|---:|---:|
| 1 | 3 | 1 | 86.69 | 11.495 |
| 10 | 3 | 10 | 153.48 | 62.939 |
| 100 | 3 | 100 | 151.48 | 435.552 |

The separate persisted-credential loss runs also succeeded. When only the device TLS cache was absent
at boot, the device established full TLS and resumed E2E in all 10 attempts. When only its E2E
credential was absent, it resumed TLS and established full E2E in all 10 attempts. Each attempt reached
the authenticated application ACK and durable queue settlement.

[Fleet summary](fleet/summary.json) · [per-device fleet events](fleet/events.jsonl) ·
[Credential-loss summary](credential-loss/summary.json)

## Combined process and storage resources

All 360 traced attempts succeeded. The evidence validator independently checked each attempt's
requested and observed mode, authenticated ACK order, and sum of directional stream counters.
These medians are for the **both-endpoint restart** cases A and D. The summary includes all 12 cells.

| Configuration | Device sampled peak RSS, MiB | Utility sampled peak RSS, MiB | Broker sampled peak RSS, MiB | Device live flash, B | Device programmed bytes | Utility fenced transactions |
|---|---:|---:|---:|---:|---:|---:|
| A, full TLS and E2E | 49.51 | 50.32 | 9.70 | 24 | 145 | 3 |
| D, resumed TLS and E2E | 49.60 | 50.41 | 9.70 | 1,601 | 1,788 | 5 |

The reserved device flash remained 32 KiB. Each D endpoint retained a median 1,299-byte TLS cache
payload. Device and utility E2E credential sizes remain separate from TLS cache size. These probes
used process RSS sampling and Python allocation tracing, with timing excluded from primary results.

[Combined resource summary](combined-resources/summary.json) ·
[raw attempt, event and RSS records](combined-resources/raw.tar.gz).
Raw archive SHA-256: `8f47c95312daa93fb945f20f015872bf0de24163b6854064b16c41bcf478be4d`.

## Timing diagnostics

The profiling and two observer runs each retained 120 successful attempts, ten per cell. For D with
both endpoints restarting, median serialization work was 26 calls totaling 0.096 ms on the device
and 29 totaling 0.117 ms on the utility. Those spans measure the serialization calls only. In the
separate isolated utility TLS test the cache clear took 1.334 ms at the median. These findings support
retaining the existing serialization implementation while evaluating the combined wall times.

The median durable time with standard minus minimal observation varied by case from -5.32 to
+3.68 ms. The runs differ in capture detail and were run separately. This small comparison supplies
no stable overhead estimate to subtract from primary timings.

[Serialization profile](profiling/summary.json) · [standard observer](observer-standard/summary.json) ·
[minimal observer](observer-minimal/summary.json).

## Full-schedule collection

The primary experiment started on the frozen image after the completed profiling and observer diagnostics.
[The archive tool](../../../tools/archive_objective3_software.py) exports a retained campaign container
and verifies the expected 12,000 timed attempts across 10 balanced blocks, the 36 warmups, and the
mode, stream reconciliation, and authenticated acknowledgement evidence for successful attempts.
The summary tables preserve failures, timeouts, and fallback counts separately.

The [Docker driver](../../../tools/run_objective3_software.sh) records the stage order and budgets.
For a rerun, build the test image from a checkout with the specified runtime and benchmark hashes
and include that script under `tools/`. Run the container with `--network none` and without
`--rm` so the exporter can retrieve its evidence after exit. The original image and environment
details are recorded in the [socket cleanup follow-up](../socket-cleanup.md#restarted-campaign).
