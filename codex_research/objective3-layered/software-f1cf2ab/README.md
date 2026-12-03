# Fixed-build software campaign

Frozen source: `f1cf2ab8e88de27c6004729f2771a41bc0c0a6ab`. The
[Docker regression receipt](docker-test-results.txt) records **743 passed, zero skips** in 240.27 seconds.
It includes the F01 MQTT rollouts, cold TLS re-establishment, the socket-cleanup regression and
benchmark accounting tests.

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
