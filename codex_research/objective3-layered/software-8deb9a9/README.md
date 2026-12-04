# Objective 3 expanded software evaluation

**Pre-fix measurements.** The first software campaign stopped at the fleet stage. The
[socket cleanup follow-up](../socket-cleanup.md) records the diagnosis, fix and restarted campaign.

Frozen harness and runtime checkout: `8deb9a938fb0b34c24d398a231e92fd351420f4e`. Docker image manifest:
`sha256:b4e29907522bf8a31fd9bb6ebb7ac5452cba6ba7b1806e3eb57a232d22ebb12a`. The production tree is the
same as the [741-test F01 regression](../software-pilot/docker-test-results.txt). Software setup details
and reproduction commands for the preceding Docker images are in the [environment receipt](../software-pilot/F01-environment.md).

## Isolated TLS

One hundred timed attempts per role and mode in five blocks. All 400 succeeded in the requested mode.
Times below are medians unless identified as p95. Byte columns report the TLS stream observed at client
TLS completion. The CONNACK and first cache-write milestones are measured from connection start.

| Role and TLS mode | Client TLS, ms | TLS p95, ms | Accepted CONNACK, ms | First cache-write return, ms | Client to broker, B | Broker to client, B |
|---|---:|---:|---:|---:|---:|---:|
| Device full | 0.726 | 1.237 | 1.384 | 1.328 | 2,481 | 2,395 |
| Device resumed | 0.439 | 0.838 | 1.031 | 0.969 | 2,220 | 1,329 |
| Utility full | 0.730 | 1.482 | 2.713 | 2.631 | 2,475 | 2,395 |
| Utility resumed | 0.459 | 0.759 | 4.481 | 4.388 | 2,220 | 1,329 |

[Manifest](tls/manifest.json) · [raw attempts](tls/attempts.jsonl) · [summary](tls/summary.json)

## TLS resource probes

The sampled memory probes used one active role in a spawned client process and a separate broker
process. All 120 attempts passed. This is a separate tracing run from the timing table above.

| Role and TLS mode | Client RSS baseline, MiB | Sampled client peak, MiB | Sampled broker peak, MiB | Client cache, B | Device flash programmed, B | Utility fenced writes |
|---|---:|---:|---:|---:|---:|---:|
| Device full | 48.04 | 49.36 | 9.64 | 1,300 | 1,396 | — |
| Device resumed | 48.04 | 49.37 | 9.66 | 1,300 | 1,428 | — |
| Utility full | 48.83 | 50.24 | 9.64 | 1,300 | — | 1 |
| Utility resumed | 48.73 | 50.15 | 9.65 | 1,299 | — | 2 |

[Component PDF](Objective3-Component-Evaluation.pdf) · [resource summary](tls-resources/summary.json) ·
[sampled RSS](tls-resources/resources.jsonl)

Resumption shortened the client TLS operation for both roles. The resumed utility probe still reached
CONNACK later on this setup. Its median pre-TLS phase was 1.608 ms, compared with 0.238 ms for full TLS.
A resumed utility connection consumes the prior cached credential before the handshake. The measured
SQLite cache clear took 1.231 ms at the median; a full connection with an empty cache had no such operation.
The median post-handshake cache save was 1.349 ms on resume and 1.275 ms on full TLS. These timings show
where extra work occurred in this probe. Medians from separate intervals do not give an exact decomposition
of the end-to-end difference. This diagnosis is specific to the isolated utility TLS probe on this build.

## Isolated E2E

One hundred timed attempts in each path, in five blocks. All 300 succeeded. The test drives the endpoints
directly, with persisted utility authority and simulated device flash. The wall interval begins after
device boot. Device CPU includes boot; utility CPU covers utility-side dispatch.

| Mode | E2E payload, B | Median wall, ms | p95 wall, ms | Device CPU, ms | Utility CPU, ms | Exchange programmed, B |
|---|---:|---:|---:|---:|---:|---:|
| Full disabled | 4,998 | 2.218 | 3.933 | 0.459 | 0.640 | 24 |
| Full first enrollment | 5,053 | 2.565 | 4.049 | 0.585 | 0.581 | 206 |
| PSK_KEM resume | 2,757 | 2.435 | 4.379 | 0.422 | 0.496 | 239 |

[Manifest](e2e/manifest.json) · [raw attempts](e2e/attempts.jsonl) · [summary](e2e/summary.json)

The E2E payload dropped by 2,241 bytes relative to the full-disabled baseline. Resumption used less
endpoint CPU in this probe and performed additional modeled device writes. Its median wall time was
0.217 ms longer than full-disabled, so the CPU reduction should not be reported as a wall-time speedup.

## Fault evidence and remaining scope

The frozen image contains the same production checks as the F01 regression. This inventory links existing
defensive coverage and keeps it separate from timed performance probes.

| Invariant or recovery case | Existing verification |
|---|---|
| Selective fallback with retained TLS/E2E authority | [TLS resumption integration](../../../tests/integration/test_tls_resumption.py), [restart handling](../../../tests/security/test_restart.py), [credential-loss pilot](../software-pilot/docker-checks/failures/summary.json) |
| Replay, expired authority, current policy, and class/provisioning binding | [E2E resumption regression](../../../tests/security/test_resume.py), [stateful rotation and revocation](../../../tests/security/test_stateful_rotation.py), [F01 signed rollout](../../../tests/integration/test_telemetry_policy_mqtt.py) |
| Durable replacement, crash handling, and restore fence | [Flash power interruption](../../../tests/unit/test_flash.py), [flash/cache concurrency](../../../tests/security/test_review_flash_concurrency.py), [restore generation checks](../../../tests/security/test_restore_generation.py) |
| Local broker outage with subsequent application traffic | [Mosquitto outage regression](../../../tests/integration/test_publish_outage.py) |

The original [fleet attempts](fleet/attempts.jsonl) and
[diagnostic events](fleet-diagnostic/events.jsonl) record the pre-fix setup failure. The primary
campaign did not start on this version. See the [plan checklist](../../Objective3-Layered-Evaluation-Execution-Plan.md#software-evaluation-completion-checklist)
for the completion gate.
