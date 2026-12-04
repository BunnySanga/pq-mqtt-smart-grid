# Objective 3 software pilot evidence

[Execution plan and checklist](../../Objective3-Layered-Evaluation-Execution-Plan.md#software-evaluation-completion-checklist) ·
[Pilot PDF](Objective3-Pilot-Evaluation.pdf) · [Docker environment and reproduction](F01-environment.md)

Later component measurements and the frozen campaign settings are in the
[expanded software evaluation](../software-8deb9a9/README.md).

| Evidence | Result |
|---|---|
| [Docker regression log](docker-test-results.txt) | 741 passed, zero skipped at `99435af714dc1b62bbea04cd582ebb86c6572c97`. This includes the 13 supplied F01 regressions, the two real-Mosquitto policy rollouts, and three benchmark accounting tests. |
| [Combined pilot](combined-pilot/summary.json) · [raw attempts](combined-pilot/attempts.jsonl) | 360/360 successes across A–D and three restart scenarios. Completion requires protected alert acceptance, verified application ACK and required writes. |
| [Isolated TLS probes](docker-checks/tls/summary.json) | Device and utility measured separately, five attempts per role/mode. TLS client completion, broker acceptance and cache-save return are separate boundaries. |
| [Isolated E2E and CPU](e2e-docker-cpu/summary.json) | 30 attempts each for full, initial enrollment and PSK_KEM resume. No TLS or MQTT traffic. |
| [Queued alerts](docker-checks/queued/summary.json), [warm reuse](docker-checks/warm/summary.json), [single credential loss](docker-checks/failures/summary.json) | Correctness/performance probes with separate scopes. |
| [Resource smoke](docker-checks/resources/summary.json), [SQLite storage scaling](docker-checks/storage/summary.json), [TLS serialization profile](docker-checks/profile/summary.json) | Sampled process memory, simulated flash, SQLite fixture sizes and separate profiling. Synthetic storage row counts are not live connections. |

When both endpoints restarted, median encrypted stream traffic fell from **24,465 B** in A to **15,962 B** in D.
Median durable application recovery was **211.62 ms** in A and **212.03 ms** in D. This pilot establishes lower
traffic on the tested software setup. Its timings do not establish a general latency improvement.

The runtime tree and benchmark hashes in each manifest identify its exact inputs. The combined pilot records the
F01 runtime commit and the benchmark hash of the pilot version. Subsequent probes used committed harness revisions.
These are separate evidence sets. The final 12,000-attempt campaign, expanded resource work and fleet testing remain
separate from the pilot. No native-device, radio, energy or field performance claim is made.
