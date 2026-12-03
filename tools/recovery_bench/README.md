# Objective 3 layered benchmark

Start with the repository's real-broker Docker verification and the 13 F01 unit-style regressions. This tool is separate from the historical `tools/bench_recovery.py` results.

Use `python tools/bench_recovery_layers.py LAYER --output NEW_DIRECTORY --environment ENV --source-commit COMMIT`. Set `--attempts`, `--warmups` and `--blocks` for each run. Output directories are created exclusively so a rerun preserves the existing evidence. `--source-commit` identifies the production runtime. Each run also hashes the runtime and Python benchmark files it actually used.

| Layer | Scope |
|---|---|
| `e2e` | Full with resumption disabled, full with first credential issuance, and steady-state PSK_KEM resume. Direct endpoint calls on one thread, with separate CPU spans by role, production SQLite/fence, and simulated flash. |
| `tls` | Full and resumed hybrid TLS for the device and utility independently. Full starts with an empty cache and records issuance. Resumed starts from cold objects with a retained credential. There is no E2E traffic. |
| `combined` | Four TLS/E2E mode combinations across device, utility and both-endpoint restart. Independent spawned endpoints, real Mosquitto, two stream counters, and a verified application ACK. |
| `resources` | Separate Linux runs for sampled RSS and Python allocation measurements. With `--component tls`, only the selected TLS client role and broker are active. |
| `failures` | Independent loss of the device TLS cache or E2E credential, followed by a normal recovery and protected alert. |
| `storage` | Utility SQLite sizing at 1 to 10,000 synthetic rows. The row payload width comes from a real enrollment. |
| `fleet` | Offer 1, 10 or 100 test DER devices together to a fresh local broker and utility, with at most 16 device workers. Recovery delay includes waiting in the queue. |

For a combined run, select `--workload queued` to keep an alert in the durable outbox before the restart, or `--workload warm` to reconnect the device's TLS link with both live E2E contexts. The default `live` workload sends a synthetic 64-byte alert after E2E confirmation. If only the utility restarts, a separate protected probe triggers the normal resync path on the surviving device. That probe is counted in the recovery traffic. Use `--profile` on a separate combined run to count and time TLS session serialization.

The combined timer begins after the graceful shutdown of affected endpoints and before replacement workers are spawned. It includes connection and readiness handling. Utility-first order applies when both restart. Stream counters count encrypted TCP stream bytes once per hop. The stop boundary is the observation immediately after authenticated settlement and required TLS-cache completion, so background MQTT control packets already observed can be included. The TLS adapter and MQTT CONNACK have separate boundaries in the component probe. The TLS ticket event is the first serialized ticket offered to the cache. Actual reuse in a cold TLS context validates it.

A fixed schedule retains failures, fallbacks, timeouts and warmups in `attempts.jsonl`. Report outcome counts alongside successful-mode latency. Confidence intervals describe successful block means where there are at least three blocks. Synthetic credential material stays in temporary fixtures. The evidence logs sizes, mode identifiers, source locations and opaque workload identifiers.

`--attempt-timeout-s` bounds fixture setup and recovery. `--campaign-budget-s` stops starting attempts
after the recorded wall budget. Validation records both completed and planned counts. Combined runs
include matched block contrasts for B-A, C-A, D-A and their interaction.

Primary results cover one device, a local loopback relay, graceful shutdown, simulated flash, and one
utility writer. RSS is sampled process memory on Linux. The profile run times serialization spans.
The fleet diagnostic has its own scope and does not measure distributed capacity.

For a retained Docker container that ran the full software campaign with stages under
`/tmp/software-evaluation`, use `tools/archive_objective3_software.py CONTAINER NEW_DIRECTORY --pdf NEW_PDF`
with the report dependencies installed. It waits for the container, copies the evidence, validates
all primary block counts, roles and application milestones, and renders the report. A failed or
incomplete campaign leaves the exported files for inspection.
