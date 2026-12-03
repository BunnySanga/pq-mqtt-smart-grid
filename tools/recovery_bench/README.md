# Objective 3 layered benchmark

Start with the repository's real-broker Docker verification and the 13 F01 unit-style regressions. This tool is separate from the historical `tools/bench_recovery.py` results.

Use `python tools/bench_recovery_layers.py LAYER --output NEW_DIRECTORY --environment ENV --source-commit COMMIT`. Set `--attempts`, `--warmups` and `--blocks` for each run. Output directories are created exclusively so a rerun preserves the existing evidence. `--source-commit` identifies the production runtime. Each run also hashes the runtime and Python benchmark files it actually used.

| Layer | Scope |
|---|---|
| `e2e` | Full with resumption disabled, full with first credential issuance, and steady-state PSK_KEM resume. Direct endpoint calls on one thread, with separate CPU spans by role, production SQLite/fence, and simulated flash. |
| `tls` | Full and resumed hybrid TLS for the device and utility independently. Full starts with an empty cache and records issuance. Resumed starts from cold objects with a retained credential. There is no E2E traffic. |
| `combined` | Four TLS/E2E mode combinations across device, utility and both-endpoint restart. Independent spawned endpoints, real Mosquitto, two stream counters, and a verified application ACK. |
| `resources` | Separate Linux runs for sampled RSS and Python allocation measurements. |
| `failures` | Independent loss of the device TLS cache or E2E credential, followed by a normal recovery and protected alert. |
| `storage` | Utility SQLite sizing at 1 to 10,000 synthetic rows. The row payload width comes from a real enrollment. |

For a combined run, select `--workload queued` to keep an alert in the durable outbox before the restart, or `--workload warm` to reconnect the device's TLS link with both live E2E contexts. The default `live` workload sends a synthetic 64-byte alert after E2E confirmation. If only the utility restarts, a separate protected probe triggers the normal resync path on the surviving device. That probe is counted in the recovery traffic. Use `--profile` on a separate combined run to count and time TLS session serialization.

The combined timer begins after the graceful shutdown of affected endpoints and before replacement workers are spawned. It includes connection and readiness handling. Utility-first order applies when both restart. Stream counters count encrypted TCP stream bytes once per hop. The stop boundary is the observation immediately after authenticated settlement and required TLS-cache completion, so background MQTT control packets already observed can be included. The TLS adapter and MQTT CONNACK have separate boundaries in the component probe. The TLS ticket event is the first serialized ticket offered to the cache. Actual reuse in a cold TLS context validates it.

A fixed schedule retains failures, fallbacks, timeouts and warmups in `attempts.jsonl`. Report outcome counts alongside successful-mode latency. Confidence intervals describe successful block means where there are at least three blocks. Synthetic credential material stays in temporary fixtures. The evidence logs sizes, mode identifiers, source locations and opaque workload identifiers.

Current measurement limits include one test device, a local loopback relay, graceful shutdown, simulated flash, and one utility writer. RSS is sampled process memory on Linux. The profile run times serialization spans rather than decomposing the entire critical path. Hardware energy and endurance, WAN behavior, fleet-load capacity and broader fault coverage require separate evidence.
