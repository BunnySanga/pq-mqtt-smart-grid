# Objective 3: detailed implementation and evaluation plan

Date: 3 December 2026. **Status: F01 and the final Docker software campaign are complete.** The
[final software evidence](objective3-layered/software-f1cf2ab/README.md) includes the PDF, receipts and
run manifests. See the [completion checklist](#software-evaluation-completion-checklist) for the scope
of the evidence.

This plan turns the outstanding work in the session-resumption brief into executable work packages. It
supplements [the measurement audit](Objective3-Layered-Metrics-Plan.md) and preserves all historical reports
and raw results. The implementation inspected is commit `14fe9e0bfbe9881b0d320c6ca5efefa9e048046e`;
the preceding published measurement-plan update is `d634ff64001c3f2a76bc06ee5c7363fd2941123b` in
[draft PR 4](https://github.com/BunnySanga/pq-mqtt-smart-grid/pull/4).

## 1. Problem, outcome and non-negotiable boundaries

We need to answer four different questions with different measurements:

1. Does the combined implementation enforce the current policy and preserve authenticated recovery?
2. What does TLS resumption change on the device–broker and utility–broker connections separately?
3. What does E2E resumption change between device and utility?
4. What does enabling both change for delivery of a real protected application message, including time,
   traffic, processing, memory, persistent storage, failures and operational complexity?

The old **4,998 B versus 2,757 B** comparison is E2E handshake payload. The **23,801 B versus 15,296 B**
comparison is encrypted stream traffic summed across both links. Neither is a complete packet-level network
measurement. The recorded **16.36 ms versus 23.62 ms** cold-recovery median ends at E2E confirmation, not
at a delivered application message and authenticated acknowledgement. These observations remain valid within
their recorded boundaries; they cannot substitute for the missing measurements.

The selected system remains per-device stateful **PSK_KEM** E2E resumption with fresh hybrid establishment,
and independent standard TLS 1.3 hybrid resumption on both broker connections. Keep authentication, policy
checks, expiry, atomic rotation, durable storage, replay checks and the external restore fence enabled.
No operational 0-RTT and no implicit switch to PSK-only are allowed to improve a benchmark result.

“Before” and “after” primarily mean **the same corrected build with the feature disabled or enabled**.
They do not mean the user's old main branch versus a different dependency stack. A historical-version or
old sealed-ticket comparison, if subsequently run, needs its own clearly identified experiment.

## 2. Work packages and dependencies

| ID | Work package | Concrete output | Gate before proceeding |
|---|---|---|---|
| P0 | Preserve local work and freeze a reference environment | Source inventory, local-diff snapshot, environment manifest | Correct repository and source identified; no local work overwritten |
| P1 | Integrate and validate F01 | Sender/receiver guards, supplied regression tests, live policy tests | Required security and regression tests pass on the combined code |
| P2 | Build and validate measurement instrumentation | Independent TLS/E2E selection, event schema, counters, process workers | Observed modes, event boundaries and accounting verified |
| P3 | Measure the layers independently | Device TLS table, utility TLS table, E2E table | Correct handshakes, ticket handling and resource scope demonstrated |
| P4 | Measure real combined recovery | Four configurations, three restart scenarios, application acknowledgement | Real protected message accepted once; acknowledgement verified |
| P5 | Explain and, where justified, reduce overhead | Profiling report; separately tested optimization if warranted | Improvement has evidence and preserves all security/durability invariants |
| P6 | Exercise failures, storage growth and load | Failure ledger, storage curves, reconnect-load results | No unexplained security failures or unbounded state growth |
| P7 | Freeze final evidence and documentation | Raw samples, summary tables, new PDF, updated current documents | All core rows measured or explicitly qualified; reproducible commands recorded |
| P8 | Extend to network emulation and hardware | Separately labeled network/hardware evidence | Required facilities exist; otherwise these remain pending |

P0 → P1 → P2 → P3/P4 pilot → P5 if needed → P6 → final P3/P4 campaign → P7 is the primary order.
P8 does not block a truthful **software evaluation**, but it does block MCU, radio, energy and deployment
performance claims. A security failure stops performance interpretation until it is resolved; a slow but
correct result is still a result and must not be discarded.

## 3. P0 — preserve work and establish the testbed

### 3.1 Reconcile the project safely

The current execution environment is cloud Linux. The user's Mac folder is not mounted in this task:
`/Users/sangabalanarsimha/Desktop/Personal/Project/Major Project/`.
Attaching a folder to the project UI does not establish that this particular running task can read it.

When local access is available, record `pwd`, repository root, branch, HEAD, remotes and `git status` first.
Capture the complete diff without a pager and copy the untracked telemetry test into the work inventory.
Use a separate branch/worktree for integration. Preserve the original working directory and its uncommitted
`.gitignore`, MQTT endpoint changes and `tests/security/test_telemetry_policy.py`; do not reset or clean it.

The pasted local diff was truncated, so exact reconciliation with the user's implementation remains pending.
If it remains unavailable, implement the independently specified F01 fix in the review branch and label it
as that fix, not as a verified merge of unseen local changes. Perform the requested final comparison with the
Mac's commits and uncommitted diff only after the implementation/evaluation work and actual local access.

Do not merge directly to `main`. Continue through the existing review branch and PR. The standalone
Objective 1 repository and historical reports remain unchanged. Add a new scope note to current documentation
explaining that Objective 1's E2E payload results are not total TLS-plus-E2E cost.

### 3.2 Freeze a reproducible environment

The primary software campaign can run **without Docker** using Python, the pinned dependencies, a compatible
real Mosquitto broker and OpenSSL, plus SQLite and simulated device flash. Docker is optional packaging, not
a requirement of session resumption. A Docker run, a native Mac run and a cloud Linux run are different
environments and must have separate manifests and result tables.

Record at least:

- Git commit, production-code hash, benchmark-code hash, clean/dirty state and any patch hash.
- OS, architecture, CPU model/count, RAM, storage/filesystem, Python, dependency lock/pins and broker version.
- **Client and broker OpenSSL versions separately**, selected TLS version/group/cipher and certificate profile.
- SQLite version, journal/synchronous settings, fence location/assumptions, flash geometry and cache limits.
- MQTT client IDs, QoS, session expiry, keepalive, packet limits, ACL and retained-message fixture.
- Device identity/class, firmware/provisioning generation, policy digest, credential age and full-auth age.
- Idle host load, power mode where observable, concurrent jobs, CPU-affinity settings if used, and clock source.

Use test-only credentials. Preflight must actually establish full and resumed hybrid TLS on both roles.
Missing broker, unsupported negotiated group, failed mutual authentication or skipped required integration
tests are a blocked campaign, not a successful zero-cost measurement. Resolve required dependency changes
before freezing the final benchmark build; do not upgrade libraries halfway through a comparison.

**P0 done:** original work preserved, reference commit and environment manifest saved, required facilities
verified, and the testbed explicitly labeled cloud/native/Docker and simulated/physical device.

## 4. P1 — integrate F01 before claiming final correctness

### 4.1 Required behavior

In `pqgrid/mqtt/device_node.py`, `send_telemetry()` must resolve the actual topic against the **currently
installed policy** before publishing. The raw TLS-only path is permitted only for `Tier.TELEMETRY`.
ALERT, CONTROL, a stronger overlapping rule, or the conservative unmatched-topic default must reject it.
Use the existing policy resolver; do not implement a second wildcard matcher.

In `pqgrid/mqtt/utility_node.py`, the raw telemetry receive path must make the corresponding current-tier
check before accepting the payload. Preserve the existing unknown/revoked-device and device-class checks.
Put policy checking and acceptance under the same synchronization discipline as policy activation. A sender's
earlier policy decision does not authorize the utility to ignore its own newer policy.

Specify the race boundary explicitly: a publication authorized and queued before local policy activation
may already be in flight. After utility activation, subsequent acceptance must use the new policy. Tests
must establish this ordering with synchronization, not assume an already transmitted packet can be recalled.

Reject through the normal policy/envelope error path. Do not silently relabel raw telemetry as an encrypted
ALERT, suppress a failure, or weaken registry checks. F01 controls whether raw telemetry is allowed; it does
not make broker-visible Tier 1 telemetry end-to-end confidential.

### 4.2 Validation

The supplied 13-case regression currently reproduces **9 failures and 4 passes** on the published runtime:

| Cases | Required result |
|---|---|
| Explicit Tier 1, without an E2E session | Raw send and acceptance still work |
| Exact ALERT / CONTROL rule | Both sender and receiver refuse the raw path |
| Stronger overlapping wildcard | Strongest rule wins on both endpoints |
| No matching telemetry rule | Conservative default refuses raw telemetry |
| Stale sender policy, stricter utility policy | Utility refuses even if sender publishes |
| Unknown, revoked or wrong-class device | Existing registry checks still reject |
| Policy changed on live clients, then restored | Each message uses current policy without reconstructing clients |

Add only the missing integration evidence: real broker delivery with signed-policy activation through the
normal admission path; a policy transition while clients remain live; and repetition with full and resumed
connections. The supplied unit-style tests deliberately install already-admitted policies and do not test
signature verification or a live broker by themselves.

Run focused policy, MQTT, revocation, recovery, flash/cache and restore tests, then the full required suite.
The historical **723-pass** receipt stays attached to its old code snapshot; it is not proof that F01 passed.
Save command, source hash, test count, failures/skips and duration. Required integration skips must be resolved.

**P1 done:** the 13 supplied cases pass; additional live-policy cases pass; the combined build has a new
passing regression receipt. Do not predict the new total test count in advance.

## 5. P2 — build a measurement harness that cannot mislabel the result

### 5.1 Keep the architecture small

Add one proposed entry point, `tools/bench_recovery_layers.py`, with `tls`, `e2e`, `combined`, `resources`
and `failures` subcommands. Put shared configuration, worker/event handling, counters and summarization in
a small proposed `tools/recovery_bench/` package. These paths and interfaces are **planned, not present yet**.

Preserve `tools/bench_recovery.py` and its existing evidence. Reuse production TLS, MQTT, E2E, SQLite and
flash APIs; the new harness must not replace cryptography with mocks or bypass policy admission. Reuse test
PKI and fixture construction where useful, but factor out a shared helper only if it prevents real duplication.

Run device, utility and broker in separate processes for per-role CPU and resident-memory accounting. Keep
the controller, relay/counter and resource sampler separately attributable. Use fresh spawned workers for
cold-process cases, not a fork that accidentally retains live E2E keys or an OpenSSL session object.

Persist only the same device data that the application is allowed to retain. A test-only file-backed flash
image or external image owner can preserve FlashSim bytes across worker exit; its host I/O and timing must
be labeled simulation overhead. Never serialize a live endpoint object to make a “reboot” work. A graceful
stop and a forced process termination are different scenarios.

### 5.2 Independent configuration and observed outcome

Each attempt records requested TLS mode for each affected link, requested E2E mode, actual negotiated modes,
fallback reason and application outcome. The primary matrix is:

| Case | Affected TLS links | E2E establishment | Interpretation |
|---|---|---|---|
| A | Full | Full, resumption disabled (`NONE`) | Before enabling either form of resumption |
| B | Resumed | Full, resumption disabled (`NONE`) | Enable TLS resumption only |
| C | Full | Stateful `PSK_KEM` resume | Enable E2E resumption only |
| D | Resumed | Stateful `PSK_KEM` resume | Selected complete recovery design |
| E, separate | Full with cache collection | Full with E2E credential issuance | Enrollment/setup cost of enabling the feature |

For A/C, do not offer a usable TLS resumption credential. Record whether incoming tickets are ignored or
stored, and use the same defined disabled behavior throughout. Keep broker ticket configuration unchanged.
For B/D, seed valid caches through a successful prior authenticated connection, then discard live contexts
before a cold recovery. A cache being present does not prove it was used: assert `session_reused` and the
negotiated fresh hybrid group on every new TLS link.

For C/D, require a valid current E2E credential and observe RH/RS/DF/NT plus the expected rotation. For A/B,
observe the full-handshake path. Enrollment E must not be mixed with steady-state resume samples.
The resume policy field/digest necessarily differs between NONE and PSK_KEM; keep all other policy settings
matched and record the difference instead of claiming byte-identical policies.

A requested resume that falls back is retained as a **fallback outcome**, not silently counted as successful
resumption or dropped. Check actual E2E mode even if the public `establish()` call succeeds after fallback.
PSK-only and sealed-ticket PASR are optional, separately named research comparators; they are not required
to explain the current full-versus-PSK_KEM result.

### 5.3 Events and clocks

Record events at the actual operation boundary with `perf_counter_ns()`/a verified common monotonic clock.
Use per-attempt and per-link IDs, process/role IDs and local sequence numbers. Buffered observation must not
perform synchronous file writes, secret dumps or callbacks into protocol locks on the timed path.

| Event | What it establishes |
|---|---|
| `recovery_trigger`, `boot_start`, `boot_complete` | Controller release and modeled restart/setup boundaries |
| `tcp_start`, `tcp_connected` | Connection establishment, excluding DNS when using a fixed test address |
| `tls_start`, `tls_client_complete` | Client-side TLS operation boundaries |
| `peer_accept_observed` | Actual peer acceptance evidence; identify its source |
| `tls_ticket_available`, `tls_cache_durable` | Ticket processing and completed cache persistence |
| `mqtt_connack`, `required_subscriptions_ready` | Broker CONNECT acceptance and required receive paths |
| `e2e_start`, `df_verified`, `utility_rotation_durable` | E2E work, authentication and committed authority |
| `e2e_final_verified`, `device_credential_durable` | Device confirmation and retained next credential |
| `alert_enqueued`, `alert_sent`, `alert_accepted` | Actual application message progress, correlated by opaque test ID |
| `alert_ack_verified`, `outbox_ack_durable` | Authenticated acknowledgement and durable queue settlement |
| `qos_settled`, `attempt_end` | Transport bookkeeping and bounded trial completion |

Events form a partial order: a queued alert can be carried in DF before the final handshake confirmation.
Do not assume every event belongs in one serial chain. Do not invent server-side timestamps if the broker
does not expose them. Record absent/not-applicable events explicitly.

`connect()` currently waits for CONNACK; it is not proof that every needed SUBACK has arrived. Instrument
the subscription callbacks and distinguish a retained subscription from a newly acknowledged one. Do not
hide a readiness race by adding an unreported sleep or barrier outside the timer. If application correctness
needs a readiness fix, make and test that as a separate production change before the final campaign.

### 5.4 Validate the observer before trusting numbers

- A/B/C/D actually exercise four different configurations; wrong mode/group fails validation.
- Reconstructed processes load credentials from persistent stores; no live-session shortcut survives.
- Counters assign each connection to the correct role, including reconnects and failed attempts.
- Direction totals reconcile; timestamps have valid per-process ordering and observer drops equal zero.
- An MQTT PUBACK cannot satisfy the protected-message/acknowledgement completion condition.
- Missing events, refused connections, timeouts and worker crashes produce explicit failed records.
- Test observer-on versus observer-minimal runs. Quantify overhead; do not subtract an arbitrary constant.
- No PSK, ticket DER, private key, live traffic key or plaintext production data enters public artifacts.

**P2 done:** focused harness tests and a small real-broker pilot demonstrate every assertion above.

## 6. P3 — measure TLS separately on each connection

Run four component cells: device full, device resumed, utility full, utility resumed. Use the production TLS
adapter and each role's actual certificate/cache configuration against the real broker, with E2E disabled
for this component experiment. Retain fresh hybrid key establishment in both TLS modes.

Separate three boundaries instead of calling a whole `connect()` invocation “TLS time”:

1. **Handshake operation:** from TCP-connected/TLS-start to client TLS completion.
2. **Peer acceptance:** the earliest verifiable server acceptance observable. A TLS client returning from its
   handshake is insufficient by itself to prove the broker accepted the client's certificate/final flight.
3. **Usable retained state:** ticket processed and durable cache available for the next cold connection.

TLS 1.3 tickets can arrive after the handshake. Drive the receive path with a bounded, documented procedure
and verify the resulting cache by cold-context resumption. If a minimal MQTT CONNECT/CONNACK probe is needed
to obtain acceptance/ticket evidence with this broker/API, classify its bytes and duration as **TLS plus
acceptance probe**, separately from the handshake operation. Do not label that whole probe TLS-only.

Collect device and utility results separately, even if their configured algorithms are identical:

| Group | Required TLS metrics |
|---|---|
| Correctness | Requested/actual full or resumed, TLS version, group, cipher, peer verification, failures/fallbacks |
| Timing | TCP, client TLS operation, observed peer acceptance, ticket availability, cache persistence |
| Traffic | Client→broker and broker→client encrypted stream bytes; handshake/post-handshake windows; probe traffic |
| CPU | Client role CPU; separately measured broker CPU; serialization, parsing and persistence profiling spans |
| Memory | Role RSS baseline/peak/retained, Python allocations, native-allocation evidence where supported |
| Persistence | Encoded cache, wrappers, writes/erases or database transactions, save/clear counts and durations |

Encrypted TLS records after ServerHello cannot be perfectly classified as handshake versus MQTT merely by
looking at their outer packet type. Use TLS/API observations and bounded phase counters; disclose records
that straddle a boundary. Treat unsupported exact attribution as unavailable, not as a guessed subtraction.
If packet capture is available, report its capture point and headers separately from stream-byte counters.

**P3 TLS done:** two per-role before/after tables, actual resumption evidence, post-handshake ticket behavior
and clearly stated acceptance/traffic boundaries. No E2E work is included in the TLS component results.

## 7. P3 — measure E2E independently of TLS/MQTT

Use the real device and utility endpoint APIs directly with durable utility SQLite/fence and simulated
device flash. This isolates endpoint work; it is not a network-latency test.

Compare full NONE versus PSK_KEM resume. Also record full PSK_KEM with credential issuance as enrollment.
Measure each message's encoded length, total logical payload, protocol messages/confirmation round trips,
device and utility compute CPU, wall time, storage operations, Python allocations and process memory.
Report boot/setup separately, then boot-plus-establishment from the same attempt.

Profile KEM, authentication/HKDF, encoding, credential lookup, rotation and persistence with inclusive/exclusive
semantics identified. A RAM-only utility run may be a separate diagnostic, but cannot replace the durable
baseline. Repeated ciphertext lengths, message counts or source assertions are not timing measurements.

**P3 E2E done:** component table reproduces the current wire structure on the corrected build and explains
exactly which storage/boot costs its timing and memory rows include.

## 8. P4 — measure actual combined recovery

### 8.1 Required scenarios

Run A–D for each of the three primary scenarios: **12 core cells**, not one large mixed sample.

| Scenario | State intentionally lost | State retained | New TLS links counted |
|---|---|---|---:|
| Device restart | Device process/live TLS/E2E state | Device persistent records; utility process/DB and broker state | Device link only |
| Utility restart | Utility process/live TLS/E2E state | Utility DB/cache/fence; device process/flash and broker state | Utility link only |
| Both restart | Both endpoint processes and live TLS/E2E state | Valid persistent records at both ends; broker state | Both links |

For the one-sided cases, the surviving endpoint must transition through the real recovery/resynchronization
flow. Do not silently clear its live state just to force the intended E2E path. Record stale-session detection,
resync hints, rate limits, retries and delays; if that flow does not complete, fix or document the limitation
before calling the case successful. Do not disconnect the unaffected broker connection.

Use the existing utility-first startup order for the primary both-restart comparison so it remains
interpretable against the earlier harness. Record the order. Simultaneous startup is a separate sensitivity
case; it is not interchangeable with sequential startup.

Additional named scenarios:

- Brief device-link interruption with both live E2E contexts and counters intact: reconnect TLS/MQTT and
  reuse E2E. Require zero unnecessary E2E handshakes. This is not a cold reboot result.
- Broker restart with retained versus lost MQTT state. Record TLS ticket-key retention independently;
  retained MQTT subscriptions do not imply retained TLS resumption authority.
- Enrollment, expired credentials, stale handles/lost NT and other failure cases in section 12.

### 8.2 Two protected-message workloads

**Primary workload:** after verified E2E confirmation, call the normal `send_alert()` API with a fixed
64-byte synthetic payload. Record the generated alert ID for correlation. Require utility authentication,
correct application acceptance, the authenticated application ACK at the device and durable outbox settlement.
MQTT PUBACK and a successful publish call are not substitutes. Keep QoS, topic, class and payload constant.

**Queued-alert workload:** enqueue the same logical alert before the outage, retain it durably, then recover.
Allow production bundling in DF. Verify application acceptance exactly once, including retries, and the
corresponding authenticated acknowledgement/queue settlement. Keep its results separate because bundling
changes the critical path and bytes.

Initially use the existing smart-meter profile for all matched quantitative cells. Exercise other configured
classes in correctness checks; add a separately defined command/control workload if making control-latency
claims. Do not describe an ALERT-only result as a command-actuation or FOTA completion measurement.

### 8.3 Report several honest recovery times

| Metric | Definition |
|---|---|
| Protocol-ready time | Recovery attempt/network start → verified E2E confirmation; retained for historical comparison |
| Application recovery time | Recovery attempt/network start → first authenticated alert accepted by utility |
| Confirmed application recovery | Recovery attempt/network start → application ACK verified by device |
| Durable recovery completion | Start → required credential/cache and outbox writes complete for the selected mode |
| Restart-inclusive recovery | Controller boot/restart trigger → the same application/ACK/durability endpoints |
| Detection/backoff overhead | Fault trigger → recovery attempt start, with outage duration separately identified |
| Application message latency | Alert-send event → utility acceptance and → verified application ACK |

For durable completion, use the latest required event for that attempt; disabled modes have no new credential
to save. Do not serialize naturally concurrent steps just to obtain a sum. Compute every end-to-end duration
from timestamps in the **same attempt**; adding separately calculated component medians is invalid.

Keep a forced-recovery experiment distinct from an automatic-loop recovery experiment. The latter includes
actual detection/backoff behavior. On a single host, verify the clock shared by workers; across machines use
same-endpoint round-trip measurements or quantified clock synchronization, not unchecked clock subtraction.

**P4 done:** every core cell delivers and acknowledges a real protected alert, with actual layer modes,
per-link traffic, per-role resources and failure counts. Warm reuse and queued alerts have their own tables.

## 9. Full resource accounting: what “all metrics” will mean

The report must provide the following register. A missing facility produces **not measured + reason**, not
zero. “Not applicable” is reserved for a metric that genuinely does not apply to that case.

| Category | Required fields | Method and boundary |
|---|---|---|
| Latency | Mean, median, p95, min/max, uncertainty; all milestones in section 8 | Monotonic per-attempt events; success/fallback/failure separated |
| Traffic | Logical E2E bytes, MQTT application/control/framing bytes, encrypted bytes in each direction on each hop | Counters at named boundaries; include retries/fallbacks in attempt totals |
| Network transport | Packets, retransmissions, TCP/IP bytes, observed connection/handshake flights | Packet capture where available; never infer packet count from `recv()` calls |
| CPU | Device, utility and broker user/system CPU; controller/observer overhead separately | Per-process counters over the same trial window; retain whole-host scope explicitly |
| Work attribution | KEM, MAC/HKDF, encoding, TLS serialization, lookup, rotation, lock wait, persistence spans | Separate profiling run; nested/inclusive spans are not additive critical-path time |
| RAM | Baseline, sampled peak, retained RSS and increment per role; Python peak/retained allocation | Separate resource runs; distinguish Python, native process memory and MCU RAM |
| Device retained data | E2E credential, TLS cache, headers/hashes, time/policy/outbox state, long-term identities/certificates | Live logical records by category and full fixture inventory |
| Device allocated storage | Reserved partition, used/stale/free bytes, firmware/code footprint where built | Allocation is distinct from current live data; no MCU binary-size claim from Python source size |
| Device write cost | Programmed bytes, write operations, erase count, compactions, write amplification | Counts from FlashSim; host simulation duration separate from physical flash latency |
| Utility storage | Per-device credential and indexes, registry/state, pending memory, TLS cache per connection, DB/WAL/fence/backups | Measure growth at multiple fleet sizes and checkpoint states |
| Utility I/O | Lookups, transactions, commit/lock-wait durations, fence writes; OS disk bytes/fsync where available | Python `os.fsync` hooks alone miss SQLite's native internal I/O |
| Reliability | Attempts/successes, failed attempts, resume acceptance, fallback, retry, timeout, duplicate acceptance | Denominator includes all timed attempts; warmups logged separately |
| Capacity | Recoveries/s, active/pending counts, queue/lock waits, peak RSS, tails and rejection rate | Controlled arrival schedule; include queued time, not just serviced requests |
| Network sensitivity | Bandwidth, per-hop RTT/jitter/loss, outage duration, offered background traffic | Separate controlled/emulated network campaign with configuration and seeds |
| Energy/hardware | Joules/recovery, radio-active time, actual MCU RAM/flash and physical write latency | Real instruments/hardware; otherwise explicitly pending |
| Security | Threat/control/test outcome, expected residual compromise, invariant violations | Pass/fail/limitation evidence; no numeric “security percentage” |
| Practicality | Dependency support, persistence/backup procedures, restore/revocation effort, maintainability | Documented operational exercises and implementation limits |

For traffic accounting, total encrypted stream bytes equal device→broker + broker→device +
utility→broker + broker→utility over the declared interval. Count each hop/direction at one observation
point; adding both endpoints' send/receive views would double count it. Logical E2E payload is already inside
MQTT/TLS traffic, so it must not be added again to the encrypted total. Report connection setup, recovery
messages, the protected workload and retries separately where attribution is observable.

### 9.1 Memory measurements need their own run

Timing runs must not use `tracemalloc` or heavy allocation tracing. Start fresh role workers for memory
experiments and define baseline after necessary initialization but before the measured phase. Sample RSS at
a documented interval and report the achieved cadence and observer overhead. A millisecond-scale operation
can peak between samples; call the result **sampled peak RSS**, not exact peak memory.

Process high-water memory can include seeding, imports or earlier full handshakes. Do not attribute it all
to resumption. Keep whole-process high-water RSS separate from phase samples and retained cache cost. Convert
platform-specific RSS units explicitly. A native allocation profiler may supplement a supported Linux/Mac
run, but absence of one must not turn Python allocations into a “total RAM” claim. Process RSS is not MCU RAM
and does not include every kernel socket buffer.

Memory increments can be noisy or negative because of allocator reuse. Report raw baseline/peak/retained
values and the formula rather than clamping inconvenient values. TLS and E2E share libraries and allocations;
their isolated peaks cannot be added to predict combined peak RAM.

### 9.2 Explain persistent storage instead of treating it as a failed optimization

Resumption needs retained credentials after a reboot. Measure separately:

1. Existing non-resumption state that would be present anyway.
2. Incremental E2E recovery records.
3. Incremental TLS recovery records and wrappers.
4. Allocated but unused space and obsolete physical records awaiting compaction/scrubbing.
5. Writes and erases needed to maintain these records safely.

The historical device total is **24 + 182 + 1,299 + 96 = 1,601 B** for its populated live records. It is not
the entire physical device or its 32 KiB reserved partition. Re-measure this breakdown after the correction
and new workload, because outbox activity and cache sizes can change it. A disabled-resumption device still
needs identity/policy/other application storage; “0 B recovery credential” never means “0 B device storage.”

On the utility, keep the **per-device E2E row** separate from the **per utility-to-broker connection TLS cache**.
Measure database growth at proposed sizes **1, 10, 100, 1,000 and 10,000 devices**, stopping at a recorded
resource limit. Record logical encoded bytes, table/index pages, main DB, WAL, fence and a completed backup.
Use the same measurement point before/after checkpointing; checkpoint work must not disappear from operational
cost. Report average and marginal growth, not “one-row page allocation × device count.”

Use normal enrollment for a smaller end-to-end sample. A larger schema-population/rotation experiment may
isolate storage scaling, but label it as such; it does not demonstrate 10,000 live MQTT clients. Test repeated
rotation and bounded pending-state cleanup at a fixed population. Separate credential storage growth from
legitimate registry, deduplication, outbox and queued-command state.

## 10. Sampling, statistics and fair comparisons

### 10.1 Three campaign levels

| Level | Proposed budget | Purpose |
|---|---|---|
| Harness smoke | A few explicitly labeled attempts per cell | Mode selection, events, accounting and failure handling only |
| Pilot | 30 fixed timed attempts per core cell after documented warmups | Detect unstable methods, estimate runtime and profiling targets |
| Final core campaign | 1,000 fixed timed attempts per core cell in 10 blocks of 100 | Descriptive distributions and uncertainty on the frozen build |
| Separate memory campaign | Initially 30 independent measured repetitions per required configuration | RSS/allocation/persistence variability without distorting primary timings |

For the 12 combined cells this is 12,000 final timed attempts, not 1,000 total. The four isolated TLS cells
and the two main E2E component cells have their own recorded budgets. Enrollment, warm reuse, queued alerts,
faults and load sweeps use separately preregistered budgets after the pilot; do not imply the exhaustive cross
product of every scenario, class, payload and network profile has been tested.

**Refinement of the earlier plan:** use a fixed number of **attempts**, rather than stopping when a desired
number of successful recoveries has been collected. Retain successes, fallback, errors and timeouts. This
prevents stopping rules from hiding poor reliability. Any shortened campaign must be labeled exploratory.

Warmup count is fixed before the final run and logged. Use balanced randomized ordering of configurations
within scenario blocks, independent fixtures with comparable credential age, and record the random seed.
Use cryptographically fresh protocol randomness; the scheduling seed must not replace cryptographic RNG.
Do not roll back a live utility DB/fence to reset an experiment. Create a new test fixture or perform normal
enrollment/rotation for the next block.

### 10.2 Statistics and exclusions

- Save every raw attempt and calculate mean, median, p95, min/max, counts and uncertainty using a documented
  quantile method. Use block-aware resampling for confidence intervals; do not assume adjacent trials are
  independent when host drift or continuous credential rotation creates correlation.
- Report resumption-conditional latency and overall recovery success/fallback probability together. A
  timeout is a bounded failed/censored attempt, not a successful sample equal to the timeout threshold.
- At 1,000 observations, p95 has limited tail support. Do not promise production p99/rare-event reliability;
  expand the campaign and report uncertainty before making such claims.
- Keep all legitimate slow observations. Exclude only predefined invalid measurements such as observer data
  loss, record the reason, retain the raw attempt and rerun the entire affected comparison block if necessary.
- Report workload and environment changes as new runs. Do not pool Mac, Linux, Docker, diagnostic tracing
  and uninstrumented timing to obtain a larger sample.

For any cost metric, report absolute change `after − before` and percentage change
`100 × (after − before) / before` where the baseline is nonzero. For incremental storage with a zero
baseline, report bytes rather than a meaningless infinite percentage.

Compare B−A for enabling TLS when E2E is full, C−A for enabling E2E when TLS is full, and D−A for the complete
change. These are matched configuration contrasts, not a subtraction that reconstructs pure TLS CPU.
The interaction in block means, `D − B − C + A`, can show that combined effects are not additive. Explain
uncertainty; do not add component medians or sum peaks from separate processes/runs.

Estimate runtime after the pilot using measured per-attempt duration, resets/enrollment, warmups and fault
timeouts. Set a recorded per-attempt deadline and campaign resource budget. Do not promise a fixed completion
date before the facilities and pilot runtime are known.

## 11. P5 — determine why recovery is slower before optimizing

The earlier cold-run median increased while bytes decreased. That is a hypothesis-generating observation,
not proof that resumption intrinsically increases latency. Loopback provides little transmission-time benefit
from fewer bytes; fresh hybrid exchange, credential lifecycle, persistence and scheduling still cost time.

Run a separate profile over matched A–D pilot cases. Count and time:

- Actual TLS handshake operations on each hop and E2E cryptographic operations.
- `_capture`, session serialization/deserialization, unchanged-versus-new ticket observations and saves.
- Flash cache clears/saves, record compaction/erase activity, outbox changes and modeled boot work.
- Utility cache and E2E transactions separately, fence updates, commit/lock-wait time and SQLite I/O where observable.
- MQTT callbacks, subscription readiness, thread/process wakeups, retries and recovery fallback/backoff.

The present TLS wrapper serializes after successful reads before detecting unchanged session data. This is
an inspection-supported optimization candidate. Measure its call count and cost first; do not attribute the
entire old latency difference to it. Inclusive profiling time across threads is not an exclusive wall-time
decomposition, and boot work cannot explain a timer that starts after boot.

If justified, implement one targeted change in a separate commit, using supported backend behavior where
possible. Any new ticket-arrival callback must be reviewed for lifetime, threading, exception and shutdown
behavior with the pinned CFFI/OpenSSL adapter. Preserve ticket capture after post-handshake messages,
context binding, cache bounds, expiry, safe clearing, durable replacement and cold-context resumption.

Do not skip fresh hybrid exchange, policy checks, fsync/fence operations or crash-safe writes just to beat
the old number. Re-run the relevant ticket-arrival, cache-corruption, power-loss and flash-concurrency tests,
then repeat the matched benchmark on the optimized build. Preserve the pre-optimization dataset. If no safe
optimization improves the evidence, report the measured bandwidth/storage/latency tradeoff honestly.

**P5 done:** documented bottleneck evidence and either a validated improvement or a justified decision to
retain the correct implementation. A latency speedup is not a mandatory pass condition.

## 12. P6 — failures, compromise limits and capacity

### 12.1 Fault and security matrix

Use controlled test identities and stores. For expected rejection cases, application acceptance is failure;
for recoverable cases, record the entire recovery path and its time/bytes, including failed first attempts.

| Family | Cases | Required invariant / observation |
|---|---|---|
| Authentication | Wrong PSK, fabricated handle, changed identity/class, tampered proof | No unauthorized E2E acceptance; failures do not consume a valid credential |
| Replay | Old RH/DF/NT, duplicate packets, replayed protected alert | Fresh authentication remains required; allowed duplicate replies do not duplicate application delivery |
| Layer separation | TLS cache lost but E2E valid; E2E invalid but TLS valid; one hop resumed and the other full | Each layer chooses its own valid path; no accidental blanket reset or downgrade |
| Expiry | Ticket just before/at/after expiry; full-auth chain boundary; clock rollback | Independent authentication when required; no indefinite renewal or stale-state acceptance |
| Context change | Policy, firmware, provisioning or trust context changes | Old credentials cannot bypass current bindings; permitted re-establishment follows normal authorization |
| Revocation | Device revoked before/after cache issuance and before resumed delivery | Current utility authorization blocks both full and resumed E2E paths |
| Bad TLS state | Missing/corrupt/oversized/wrong-context cache; backend refuses ticket | Bounded error or full authenticated hybrid fallback; no leaked sockets or silently weaker group |
| Commit/NT loss | Drop final message after utility commit; duplicate/resend final flight | At most one current authority; documented retry/full fallback; stale handle is not a clone accusation |
| Concurrent attempts | Two valid resumptions from one parent; interleaved policy/revocation | Atomic compare-and-swap permits only valid committed authority; current policy remains authoritative |
| Device crash | Terminate around cache, outbox and credential writes; inject byte-level flash interruptions | No accepted partial credential or reused live traffic state; safe recovery within documented guarantees |
| Utility crash | Before/after verification, fence advance, DB commit and final publish | No acceptance before required durable authority; known fence/commit gap fails closed |
| Restore | Stale DB with current independent fence; absent/mismatched fence | Service refuses stale state; no automatic counter reset to trust an old backup |
| Broker behavior | Drop/reorder/duplicate/modify E2E messages; restart broker | Authentication/confidentiality hold for protected tiers; availability loss is reported |
| Input/resource bounds | Malformed/large packets, forged-handle flood, pending saturation | Bounded work/state, documented refusals, recovery after pressure is removed |
| F01 | Current policy forbids raw telemetry | Both endpoints enforce the tier; valid Tier 1 remains explicitly broker-visible |

Clock-boundary tests can use a controlled clock; no need to wait 24 hours or seven days in real time. Packet
loss/delay tests must still exercise real timeout/retry logic. A graceful `stop()` is not a power-loss test.
If the host cannot model a hardware power interruption, identify the byte-level simulator or process-crash
boundary precisely. Never claim a shared-folder fence protects against rolling back that same entire folder.

Broker TLS resumption and certificate revocation require separate analysis: do not assume a resumed TLS
connection revalidates a client certificate's current revocation status. Demonstrate the actual broker/ACL
and utility enforcement point and whether existing connections are terminated. A test that only rejects at
E2E does not prove transport-level access was revoked.

### 12.2 Explicit stolen-device reasoning

Test distinct exposures: one device's E2E PSK, its TLS cache, its long-term private credentials, and its
authorized group secrets. Record what the attacker can do with each and with their combination.

Per-device E2E secrets must not authenticate as another device or expose a utility private key. However,
a stolen PSK can permit impersonation within that device–utility relationship, subject to the other layer's
authorization; test both peer directions. Fresh KEM material does not repair stolen authentication authority.
Compromise of a device can also expose its authorized shared-group data and enable its permitted operations.

Revocation/reprovisioning, isolation of other devices and denial-of-service limits need evidence. A compromise
of the utility's credential database is a different, wider threat. Per-device rows alone do not secure that
database, its backups, process memory or the utility application. Tests cannot prove the absence of every
implementation vulnerability; formal analysis of the custom composition remains a separate task.

### 12.3 Load and operational checks

Begin with a measured single-device baseline, then proposed reconnect batches of 10 and 100 devices. Increase
only after the harness and host have capacity. Record offered arrival times, queueing, completion rate, per-role
CPU/RSS, pending state, storage activity, latency tails and rejection/fallback rate. Include a bounded
unrecognized-handle load alongside legitimate recoveries.

Do not use a sequential test that submits the next request only after the previous completes to make a
reconnect-storm claim. Retain intended arrival time so queued work is counted. Report generator saturation
separately from broker/utility saturation. The prototype supports one utility writer; a multi-writer failover
claim is outside this implementation and requires new design work.

Exercise backup creation, one approved restore/reconciliation drill, per-device revocation/re-enrollment,
disk-full/write-failure behavior and cleanup after aborted attempts. Measure or document operator steps and
availability impact. Maintain separate state accounting for current credentials and all other application data.

**P6 done:** every required fault has a pass/fail/explicit limitation with reproduction evidence, resource
growth is bounded as designed, and measured capacity is stated only up to the tested load.

## 13. P8 — what still needs network facilities or real hardware

After the local software campaign, use controlled network profiles to test whether fewer bytes help on a
constrained link. Proposed starting profiles are loopback, a 20 ms/1 Mbit/s device path and a
100 ms/100 kbit/s device path; add loss in a separate sweep, for example 0%, 0.1% and 1%. These are synthetic
research profiles, not claimed smart-grid field measurements. Specify whether delays are one-way or RTT and
which hop is affected; keep the utility link independently configured. Validate the achieved network profile.

A TCP byte relay cannot faithfully create packet loss/retransmissions by dropping arbitrary stream bytes.
Use a suitable network emulator for those claims. If permissions/facilities are absent, leave packet-loss
results pending. Cross-host/WAN runs need their own setup and timestamp method; do not relabel a delayed
loopback experiment as a real WAN trial.

Physical-device work requires an identified target board, an implementable runtime, actual flash/storage
configuration and a repeatable power-measurement setup. Measure peak RAM/stack, firmware footprint, flash
write/erase latency, recovery time, radio-active duration and integrated energy per attempt. Host Python
allocation and simulated erase counts do not establish these values or MCU deployability.

Do not buy hardware or choose an expensive platform as an implicit part of this plan. First document the
target requirements and facilities already available. Missing facilities remain visible in the final report.

## 14. Proposed file changes and deliverables

The following is a work map, not a statement that these edits or new files already exist.

| Path / area | Planned change | When |
|---|---|---|
| `pqgrid/mqtt/device_node.py` | Current-tier guard for raw telemetry; minimal observation/readiness hooks only if needed | P1, then P2 |
| `pqgrid/mqtt/utility_node.py` | Receiver tier guard; observe subscriptions, acceptance and acknowledgement boundaries | P1, then P2 |
| `pqgrid/policy/engine.py` | Reuse existing `tier_for`; change only if a demonstrated resolver defect exists | P1 |
| `tests/security/test_telemetry_policy.py` | Integrate the user's supplied 13-case regression | P1 |
| `tests/integration/test_telemetry_policy_mqtt.py` (proposed) | Live broker and admitted-policy transition tests | P1 |
| `pqgrid/mqtt/tls.py`, `pqgrid/mqtt/client.py` | Minimal TLS event access; profile and conditionally optimize ticket capture | P2/P5 |
| `pqgrid/persistence/tls_cache.py` | Observe cache sizes/save/clear operations without changing authority semantics | P2/P5 |
| `pqgrid/persistence/flash.py`, `device.py`, `utility_db.py` | Reuse counters or add minimal observation; preserve locks and durability | P2/P6 |
| `pqgrid/e2e/handshake.py`, session/outbox handling | Observe verification, rotation and application settlement; fix only demonstrated defects | P2/P6 |
| `tools/bench_recovery_layers.py` (proposed) | One CLI for independently selected layer/scenario experiments | P2 |
| `tools/recovery_bench/` (proposed) | Small shared configuration, workers, events, counters, resource and summary helpers | P2 |
| `tests/unit/test_recovery_metrics.py` (proposed) | Mode selection, accounting, deadline and summary invariants | P2 |
| `tests/integration/test_recovery_metrics.py` (proposed) | Actual modes, protected application completion and cold-worker behavior | P2/P4 |
| Existing TLS/cache/rotation/replay/restore/concurrency tests | Extend only for uncovered behavior and optimization regressions | P1–P6 |
| `codex_research/objective3-layered/<run-id>/` (proposed) | New manifests, raw samples, logs and summaries | Each campaign |
| `CLAUDE.md`, roadmap, implementation map, file-status CSV | Exact completed/pending work and new source/evidence links | Each completed package |
| Current protocol/master/learning documents | Correct measurement scope and behavior if implementation changes | P7 |
| New final evaluation Markdown and PDF | Problem, methodology, results, tradeoffs, threats and pending work | P7 |
| Historical reports and `objective3-review/` | Preserve; reference as earlier evidence | Always |

Prefer benchmark-side observers/wrappers where they accurately expose an event. A production observer must
be optional, bounded and incapable of changing authentication decisions or performing slow I/O under locks.
Avoid a broad runtime refactor merely to add metrics. Keep F01, instrumentation and any optimization changes
separately reviewable. The historical benchmark runners remain available to reproduce their original scope.

### 14.1 Per-run evidence contract

Each new run directory should contain:

| File | Contents |
|---|---|
| `manifest.json` | Source/environment/configuration, units, sampling plan, boundaries and limitations |
| `attempts.jsonl` | One record per warmup/timed/fault attempt, including failed and timed-out attempts |
| `events.jsonl` | Correlated timestamps, role/link IDs and bounded operation metadata; no secrets |
| `resources.jsonl` | CPU/RSS/storage/I/O samples with scope, cadence and run type |
| `summary.csv` and `summary.json` | Reproducibly derived tables with counts and uncertainty |
| `validation.json` | Mode/group, accounting, event-order, application-acceptance and secret-output checks |
| `test-results.txt` | Commands, required suite outcome and source hash |
| `README.md` | Exact reproduction commands, exclusions, failures and human-readable interpretation |

Use a versioned schema. Every metric includes a unit and measurement scope; unavailable values are `null`
with a reason, not zero or an unexplained empty cell. Keep packet captures, if any, separately labeled and
limited to synthetic test traffic. Do not commit private credentials, caches, SQLite secrets or TLS key logs.
Keep heavyweight public evidence outside git if needed, with an immutable location/checksum in the manifest.

The [benchmark harness notes](../tools/recovery_bench/README.md) describe the implemented CLI. Each published
run identifies its scope and exact benchmark inputs in its manifest.

## 15. P7 — final result presentation and acceptance criteria

The final report must lead with separate tables before discussing the combined tradeoff:

1. **Device↔broker TLS:** full versus resumed, with handshake, acceptance and ticket-persistence boundaries.
2. **Utility↔broker TLS:** the same comparison with utility-specific CPU/RAM/cache and broker cost.
3. **Device↔utility E2E:** full versus resumed, excluding transport, plus enrollment separately.
4. **Complete recovery:** A/B/C/D by restart scenario, ending at protected delivery, verified ACK and durability.
5. **Storage and writes:** incremental recovery records versus complete fixture allocation, per device and utility.
6. **Security, failures and practical limits:** tested behavior, fallback cost, compromised-device scope,
   operational exercises and facilities still missing.

Explain the reason for any latency difference using the new same-run milestones and separate profile,
not just an intuition about fewer bytes. State when a result is inconclusive. Do not select only a favorable
median if mean/tail or reliability worsens. A valid conclusion may be: less traffic, more retained storage,
and workload-dependent recovery latency. The comparison must establish whether that tradeoff meets the
project's explicit requirements; it does not prove superiority over unbenchmarked published alternatives.

### Software evaluation completion checklist

- [x] F01 is integrated in the combined source, with supplied and live-policy regressions passing.
- [x] F01 and the socket cleanup have a [fixed-build Docker regression receipt](objective3-layered/software-f1cf2ab/docker-test-results.txt) with required broker tests and zero skips.
- [x] Both TLS roles have separate full/resumed timings, traffic and process resource results in the [fixed-build evidence](objective3-layered/software-f1cf2ab/README.md).
- [x] E2E full/resumed component measurements and enrollment cost have separate fixed-build tables.
- [x] A–D are measured for device-only, utility-only and both-endpoint restart with observed mode evidence.
- [x] Each successful primary attempt verifies protected alert acceptance, authenticated acknowledgement and durable settlement.
- [x] Warm E2E reuse, single credential loss and queued alerts have separately labeled fixed-build evidence.
- [x] The resource tables distinguish retained data, allocated storage, sampled process RAM and simulated writes.
- [x] All 12,000 planned timed attempts are accounted for. The final PDF records both startup failures, uncertainty, observer results and scope.
- [ ] Failure/security results and capacity limits have reproducible evidence; no unresolved critical finding is hidden.
- [x] Raw primary ledgers reproduce the summary and matched effects. Manifests identify the frozen source and Docker environment.
- [x] The current documentation links to the final campaign and PDF.
- [x] The final software PDF records methodology, results, startup failure evidence and scope.
- [x] Results are included on the draft PR #4 review branch.
- [x] The user's Mac F01 changes were reconciled with the reviewed PR base in an isolated checkout.

### Separate deployment/research completion checklist

- [ ] WAN/emulated-loss evidence exists before corresponding network-performance claims.
- [ ] Hardware RAM, timing, flash/endurance and energy are measured on an identified target before hardware claims.
- [ ] Independent restore fencing, backup/secret protection and revocation procedures are deployed and exercised.
- [ ] The custom E2E composition has the required formal/security assurance for the intended deployment.

Unchecked items indicate remaining evaluation scope. Hardware implementation is excluded from the current
software evaluation.
