# Objective 3: separate TLS, E2E and complete-recovery measurements

Date: 3 December 2026. Status: **measurement coverage audited; additional experiments not yet run**.
Published implementation reviewed: `14fe9e0bfbe9881b0d320c6ca5efefa9e048046e`.
This document supplements the 26 November documentation plan; it does not replace historical reports.

The subsequent [detailed execution plan](Objective3-Layered-Evaluation-Execution-Plan.md) expands these
requirements into ordered work packages, exact observation boundaries, a proposed file map, fault cases,
evidence schemas and completion gates. It also refines sampling to a fixed **attempt** budget; no additional
implementation or experiment is completed by either planning document.

## 1. The earlier plan already requires this work

Section 11 of `Objective3-Stateful-PASR-Documentation-Plan.md` requires:

- Recovery latency to an accepted protected message and to durable recovery credentials.
- Device-link and complete two-hop bytes separately, including TLS, MQTT, E2E and fallback.
- Device processing, peak RAM, flash footprint, persistent writes and wear.
- Utility lookup/write/fsync, records, pending state, database/WAL/backups and fleet concurrency.
- Failure, reboot, loss and reconnect-storm experiments, plus implementation/operational cost.

The original plan also distinguishes device-only, utility-only and both-endpoint state loss. Later user
approval authorized implementation as well as documentation; the original file remains a planning snapshot.

Those requirements are only partially fulfilled. TLS correctness tests and a combined benchmark are not a
complete per-layer performance evaluation. The original plan also requested a sealed-PASR comparator under
matched TLS/E2E settings; that experiment has not been supplied by the current disabled/full-versus-resumed run.

## 2. What has actually been measured

| Area | Evidence | Coverage and limit |
|---|---|---|
| Objective 1 TLS functionality/security | `tools/bench_objective1.py`, TLS integration tests, historical Objective 1 reports | Real hybrid TLS, refusal tests and a transport resumption test; no complete isolated TLS performance table |
| Objective 1 E2E cost | Historical handshake and message benchmarks | Application payload sizes and local processing; not total connection bytes or latency |
| Objective 3 E2E processing | `tools/bench_objective3.py`, local cases in `tools/bench_recovery.py` | Full/resumed payload, timing, Python allocation and credential data; no transport or native-memory coverage |
| Objective 3 TLS resumption | `tests/integration/test_tls_resumption.py` and real-broker tests | Actual cold-context resumption, fresh hybrid group and fallback on both links verified |
| Objective 3 complete recovery | Network cases in `tools/bench_recovery.py` | Both TLS links plus MQTT and E2E; aggregate encrypted streams, host CPU and simulated flash operations |
| TLS-only full/resumed performance | Not yet supplied | Handshake/ticket timing and bytes, CPU, RAM and persistence must be isolated per link |
| Layer interaction | Not yet supplied | Need all four TLS-full/resumed × E2E-full/resumed configurations |
| First accepted protected message | Not measured by the current empty-handshake ready timestamp | Add an actual protected ALERT and its authenticated acknowledgement |
| Fleet, WAN, hardware energy and MCU RAM | Not measured in the reviewed run | Separate facilities/experiments; never fill with host-derived guesses |

The complete-recovery benchmark records connection phases, but those phases include MQTT work. Its
`e2e_recovery_ms` includes message forwarding, callbacks and concurrent TLS processing; it is not pure E2E CPU.
The current capture sums both TLS links and does not save a device-link-versus-utility-link breakdown.
The current host CPU counter excludes the broker. Python allocation tracing excludes native cryptographic memory.

## 3. Existing values, with their boundaries preserved

All figures below come from `objective3-review/benchmarks.json`. They are the existing cloud Linux run,
without Docker, on real software and loopback networking with simulated device flash. No new measurements
were run for this document. The two columns use the same build with resumption disabled/enabled; they are
not measurements of two different source commits or of the user's Mac.

### E2E without TLS/MQTT transport

100 timed trials per configuration after 10 warmups; five separate allocation runs. Utility persistence is
durable SQLite plus a restore fence. Local CPU and flash-operation counters include modeled device boot.

| Metric | Disabled: full E2E | Enabled: PSK_KEM E2E resume |
|---|---:|---:|
| Handshake payload, bytes | 4,998 | 2,757 |
| E2E handshake median, ms | 2.215 | 2.096 |
| E2E handshake mean, ms | 2.365 | 2.541 |
| E2E handshake p95, ms | 3.557 | 4.605 |
| Boot + E2E median, ms | 2.292 | 2.384 |
| Host CPU including modeled boot, median ms | 2.294 | 2.385 |
| Python allocation peak increment, median bytes | 20,560 | 16,536 |
| Device E2E credential record, bytes | 0 | 182 |
| Utility E2E encoded credential, bytes/device | 0 | 242 |
| Current utility credential rows/device | 0 | 1 |
| Flash programmed bytes including modeled boot, median | 0 | 455 |
| Flash erased pages including modeled boot, median | 0 | 4 |
| Utility fenced transactions, median | 1 | 1 |
| E2E messages / confirmation round trips | 4 / 2 | 4 / 2 |

The E2E median improves slightly while the mean and p95 do not. This is not evidence of a consistent latency win.
Neither the 4,998-byte nor 2,757-byte figure includes MQTT, TLS, TCP/IP, retransmissions or radio framing.

### TLS-related data available now

| Metric | Disabled | Enabled | Interpretation |
|---|---:|---:|---|
| Device connection phase median, ms | 4.506 | 4.985 | TCP/TLS plus MQTT setup; not TLS alone |
| Utility connection phase median, ms | 4.037 | 5.000 | TCP/TLS plus MQTT setup; not TLS alone |
| Device TLS serialized cache, bytes | 0 | 1,299 | Includes cached-session binding/framing; excludes flash record wrappers |
| Utility TLS serialized cache, bytes | 0 | 1,298 | Per utility broker connection, not per meter; excludes SQLite overhead |
| TLS-only handshake bytes/time/CPU/peak native RAM | Not isolated | Not isolated | Must measure; cannot derive by subtracting independently measured medians |

Both full and resumed TLS use fresh hybrid key establishment. No operational early data is sent.

### Complete cold recovery: both endpoints restarted

Twenty timed trials per case after three warmups. MQTT persistent sessions are retained in both cases.

| Metric | Full TLS + full E2E | Resumed TLS + resumed E2E |
|---|---:|---:|
| Ready median, ms | 16.364 | 23.617 |
| Ready mean, ms | 17.028 | 24.151 |
| Ready p95, ms | 19.614 | 33.076 |
| Restart setup + ready median, ms | 21.133 | 29.457 |
| QoS-settled median, ms | 16.753 | 23.893 |
| Host process CPU median, ms | 16.316 | 22.268 |
| Encrypted stream bytes, both links, median | 23,801 | 15,296 |
| Client-to-broker bytes, summed across both links, median | 10,714 | 7,957 |
| Broker-to-client bytes, summed across both links, median | 13,087 | 7,339 |
| Device live flash records, bytes | 24 | 1,601 |
| Flash programmed bytes after boot, median | 0 | 1,642 |
| Flash programmed bytes including boot, median | 0 | 3,276 |
| Flash erased pages including boot, median | 0 | 4 |
| Reserved flash partition, bytes | 32,768 | 32,768 |
| New TLS connections | 2 | 2 |
| Successful timed recoveries / attempts | 20 / 20 | 20 / 20 |
| Complete native/process peak RAM | Not measured | Not measured |
| Broker CPU/RSS | Not measured | Not measured |

Ready means confirmed E2E establishment in this harness, not delivery of an application payload. Boot/setup,
disconnection detection, intentional backoff and radio attachment are outside the ready timer. The separate
restart-setup metric still does not include MCU or radio startup. Component medians do not add to total medians.

### Why storage remains

| Device live record in this fixture | Bytes |
|---|---:|
| Authenticated-time floor and its record wrapper | 24 |
| E2E credential and its record wrapper | 182 |
| TLS cached credential | 1,299 |
| Two TLS fragment hashes and record wrappers | 96 |
| Total | 1,601 |

Cold resumption requires retained credentials. Bounded state means one current logical credential, not zero
storage. Superseded flash records can remain physically present until the existing scrub/compaction rules erase
them. The live-byte count is neither total RAM nor all physical flash contents. It excludes firmware, certificates,
bank markers, stale log space and other unpopulated records. The reserved partition also supports outbox, command,
policy and recovery operations. Utility database pages/WAL/indexes and shared TLS credentials are separate costs.

### Why time can increase

The selected path retains fresh hybrid exchange and the same four E2E messages. It adds credential parsing,
serialization, rotation and safe storage. The TLS wrapper currently serializes its session after successful
reads, even when comparison later finds no credential change. That behavior is a profiling/optimization target.
Loopback offers little transmission-time benefit from fewer bytes, while scheduling and persistence remain.

The existing 44.3% higher median is a result for that run, not an intrinsic resumption penalty. A later short,
instrumented diagnostic changed the ordering; it is not a replacement benchmark. The original aggregate timers
cannot establish how much of the extra wall time each operation caused. Boot-time flash erases must not be
misattributed to a ready timer that excludes boot. Optimize only after matched profiling; do not remove durability
or authentication checks to obtain a faster number.

## 4. Required experiment matrix

Measure two complementary views: isolated components to explain cost, and real transport/application recovery
to establish user-visible behavior. Never present in-memory E2E timing as network recovery latency.

| Configuration | TLS at each affected hop | E2E | Purpose |
|---|---|---|---|
| A: disabled baseline | Full | Full, no recovery credential | Before resumption on the same build |
| B: TLS benefit | Resumed | Full, no E2E recovery credential | Isolate enabling TLS resumption |
| C: E2E benefit | Full | PSK_KEM resumed | Isolate enabling E2E resumption |
| D: selected system | Resumed | PSK_KEM resumed | After both layers enable resumption |
| E: enrollment cost | Full with TLS cache issuance | Full with E2E credential issuance | First connection overhead of enabling recovery |

Keep identity, class, policy, hybrid groups, payloads, MQTT QoS/session settings, machine, dependencies and
durability settings matched. No silent fallback is permitted in a successful-resumption result. Report fallback
as its own outcome. PSK-only and old sealed-PASR results are optional separately named comparators; do not mix
their security assumptions into the selected PSK_KEM result.

Run A-D for device-only reboot with utility still connected, utility-only restart with device still connected,
and both endpoints restarted. Do not disconnect an unaffected hop to simplify accounting. Run a separate brief
device network interruption with E2E keys/counters safely retained in RAM; no E2E handshake should occur there.
Include broker restart with and without retained MQTT/ticket state as distinct cases.

## 5. Measurement boundaries and complete metric register

Record timestamps per attempt for process/flash setup, TCP connection, TLS completion, usable TLS ticket arrival,
MQTT CONNECT/SUBACK completion, E2E start, verified Finished, durable utility rotation, authenticated final
message, durable device credential, first protected ALERT accepted, its authenticated ACK and QoS settlement.
Distinguish TLS client handshake completion from broker verification of the client's final flight. A full
connection can otherwise look ready before the server rejects the client certificate. Record whichever
observable confirms peer acceptance; do not invent an unobservable server timestamp.

| Category | Required metrics | Collection / qualification |
|---|---|---|
| Latency | Each boundary and complete recovery; median, mean, p95, min/max; confidence intervals | Monotonic clock, successful and failed attempts separated; p99 only with adequate sample support |
| Traffic | E2E payload by message; MQTT payload/framing/control/ACK; TLS handshake/record bytes; per-hop and total sent/received | Separate device link from utility link; count each network direction once |
| Packets/round trips | TLS flights, E2E messages, MQTT control exchanges, TCP packets/retransmissions | Socket byte counts alone are not packet captures; mark unavailable where capture is unavailable |
| Processing | Device, utility and broker CPU; KEM/authentication/HKDF/serialization, lookup and persistence spans | Separate processes or per-thread CPU attribution; inclusive profiling spans cannot be added as exclusive time |
| RAM | Idle and peak RSS/native heap plus Python allocations, device/utility/broker separately; incremental TLS/E2E cost | Python tracemalloc is supplementary, not total RAM; instrument isolated workers for peak attribution |
| Device storage | E2E/TLS live records, metadata, stale records, allocated partition, outbox and certificate/identity storage | Distinguish incremental recovery storage from complete device storage |
| Device writes | Programmed bytes, logical writes, erase count, compactions and latency per recovery | FlashSim supplies counts and host simulation time; physical flash latency/wear requires hardware |
| Utility storage | Encoded credential/device, pending/cache state, TLS cache/connection, indexes, DB/WAL/fence size, backup size | Measure growth at multiple device counts; do not multiply a one-row SQLite page allocation by fleet size |
| Utility writes | Transaction count/time, lookup time, fsync calls/time, logical/physical write amplification | Attribute TLS cache and E2E authority separately; actual disk IO requires OS instrumentation |
| Reliability | Success/attempt count, timeout/retry/fallback count, time to protected-message recovery, duplicate acceptance | Never discard failed trials from the denominator or hide fallback among successful resumptions |
| Load | Recoveries/s, queue depth, broker and utility saturation, concurrent device count and tails | Reconnect storms and background messaging; measure the actual intended scale |
| Network conditions | Controlled bandwidth, per-hop RTT, jitter, packet loss and outage length | Label emulated conditions; loopback is not a WAN/radio result |
| Energy | Joules/recovery, radio-active time, crypto and flash contribution | Real power measurement or an explicitly labeled supported model; otherwise not measured |
| Security | Replay/wrong-secret/cross-device/downgrade/revocation/expiry/crash/restore/policy enforcement results | Pass/fail and demonstrated compromise limits; no invented security score or proof |
| Practicality | Dependency support, code maintenance, operator restore procedure, database growth and update burden | Qualitative operational assessment linked to measured constraints |

Never add E2E payload bytes to already encrypted stream bytes: the payload is already inside that traffic.
The same E2E message crosses two broker-facing links, so logical payload totals and two-hop totals have different
counting scopes. Do not calculate TLS-only cost by subtracting separate-run E2E timings or medians.

## 6. Sampling and correctness gates

1. Preserve the user's local F01 telemetry-policy work. Its supplied 13-case test produces nine failures and
   four passes on the published Objective 3 tree. Integrate sender/receiver guards and run those tests before
   treating a combined implementation as validated. The complete local implementation diff is still pending;
   the test reproduction did not modify the user's Mac or the published branch.
2. Freeze source/dependency/broker/environment identifiers and collect the matching full regression result.
   Historical 723-pass evidence remains attached to its old snapshot; it does not cover the missing F01 cases.
3. Implement instrumentation with timing, memory and detailed profiling in separate runs. Use the real clients
   and broker; preserve authentication, fresh hybrid groups and durable storage throughout.
4. Start with a pilot to validate accounting and readiness boundaries. Run configurations in alternating or
   randomized blocks on the same host to reduce drift; retain trial order, warmups and all failures.
5. Use a planned budget of 1,000 timed attempts/configuration across multiple blocks for descriptive
   distributions; retain successes, fallback, failures and timeouts instead of running until a success target
   is reached. Report uncertainty and justify any smaller exploratory run. This is
   a sampling plan, not a claim that 1,000 observations prove rare-event reliability or production tail behavior.
6. Report means/medians/tails without choosing only the favorable statistic. Keep fixed workload, random seeds
   for network emulation and test parameters. Record broker CPU and machine load.
7. Check raw accounting: per-hop directions sum to total traffic; storage components sum to live records;
   actual TLS/E2E mode matches the configured case; authenticated application delivery occurs exactly once.
8. Run failures separately: missing/expired/corrupt/stale credentials, lost final messages, duplicate packets,
   power interruption and policy/revocation changes. Include their timeout/backoff costs in scenario results.
9. Produce three explicit result tables: TLS (each hop), E2E, complete system. Every row must be measured,
   analytically derived with its formula, not applicable, or not measured with a reason. Hardware-only rows
   remain not measured until hardware evidence exists.

## 7. Implementation and evidence outputs

Extend or split `tools/bench_recovery.py` into explicit TLS, E2E and combined runners with independent TLS/E2E
switches, per-link counters, milestones and separate process resource accounting. Add focused checks for the
instrumentation's boundaries/mode selection where errors would invalidate a result. Preserve the old runner's
results and report as dated evidence rather than silently overwriting them.

Store new JSON/CSV samples, environment and source hashes, mode assertions, accounting checks and a comparison
report. Link new work in `CLAUDE.md` and the roadmap. Keep security fixes, performance optimizations and timing
instrumentation identifiable so a reviewer can see what each result measured.

Current status: **plan audit and measurement specification complete; isolated TLS benchmarking, the four-way
comparison, additional resource instrumentation, and final combined-code validation remain outstanding**.
