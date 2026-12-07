# Objective 3: implementation review and measured recovery results

Date: 3 December 2026. Project: `BunnySanga/pq-mqtt-smart-grid`.
Original source baseline: `7b7acfe3cb38c35cfb4550cc67240a3e33ae40c8`.

The selected approach remains **per-device stateful PSK authentication with fresh X-Wing E2E key
establishment**, plus standard hybrid TLS 1.3 resumption independently on both broker-facing connections.
Short disconnections reuse an existing valid E2E context when its keys and counters remain together in RAM.
Missing or invalid recovery credentials require independent full authentication.

This review found and corrected implementation issues. It does not prove that every possible compromise
has been eliminated. Production deployment still depends on the limitations below.

## Review method and findings

An independent agent received the complete project context, requirements, current design and source changes.
It supplied the false-clone finding, deterministic flash race reproductions and seven additional regression
cases. Its final consolidated review was interrupted by a tool safety flag; the primary agent completed the
fixes, remaining checks, dependency review and measurements. This is not a completed external penetration
test or a formal cryptographic proof.

| Finding | Consequence before correction | Correction and evidence |
|---|---|---|
| Concurrent TLS-cache and application flash writes | The network thread could select the same NOR flash address as an outbox write, or interleave with a bank compaction. A valid queued alert or recovery state could be corrupted | Shared reentrant locking in `RecordStore` covers read snapshots, writes, compaction and scrubbing. Two deterministic threaded regressions verify both cache and promised alerts after reboot |
| Unknown/stale handles treated as clone alarms | An unauthenticated random handle, or normal lost NT, could manufacture a misleading compromise alarm | `credential_misses` is a bounded, neutral recovery diagnostic; no clone claim or automatic revocation follows from it |
| Refused MQTT CONNACK treated as ready | Both callbacks marked a connection ready and attempted subscriptions/application messages despite MQTT authorization refusal | Explicit refusal handling on both clients; tests require readiness to remain clear and no subscribe/publish |
| Failed TLS setup lacked explicit socket cleanup | Failure left cleanup dependent on object lifetime/garbage collection during repeated reconnection | Close the underlying transport immediately on setup/handshake failure; regression covers both stages |
| Outdated bundled crypto dependency | cryptography 50.0.1 shipped OpenSSL 4.0.2, in affected ranges of subsequently published advisories | Upgrade to cryptography 51.0.0 / OpenSSL 4.1.1, retain compatible pyOpenSSL 26.5.1, and rerun all tests and final measurements |
| Inconsistent TLS implementation claims | Some tables implied per-class cipher selection or small TLS record negotiation was already enforced | Tables now distinguish the actual two-suite allow-list and hybrid group pin from unimplemented MCU-specific suite selection/max_fragment_length |

Clients now explicitly offer only configured hybrid groups as well as checking the result. Tests additionally
exercise altered binding, expired cache, the absolute full-authentication age and malformed serialized TLS
credentials; each falls back to full hybrid TLS while independent E2E recovery still works.

The retained exception name `TicketReusedError` is an API compatibility name for unavailable or superseded
credentials. Its documentation no longer describes it as proof of cloning.

## Security and recovery assessment

| Situation / boundary | Assessed behavior | Remaining limit |
|---|---|---|
| Recorded RH/RS/DF and public handle | Fresh transcript and Finished proof prevent acceptance as a new authenticated session; RH alone does not consume authority | A malicious broker can replay, delay or suppress traffic and cause recovery work |
| Invalid binder or Finished | Reject without replacing the current credential or accepting bundled alerts | High-rate authenticated or unauthenticated traffic still needs operational rate limits |
| One device's PSK used under another identity/topic | Reject by credential/device/topic binding | Endpoint software flaws or excessive broker permissions can create other lateral paths |
| Stolen current PSK | May impersonate that device's symmetric resumption relationship, including the utility side to that device | Fresh KEM does not repair compromised authentication; revoke and use independent trusted credentials. ML-DSA command signatures remain a separate check |
| Stolen long-term device identity | Revoke and reprovision independent keys | A full handshake with the stolen key is not recovery |
| Full utility database/key compromise | Many device secrets and utility private keys are exposed | Stateful per-device records do not protect against utility compromise; isolate services and protect keys in production |
| Captured device's group keys | Current authorized group content may be exposed | Remove device, rotate affected groups and revoke broker access; false device reports can affect grid decisions |
| Expiry, absolute chain age, mode or firmware mismatch | Reject old credential; independent full authentication is available | Thresholds are policy examples, not experimentally optimized values |
| Same policy ID/version with changed content | Full canonical policy digest binds both full and resumed establishment | Trusted policy distribution remains an assumption |
| Policy/reprovision/revocation during a pending exchange | Recheck before commit; refuse obsolete authority | Administrative changes must use the supported APIs and trusted registry |
| Concurrent/stale credential rotation | Atomic parent-handle compare-and-swap prevents an old parent overwriting current authority | The prototype supports a single utility writer, not a distributed database service |
| NT lost after commit | Identical DF can recover cached NT; if cache/pending state is gone, full authentication recovers | A stale credential is an availability event, not sufficient clone evidence |
| Flash write interruption or concurrent TLS/application writes | Torn cache is rejected; serialized record operations and crash tests preserve valid stored state | FlashSim is a model; real flash, controller buffering and power behavior remain untested |
| Stale utility database restore | Independently preserved fence detects stale state and stops authority | Restoring the database and adjacent default fence together defeats the default prototype arrangement |
| Crash after fence advance but before DB commit | Fail closed until trusted operator reconciliation | This deliberately trades availability for avoiding restored authority |
| TLS cache altered, expired or under a different context | Full hybrid TLS, with identity/CA verification and no silent PSK-only downgrade | Server-side authorization and ticket policy remain broker responsibilities |
| TLS 0-RTT | No operational early data is sent | No replay-safety claim for a future 0-RTT extension |
| Short disconnect with valid E2E RAM | Reuse current E2E keys/counters; resume the affected TLS connection | Never reconstruct old traffic keys with reset counters from persistence |
| PQ claims | Fresh hybrid key establishment on selected TLS/E2E recovery paths | ECDSA TLS certificates remain classical; the custom E2E composition has no formal proof |
| Small-device memory claims | Only host Python allocations and simulated persistent bytes measured here | Native crypto buffers, MCU stack/RAM, hardware energy and endurance are not measured |

## Validation receipts

| Check | Result |
|---|---|
| Final full suite on cryptography 51.0.0 / OpenSSL 4.1.1 | **723 passed, no skips**, 304.79 s; includes real Mosquitto integration |
| Earlier suite before dependency upgrade | 723 passed, no skips, 315.92 s; preserved separately |
| New regression cases | 15 beyond the 708-case starting tree |
| Focused fix mutations | **4/4 killed by assertion failures** |
| Historical mutation target audit | All 232 patterns resolve once; full campaign not rerun |
| Dependency resolver | `pip check`: no broken requirements |

Receipts: [final pytest output](objective3-review/pytest-final.txt), [mutation results](objective3-review/fix-mutations.json).

The four focused mutation checks remove the flash lock, each refusal guard, and explicit TLS cleanup in
temporary source copies. A protection is counted only when a regression assertion fails. This is additional
evidence for the fixes; the entire historical 232-mutant campaign was not rerun. All 232 old mutation patterns
were checked for exactly one current source match.

## Comparison method

“Before” is a **same-build control with resumption disabled** (`NONE`, full TLS and full E2E on recovery).
It is not a claim that the old Git commit was benchmarked. This keeps hardware, dependencies, identity,
class, AEAD, persistence and transport constant and isolates the effect of resumption. The initial full
handshake of a resumption-enabled profile is separately measured because it issues a credential.

- One identity/class throughout comparisons: `meter-0001 / smart_meter`, AES-256-GCM E2E.
- Local tests: durable SQLite with external-fence fsync, simulated device flash, 100 timed trials per case
  after 10 warmups. Boot and handshake timings are separated. Python allocation tracing uses five separate
  runs so it does not distort the timed trials.
- Real broker: Mosquitto over loopback through a byte-counting TCP relay. The normal full/resumed cases
  recreate both endpoint objects and TLS contexts. MQTT sessions persist in both cases. Twenty measured
  trials follow three warmups; boot/database-open work and intentional reconnect backoff are outside these
  ready-latency measurements.
- RAM-retained recovery reconnects only the device TLS hop; the utility and E2E context stay alive. It is
  a distinct, smaller failure scenario, not a like-for-like replacement for a two-endpoint reboot.
- Credential-miss recovery deliberately leaves the device holding a handle absent at the utility. It
  measures timeout/retry and full-authentication fallback, using five trials after one warmup. The harness
  uses a two-second reply timeout and three tries; other deployments may configure different delays.
- Encrypted stream bytes include TLS records and MQTT traffic on the newly connected links through
  confirmation and QoS flushing. They exclude IP/TCP headers, kernel retransmissions and radio framing.
- Reported CPU is the host process containing device, utility and relay threads; it excludes the separate
  broker process. Tracemalloc excludes native OpenSSL/crypto and OS allocations. Neither is an MCU result.
- Flash programmed-byte/erase counts are model outputs, not measured hardware time or energy.

The script and all raw samples are included. Median, mean, p95, minimum and maximum are descriptive statistics;
the small network sample does not support production tail-latency or availability guarantees.

## Measured results

Measured on Linux x86_64, Python 3.12.16, cryptography 51.0.0, pyOpenSSL 26.5.1, OpenSSL 4.1.1 1 Dec 2026. Broker: Mosquitto 2.0.21 with system OpenSSL 3.5.9 29 Sep 2026. These are local substitute measurements.

### Local E2E processing and storage

| Metric | Resumption disabled: full | Enabled: initial full | Enabled: PSK_KEM resume | PSK-only comparison |
|---|---:|---:|---:|---:|
| E2E payload bytes | 4,998 | 5,053 | 2,757 | 417 |
| E2E handshake median, ms | 2.215 | 2.452 | 2.096 | 1.356 |
| Boot + E2E median, ms | 2.292 | 2.682 | 2.384 | 1.560 |
| Host process CPU median, ms | 2.294 | 2.684 | 2.385 | 1.562 |
| Python allocation peak median, bytes | 20,560 | 21,307 | 16,536 | 14,677 |
| Device E2E credential incl. flash record, bytes | 0 | 182 | 182 | 178 |
| Utility encoded current credential, bytes | 0 | 242 | 242 | 238 |
| Utility current credential rows for this device | 0 | 1 | 1 | 1 |
| E2E messages / confirmation round trips | 4 / 2 | 4 / 2 | 4 / 2 | 4 / 2 |

The 242-byte utility record is encoded data, not the whole database or an in-memory object. SQLite adds indexes/pages/WAL and a separate utility TLS cache. The measured empty and one-row credential table plus two indexes each occupy 12,288 allocated bytes; this small fixture does not measure fleet-scale disk growth. Python allocation peaks exclude native cryptographic/TLS memory.

### Real MQTT/TLS recovery

| Metric | Full TLS + full E2E | Both TLS links resumed + E2E PSK_KEM | Device reconnect, E2E RAM retained | Stale E2E credential, then full fallback |
|---|---:|---:|---:|---:|
| Ready median, ms | 16.364 | 23.617 | 4.231 | 6,023.343 |
| Ready p95, ms | 19.614 | 33.076 | 7.314 | 6,031.904 |
| Restart setup + ready median, ms | 21.133 | 29.456 | 4.232 | 6,030.483 |
| Settled/QoS flush median, ms | 16.753 | 23.893 | 4.663 | 6,023.694 |
| Host process CPU median, ms | 16.316 | 22.268 | 4.918 | 46.400 |
| Encrypted stream bytes, median | 23,801.000 | 15,296.000 | 4,472.000 | 28,678 |
| Flash bytes programmed incl. boot, median | 0.000 | 3,276.000 | 1,427.000 | 3,301 |
| Flash pages erased incl. boot, median | 0.000 | 4.000 | 0.000 | 4 |
| New TLS connections | 2.000 | 2.000 | 1.000 | 2 |
| Device TLS cached credential, bytes | 0 | 1,299 | 1,298 | 1,299 |
| Utility TLS cached credential, bytes | 0 | 1,298 | 1,299 | 1,300 |
| Device live flash record bytes | 24 | 1,601 | 1,600 | 1,601 |
| Successful measured recoveries | 20/20 | 20/20 | 20/20 | 5/5 |

**Interpretation:** selected recovery reduced E2E payload bytes by **44.8%** and measured encrypted stream bytes by **35.7%**. It used **1,577 additional live device flash bytes** in this fixture, within the same reserved 32 KiB flash store. However, cold recovery ready time was **44.3% higher** in this run. Durable TLS credential persistence and host scheduling are included; a cryptographic-operation saving does not imply a total reconnect speedup.

The previous upgraded-dependency run also did not demonstrate a cold-latency win:

| Upgraded-dependency run | Full ready median, ms | Resumed ready median, ms |
|---|---:|---:|
| First pass | 20.254 | 24.290 |
| Final pass with restart/flash counters | 16.364 | 23.617 |

The restart-setup metric includes utility shutdown/reopen, object reconstruction and simulated device flash boot; it excludes disconnection detection, device disconnect, intentional backoff, MCU startup and radio attachment. The median of component sums need not equal the sum of component medians.

**Practical consequences:** reuse a valid E2E RAM context for short outages. Choose stateful PSK_KEM for bounded credential management and bandwidth savings, while accepting the measured persistence cost. A stale-handle fallback costs roughly six seconds here because of three two-second retries; tune policy only after loss/outage experiments. Four simulated flash-page erases per cold resumed recovery are significant for endurance planning and must be measured on hardware. No hardware lifetime is inferred.

Raw final data: [benchmarks.json](objective3-review/benchmarks.json). Earlier upgraded pass: [benchmarks-upgraded-first-pass.json](objective3-review/benchmarks-upgraded-first-pass.json). The separately labelled pre-upgrade samples preserve the earlier environment and are not used as final performance evidence.

Production-source SHA-256 used for these measurements: `2f79db33321aa7791238ca76e346286c2b3fb1a97a664fe91ca0e88803af873d`.

## Metrics still required before deployment or comparative research claims

| Metric | Why it is not supplied as a measured result here |
|---|---|
| MCU stack/heap and native TLS/crypto peak RAM | Requires the target firmware/toolchain and hardware |
| Energy per reconnect and battery-life effect | Requires power measurement including the modem/radio |
| Real flash program/erase latency and endurance | FlashSim gives operation counts only |
| WAN/cellular latency, loss, jitter, mobility and retransmissions | This experiment is loopback, without a radio or WAN |
| Fleet throughput, reconnect-storm capacity, p99/p99.9 and queue limits | Requires concurrent load at the intended device count |
| Broker CPU/RSS, total process/native RAM and disk physical write amplification | Not included in the current instrumentation |
| Long-duration availability and trusted restore-drill time | Requires operational fault/backup exercises |
| Formal composition and side-channel assurance | Testing and local timings cannot establish these properties |
| Patched production broker/container validation | The canonical Docker image was not built here; the tested broker remains the labelled local substitute |

Dependency applicability and required deployment upgrades are recorded in
[dependency-review.md](objective3-review/dependency-review.md). In particular, this local Mosquitto version
must not be interpreted as a recommendation to deploy an old broker with password authentication.

## Reproduce and review

From a project virtual environment with the pinned requirements and a supported Mosquitto/OpenSSL installation:

```sh
python -m pytest -ra
python tools/bench_recovery.py --iterations 100 --network --network-iterations 20 > new-recovery-results.json
```

Use the tested local broker environment described in the raw data, or label results from another environment
separately. Do not overwrite previous results when rerunning.

Current protocol: [STATEFUL-PASR.md](../docs/STATEFUL-PASR.md). Exact changed files:
[implementation map](Objective3-Stateful-PASR-Implementation-Map.md). Full file register:
[stateful-pasr-file-status.csv](stateful-pasr-file-status.csv). Documentation authority and exclusions:
[CLAUDE.md](../CLAUDE.md). Existing historical reports and raw experiment results are preserved.
