# Chapter 15: Results, Limitations, Objectives 2 and 3, and Viva Preparation

> **Scope checked 2026-12-03.** Objective 1 explanations and measured results below describe the standalone
> baseline. For the full project's implemented stateful Objective 3 recovery, use
> [the current contract](../docs/STATEFUL-PASR.md) and [file/evidence status](../CLAUDE.md).
> Earlier TLS lifetimes and performance figures are observations from that baseline, not universal guarantees.


**Goal of this chapter.** This is the chapter to read the night before the viva. After it you can:

- state every result of Objective 1 with its evidence and its label;
- give **connection cost and per-message cost side by side**, for every kind of message, and for a meter's and a DER
  controller's whole day;
- say clearly what the results show and what they do not;
- list our limitations honestly, and say which later objective fixes each;
- explain what Objectives 2 and 3 will add, and why;
- answer the questions examiners are most likely to ask.

**Reading time:** about 60 minutes. Then practise §15.11 out loud.

**Where the facts come from:** the report's Chapters 4 and 5; the results
([OBJECTIVE1-REPORT.md](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/results/OBJECTIVE1-REPORT.md>),
[objective1.md](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/results/objective1.md>),
[objective1-scenarios.md](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/results/objective1-scenarios.md>)); and, for the preview of Objectives 2 and 3,
the design document BalaMP-Master.md (§14, §15). Every number keeps its label: **[DOCKER]** measured in our testbed on a
laptop, **[LIT]** from published measurements, **[ANALYTICAL]** calculated, **[SIM]** simulated.

---

## 15.1 The results in one table

| What | Result | Evidence |
|---|---|---|
| Live scenarios over a real broker | **11 of 11 checks pass** (S1–S8, with S7a–d) | [DOCKER], `tools/demo_objective1.py` |
| Downgrade, tampering, replay and forgery | **Every attempt refused**, each for the expected reason: A1–A10 in process, S7a–d live, N3 at the broker's TLS | [DOCKER], `tools/bench_objective1.py` |
| Cost per tier (64-byte content) | TELEMETRY **+0 B**, ALERT **+73 B**, CONTROL **+3,402 B** | [DOCKER] |
| Full end-to-end handshake | **4,998 B**; 0.275 ms (device) / 0.203 ms (utility) on a laptop | [DOCKER] |
| Automated tests | **493 pass**, 42 of them over the real broker, in three runs | [DOCKER] |
| Mutation testing | **172 of 173** deliberately injected faults caught; the survivor is proven harmless | [DOCKER] |
| Code reviews | Three independent reviews; every finding fixed, each with a test that fails on the old code and passes on the new | — |

Environment: Docker on a laptop (Linux aarch64), Debian 13.7, Python 3.13.5, `cryptography` 50.0.1, OpenSSL 3.5.7,
Mosquitto 2.0.21, Paho 2.1.0; measured on 21 October 2026.

---

## 15.2 The live scenarios

Two emulated devices, `meter-0001` (`smart_meter`: telemetry and alerts) and `der-0001` (`der_ctrl`: also commands),
the real utility program, and a real Mosquitto with hybrid-only TLS 1.3, all running their production main loops
[DOCKER]:

| Step | Scenario | Observed | Result |
|---|---|---|---|
| S1 | Connect, then the end-to-end handshake | meter: CH 2,493 B, SH 2,412 B, DF 46 B, FIN 47 B; both sessions bound to `nitk-grid v1` | PASS |
| S2 | TELEMETRY | 24-byte reading delivered as is, protected by the TLS hops | PASS |
| S3 | ALERT `cover opened` | 85-byte envelope; **the text is not in the bytes the broker carries**; 65-byte ACK cleared the outbox | PASS |
| S4 | Command `CURTAIL 50%` | 3,413-byte envelope with its 3,309-byte signature; verified, applied once, `OK` 83 B | PASS |
| S5 | GRANT, then a SETPOINT | GRANT 3,477 B (−5,000 to +5,000 W, ≤ 12/min, 1 h); SETPOINT 97 B; 2,500 W applied | PASS |
| S6 | Demand-response broadcast | ZONEKEY 134 B; event 3,440 B verified and accepted | PASS |
| S7a | Plaintext on an ALERT topic | refused: not an end-to-end envelope | PASS |
| S7b | Session key valid, wrong signing key | `REJECTED:signature`; not applied | PASS |
| S7c | S4's command sent again | refused as a replay; applied once | PASS |
| S7d | A client offering only classical X25519 | the broker refused the TLS handshake | PASS |
| S8 | Policy v1 → v2, handed over | signed policy 12,194 B verified everywhere; both devices re-established under v2 | PASS |

---

## 15.3 The attacks

| ID | Attack | Refused because |
|---|---|---|
| A1 | Broker changes POLICY_INFO in CH | CH failed authentication |
| A2 | Broker changes POLICY_INFO in SH | SH failed authentication |
| A2b | Broker changes the utility's key confirmation | utility key confirmation failed |
| A4 | Device still on an older, weaker policy | POLICY_INFO mismatch |
| A5 | Broker looks for an alert's text | not present: encrypted end to end |
| A6 | Plaintext on an ALERT topic | malformed alert envelope |
| A7 | Device asked to seal an alert for a TELEMETRY topic | not ALERT tier under its installed policy |
| A8 | Replayed alert | sequence number not newer |
| A9 | Replayed command | sequence number not newer |
| A10 | Command forged with a session key but not the command key | `REJECTED:signature`, not applied |
| N3 | Classical-only TLS client; TLS 1.2 client | handshake failure; protocol version |

**What this shows:** the broker cannot read alerts or commands, cannot forge or replay them, cannot downgrade a
device's policy or tier, and cannot force classical-only cryptography.

---

## 15.4 Connection cost and per-message cost, side by side

This is the table you asked for in Chapter 1: what a device pays **to get online**, and what it pays **per message**.

### Connection cost (paid once per connection or per session)

| Item | Bytes | Device compute on a 64 MHz Cortex-M4 | Paid |
|---|---|---|---|
| TLS 1.3 full handshake (hybrid, mutual ECDSA) | **4,695 B** [DOCKER T5] | 217 ms [ANALYTICAL from LIT] | Every TLS connection without a valid ticket |
| … with MQTT CONNECT/CONNACK and two tickets | **6,262 B** [DOCKER T5] | | |
| TLS resumed (still hybrid) | **3,613 B**; 4,438 B with CONNECT [DOCKER T5] | 41 ms | An eligible reconnect in the historical two-hour-ticket experiment |
| End-to-end handshake (CH + SH + DF + FIN) | **4,998 B** [DOCKER]; about 5.3 KB with MQTT and TLS [ANALYTICAL] | 91 ms | Every new end-to-end session |
| **Cold start** (TLS + MQTT + end to end) | **about 11.6 KB** on the device's link [ANALYTICAL] | **308 ms** (1.05 s on a 125 MHz Cortex-M0+) | First start, reboot, power cut, policy change, every 7 days |

Where the bytes go: the hybrid key shares are **50%** of a TLS handshake (2,336 B) and the hybrid KEM objects **92%** of
the end-to-end handshake (4,576 B). Where the compute goes: ECDSA 57%, X25519 22%, ML-KEM 21%.

### Per-message cost (64-byte content unless stated)

| Message | Tier adds | End-to-end envelope | MQTT PUBLISH | On the device's link, with replies | Device compute |
|---|---|---|---|---|---|
| Reading | **0** | none | 108 B | **157 B** (QoS 1) [DOCKER T5] | — |
| Alert | **+73 B** | 137 B | 178 B | **about 383 B** with the ACK [ANALYTICAL] | microseconds |
| Command | **+3,402 B** | 3,466 B | 3,504 B | **about 3.7 KB** with the status [ANALYTICAL] | 38–90 ms to verify [ANALYTICAL from LIT] |
| GRANT | — | 3,477 B | 3,515 B | about 3.7 KB | 38–90 ms |
| SETPOINT | — | **97 B** | 135 B | 157 B, plus one ACK per ≤ 30 s | microseconds |
| Broadcast event | +3,420 B | 3,484 B | 3,525 B | 3,547 B | 38–90 ms |
| ALERT ACK / status ACK | — | 65 B / 83 B | 107 B / 118 B | | microseconds |

### Once per policy release

| Item | Cost |
|---|---|
| The signed policy | **12,194 B** per device (handed over in this build) [DOCKER] |
| Verifying it | about 117 ms on a meter chip, at receipt and at activation [ANALYTICAL from LIT] |
| Afterwards | a new full handshake for every device |

### A whole day [ANALYTICAL from the measured sizes]

| Device and pattern | Connecting | Messages | Total a day | Share spent connecting |
|---|---|---|---|---|
| Meter, wakes every 15 min, full TLS | 601 KB | 15 KB | **0.62 MB** | 98% |
| Meter, wakes every 15 min, TLS resumed | 426 KB | 15 KB | **0.44 MB** | 97% |
| Meter, BATCH (4 wakes a day) | 25 KB | 15 KB | **about 40 KB** | 62% |
| Meter, PERSISTENT (stays connected) | 6 KB + about 9 KB of keep-alive | 15 KB | **about 30 KB** | about half |
| DER controller, a few commands a day | | about 14 KB of signatures | **about 0.10 MB** | |
| DER controller, set-point every 5 s, each signed | | | **about 61 MB**, 7 h of radio | |
| DER controller, set-point every 5 s, **GRANT + SETPOINT** | | | **about 3.3 MB**, 35 min of radio | |

**The two lessons of this table:**

1. **For a meter, getting online costs far more than all its messages together.** The tiers decide *what* is
   protected; the reconnect strategy (and, next semester, Objective 3) decides how many bytes a meter spends.
2. **For a DER controller, the signature per command is the cost to control**, and GRANT + SETPOINT cuts it by about
   18 times at high rates.

### Classical against ours: the price of post-quantum

| | Classical (X25519 + ECDSA) | Ours | Difference |
|---|---|---|---|
| Cold start | about 4.5 KB | about 11.3 KB | +6.7 KB, once per session |
| Reading, alert, set-point | the same | the same | **0** |
| Command | about 221 B | 3,466 B | +3,245 B per command |
| Policy | about 1.3 KB | 12,194 B | +10.9 KB per release |

---

## 15.5 What the results show, and what they do not

**They show:**

- the protocol works correctly, end to end, over a real broker with real hybrid TLS;
- every tested attack is refused, for the right reason;
- the exact size of every message (sizes are the same on any hardware);
- the tests would catch the removal of any security check but one (which is provably harmless).

**They do not show:**

- speed, memory or energy on a real meter: those are **estimates** from other researchers' measurements on similar
  chips [ANALYTICAL from LIT];
- behaviour on real radio networks (NB-IoT, LTE-M);
- a formal mathematical proof of the handshake's security.

**How to describe the testbed** (the results report's wording; say this):

> "We built a working software prototype and evaluated it on a Docker-based emulation testbed. The broker, the hybrid
> TLS and the NIST post-quantum algorithms are real, and real encrypted messages travel over real sockets. Only the
> devices are emulated: because we had no smart-meter hardware, we wrote programs that behave like a meter and a solar
> controller, running continuous loops like device firmware. So we can prove the protocol is correct and secure, and
> the message sizes are exact; device speed and energy we take from published microcontroller measurements, and
> hardware testing is our future work."

---

## 15.6 Our limitations, honestly

| # | Limitation | Why it is acceptable now | Fixed by |
|---|---|---|---|
| 1 | No real hardware; speed and energy are estimates | Correctness, security and sizes do not depend on hardware | Future work: an nRF9160 development kit and a Cortex-M board |
| 2 | No real radio network | Sizes and round trips are known; latency was modelled in the full project [SIM] | Future work |
| 3 | No formal proof | We rely on NIST algorithms in hybrid mode, attack testing and mutation testing | Future work: ProVerif or Tamarin |
| 4 | A new policy is **handed over** | Enough to prove the policy mechanism | **Objective 2** |
| 5 | **One** policy-signing key, **no revocation** | The key is offline and SLH-DSA is the most conservative signature | **Objective 2**: two keys, the recovery key can revoke the release key |
| 6 | Every new end-to-end session is a **full** 4,998-byte handshake | A network drop alone keeps the session | **Objective 3** |
| 7 | TELEMETRY is readable by the broker | By design: the utility runs the broker; any sensitive topic can be moved to ALERT by the policy | A policy choice |
| 8 | TLS certificates are classical ECDSA | Checked live only; post-quantum certificates would make each TLS handshake about 23.8 KB instead of 4.7 KB | Replace through the policy's CA set, before quantum computers arrive |
| 9 | The command key and the E2E key share one process in the prototype | Separation is a stated production requirement | An HSM in production |
| 10 | C0/C1 meters are protected classically up to their gateway | They cannot run any of this (Chapter 2) | Out of scope |
| 11 | Denial of service and traffic analysis | No protocol can force delivery; hiding sizes is costly | Detection only |
| 12 | Python prototype details: TLS uses the library's default suite; the class's TLS record size is not applied; no topic aliases or pipelining | Python's `ssl` and our client library cannot set them; a device's TLS stack would | A device implementation |

**Things we never claim** (design document, "what it does not claim"): "hardware-independent"; smart-meter performance;
"exactly-once" actuation; "formally verified"; a percentage speed-up of reconnection measured on real links.

---

## 15.7 Preview: Objective 2, PQC-FOTA (next semester)

**The problem it solves:** in this build a new policy is handed to each device, and the policy key cannot be revoked
(limitations 4 and 5). Devices also need **firmware** updates over their 15–20-year life, and a forged firmware is the
worst attack of all: it takes the device over for good (Chapter 2, §2.7).

**The idea:** one signed delivery pipeline for both firmware and policies, built on our Objective 1 (design document
§15):

| Part | What it does |
|---|---|
| **Signed manifest** | An offline station signs a small description of the update (type, class, version, length, SHA-256, Merkle root) with SLH-DSA-SHA2-128s: 8,031 B signed [DOCKER, full project]. Our policy becomes one artifact type, POLICY |
| **Delivery in parts** | The manifest and the chunks are cut to fit each class's packet limit (3 parts at 4 KiB), as **retained** MQTT messages, so sleeping devices find them later |
| **Merkle tree** | Each chunk carries a short proof, so the device checks every chunk on its own, in any order, keeping only a 32-byte root (about 6% extra bytes for a 1 MiB image in 4 KiB chunks [DOCKER, full project]) |
| **A/B slots** | The new firmware goes into the inactive slot; the device switches only if it boots and passes its self-test, otherwise it falls back |
| **Anti-rollback** | A version counter in protected storage, moved forward only after a successful boot |
| **Two trust anchors** | Two independent signing keys, A and B. Only B may revoke A, and A can never revoke B. A stolen release key is recoverable |

**Costs to expect** [ANALYTICAL, design document §22.8]: a manifest takes about 3.2 s of radio at 20 kbit/s; a 1 MiB
firmware about 7.4 minutes; verifying a manifest about 117 ms on a 64 MHz chip, once per update.

**How it builds on Objective 1:** it delivers **our** signed policy format, uses **our** class profiles (packet limits,
chunk sizes are already validated by validator rule 7), and the same SLH-DSA signer. That is why Objective 1 came first.

---

## 15.8 Preview: Objective 3, PASR-MQTT (next semester)

**The problem it solves:** every new end-to-end session is a full 4,998-byte, two-round-trip handshake (limitation 6).
After a feeder-wide outage, thousands of devices do this at once.

**Current implementation:** stateful policy-aware resumption, with standard TLS hybrid recovery at both hops.

| Part | Current behavior |
|---|---|
| Credential | Random public handle + secret PSK; one utility record per device |
| Selected profile | PSK_KEM with fresh X-Wing; PSK-only is an explicit comparison |
| Policy binding | Complete policy digest, identity, firmware, provisioning, expiry and inherited chain cap |
| Rotation | Replace only after valid fresh DF; device stores only after verified NT |
| Crash | Bounded retries; full independent authentication after unrecoverable NT loss |
| Revocation | Blocks full and resumed authentication; stale backup also requires trusted reconciliation |
| Timing | E2E data may travel in DF; total recovery includes TLS, MQTT, NT and durable commits |

**Historical sealed-ticket numbers from the full project, not the current v3 implementation** [DOCKER, full project; laptop]: full handshake 5,221 B; **PSK resume 761 B**
(−85%); **PSK+KEM resume 3,097 B** (−41%). Time to the first protected message on a modelled NB-IoT link fell from
8.25 s to 6.02 s (−27%) [SIM]. Note the honesty rule: the report's original "60–70% faster reconnection" was **not**
confirmed (round trips, not computation, dominate latency), so no single percentage is claimed.

**How it builds on Objective 1:** it resumes **our** end-to-end session, uses **our** key schedule and POLICY_INFO
binding, and reads the `resume` field our policy format already has.

---

## 15.9 Other future work

- **Hardware validation:** measure the handshake, command verification and energy on an nRF9160 development kit and a
  Cortex-M board.
- **A formal proof** of the end-to-end handshake in ProVerif or Tamarin.
- **Post-quantum TLS certificates** (ML-DSA) once small devices' TLS libraries support them, rolled out through the
  policy's CA set.
- **FN-DSA (Falcon)** for commands once its standard is final: 666-byte signatures instead of 3,309.

---

## 15.10 Numbers to remember

| Number | What it is |
|---|---|
| **0 / +73 / +3,402 B** | What TELEMETRY / ALERT / CONTROL add to a message |
| **108 / 178 / 3,504 B** | The MQTT packets for a 64-byte reading / alert / command |
| **4,998 B** | The full end-to-end handshake (CH 2,493 + SH 2,412 + DF 46 + FIN 47) |
| **92%** | Share of the handshake that is hybrid KEM objects |
| **4,695 / 6,262 B** | A TLS handshake / with CONNECT and tickets |
| **3,309 B** | One ML-DSA-65 signature (52× ECDSA) |
| **1,184 B** | One ML-KEM-768 public key (37× X25519) |
| **7,856 B** | One SLH-DSA-SHA2-128s signature |
| **12,194 B** | The signed policy (90% signature and two keys) |
| **97 B** | A SETPOINT; GRANT 3,477 B |
| **65 / 83 B** | ALERT ACK / status ACK |
| **0.275 ms / 91 ms** | The handshake on a laptop / estimated on a 64 MHz chip |
| **308 ms** | Estimated cold start on a 64 MHz chip |
| **97–98%** | A meter's bytes spent connecting, if it wakes every 15 minutes |
| **7 h → 35 min** | Daily radio time for 5-second set-points, signed each vs GRANT + SETPOINT |
| **11 / 11; 493; 172 / 173** | Live checks; tests; mutants caught |
| **7 days** | The longest any end-to-end session lives |

---

## 15.11 Viva preparation

### The two-minute explanation (practise it out loud)

> "Smart meters and solar controllers talk to the utility through an MQTT broker. That has two weaknesses: TLS protects
> only each hop, so the broker can read and change every message; and today's cryptography will be broken by quantum
> computers, while traffic can be recorded now and meters stay in the field for 15 to 20 years.
>
> Post-quantum algorithms fix the second problem, but they are 37 to 52 times bigger. So our design, PCHC-MQTT,
> protects each topic according to its importance, by a signed policy. Telemetry gets hybrid post-quantum TLS on every
> hop, at no extra cost. Alerts are also encrypted end to end between the device and the utility, so the broker cannot
> read them, for 73 extra bytes. Commands are also signed with ML-DSA-65, so nobody without the utility's command key
> can create one; frequent set-points use one signed GRANT and 97-byte SETPOINTs. The end-to-end session comes from a
> 4,998-byte handshake with three hybrid key encapsulations and no signatures. The policy is signed with SLH-DSA, a
> topic it forgets gets the strongest tier, and its identity is mixed into the session keys, so nobody can downgrade
> it.
>
> We built it in Python and tested it over a real Mosquitto broker with real hybrid TLS. All 11 live checks pass, every
> attack is refused, 493 tests pass, and they catch 172 of 173 deliberately injected faults. Next semester, Objective 2
> delivers firmware and policies over the air, and Objective 3 makes reconnection cheap."

### Likely questions, with short answers

**The problem and the idea**

| Question | Answer |
|---|---|
| Why not just use TLS? | TLS ends at the broker, so the broker reads and could change everything. Alerts and commands need protection **through** the broker |
| Why not protect everything the strongest way? | A signature on every reading would add about 318 KB a day to a meter's 15 KB, for a property readings do not need |
| Why three tiers? | Each adds one protection against one more attacker: the network; the broker; anyone without the utility's authority. There is no fourth attacker for a fourth tier |
| Why is telemetry only TLS? | The utility runs the broker and bills from readings; TLS protects them from everyone else, also against quantum recording. A sensitive topic can be moved to ALERT by the policy |
| What is new in your project? | End-to-end and post-quantum together, through the broker; protection chosen per topic by a signed policy that cannot be downgraded; post-quantum signed commands with GRANTs for fast control |

**Cryptography**

| Question | Answer |
|---|---|
| Why hybrid? | ML-KEM is young. If it has a hidden flaw, X25519 still protects; if a quantum computer breaks X25519, ML-KEM still protects. An attacker must break both |
| Why ML-KEM-768? | NIST's recommended default, category 3: margin for 15–20 years. 512 saves only a few hundred bytes; 1024 costs more for no need |
| Why sign commands that are already encrypted? | Anyone with the session keys could seal a command; only the command key can sign one. Tested live (S7b) |
| Why SLH-DSA for the policy but ML-DSA for commands? | The policy key cannot be replaced in this build and signs rarely, offline: it gets the most conservative, hash-only scheme. The command key can be rotated and signs often: the faster lattice scheme |
| Why are the certificates still classical? | They are checked live, so a future quantum computer cannot fake a past handshake; post-quantum certificates would make TLS 5–7 times bigger today. They can be replaced through the policy |
| Why no signatures in your handshake? | KEM-based authentication: only the utility can open the secret locked to its key, only the device the one locked to its key. Cheaper than signing on a device |
| What if the utility's E2E key is stolen? | The thief can read new sessions until a new policy names a new key; not past sessions (forward secrecy) and not commands (they need the command key) |
| Is AES quantum-safe? | Yes with 256-bit keys: Grover's algorithm only halves the bit strength |

**Security**

| Question | Answer |
|---|---|
| Can the broker downgrade a device? | No. POLICY_INFO is sealed inside the handshake and mixed into every key; any change makes the handshake fail (A1, A2, A4) |
| Can the broker replay a command? | No. The envelope's message number is refused (A9, S7c), and the command number is answered `DUP` and never applied twice |
| What if a meter is stolen? | It holds only its own keys and may use only its own topics. It cannot forge commands. Revoke it in the registry: its sessions close at once and its zones get new keys |
| What happens in a power cut during a command? | The intent log reports it honestly as `INTERRUPTED` (or re-applies it if it is idempotent, unexpired and newest). We promise "at most once", never "exactly once" |
| What if the device's clock is wrong? | Nothing in connecting depends on it: TLS skips certificate dates, and the handshake sets the clock from authenticated utility time |
| How does a policy change reach devices? | In this build, by hand: verified at once, kept in flash, activated at its time; devices re-handshake after a random delay. Over the network is Objective 2 |

**Implementation and evaluation**

| Question | Answer |
|---|---|
| Is this a simulation? | No. The broker, the hybrid TLS, the algorithms and our protocol code are real; only the device hardware is replaced by programs, like testing an app in a phone emulator |
| Why no hardware? | None was available. Correctness, security and sizes do not depend on it; speed and energy do, and we quote published measurements, clearly labelled |
| How do you know your tests are good? | Mutation testing: we disabled each security check in turn, and a test caught 172 of 173; the remaining one changes nothing observable |
| Did you write the cryptography? | No. ML-KEM, ML-DSA, X25519, the AEADs and HKDF come from the `cryptography` library; TLS and SLH-DSA from OpenSSL 3.5. We combine them |
| Are the laptop times meaningful? | Only to compare our own operations. For meters we quote estimates from published Cortex-M measurements, never laptop numbers |

### Hard questions, and honest answers

| Question | Answer |
|---|---|
| "Your 0.28 ms means nothing for a meter." | Agreed; that is why we label it [DOCKER] and give the [ANALYTICAL from LIT] estimate: about 91 ms on a 64 MHz Cortex-M4. And on NB-IoT the radio, not the computation, dominates |
| "Without a formal proof, how can you claim security?" | We claim what we tested: standard algorithms in hybrid mode, every listed attack refused, and tests that would catch a disabled check. A ProVerif or Tamarin model is our future work; we never say "formally verified" |
| "The broker can still drop everything." | Yes: denial of service is out of scope for any protocol. It can be detected (missing ACKs), not prevented |
| "Why trust the utility at all?" | It is the authority that runs the grid; every design must trust it. We limit even that: the command key is separate, and GRANT bounds are checked by the device itself |
| "If ML-KEM is broken tomorrow?" | Every key exchange is hybrid, so X25519 still protects until quantum computers exist; and the policy can move to another parameter set |
| "What if the policy key is stolen?" | In this build there is no revocation: that is a stated limitation, and exactly what Objective 2's two-anchor design fixes |

### Things never to say

- "exactly once" (say "at most once, with honest INTERRUPTED reports");
- "formally verified";
- "works on any hardware" or quoting laptop times as meter times;
- "quantum-proof" (say "designed to resist known quantum attacks; hybrid with classical");
- a single percentage speed-up for reconnection.

---

## 15.12 New words in this chapter

| Word | Meaning |
|---|---|
| Emulation testbed | Real broker, TLS, algorithms and protocol code, with programs standing in for device hardware |
| PQC-FOTA | Objective 2: post-quantum firmware and policy delivery over the air |
| Manifest | A small signed description of an update: type, class, version, hash, Merkle root |
| Retained artifact | An update kept by the broker so devices that wake later still find it |
| A/B slots | Two firmware areas; switch only after the new one boots successfully |
| Anti-rollback counter | A version number in protected storage that only moves forward |
| Trust anchor | A signing key built into every device's bootloader |
| PASR-MQTT | Objective 3: policy-aware session resumption |
| E2E resumption credential | A public random handle plus secret PSK; the utility holds one current record per device |
| PSK / PSK+KEM | Resumption modes: without / with a fresh key exchange (forward secrecy) |

---

## 15.13 The final self-test

If you can answer all of these without notes, you are ready.

1. In two minutes: the problem, our idea, what we built, how we proved it.
2. The three tiers, what each adds, and their byte costs.
3. The four handshake messages, their sizes, and what each proves.
4. Why three KEMs, and why no signatures in the handshake.
5. How the policy is protected against fake, mistaken and old versions.
6. A cold start's bytes, where they go, and when each part is paid.
7. Why a meter waking every 15 minutes spends 97–98% of its bytes connecting, and the fixes.
8. GRANT + SETPOINT: why, and the numbers.
9. The live scenarios and attacks, and what they prove.
10. Five limitations and what fixes each.
11. What Objectives 2 and 3 add, and why they need Objective 1 first.

The answers are in Chapters 1 to 14; the chapter for each is listed in the guide's [README](README.md).

---

**This is the last chapter.** Go back to [Chapter 1](Chapter-01-The-Whole-Story.md) and read its two-minute
explanation again: everything in it should now feel obvious.
