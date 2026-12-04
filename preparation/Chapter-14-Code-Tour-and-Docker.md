# Chapter 14: A Tour of the Code, with Hands-On Runs in Docker

> **Scope checked 2026-12-03.** Objective 1 explanations and measured results below describe the standalone
> baseline. For the full project's implemented stateful Objective 3 recovery, use
> [the current contract](../docs/STATEFUL-PASR.md) and [file/evidence status](../CLAUDE.md).
> Earlier TLS lifetimes and performance figures are observations from that baseline, not universal guarantees.


**Goal of this chapter.** After this chapter you can:

- find any part of our design in the code, and say how big each part is;
- follow a reading, an alert, a command and a handshake through the code, function by function;
- explain the two main loops that keep the devices and the utility running;
- explain how the 493 tests are organised, and what mutation testing proved about them;
- run the tests, the live demo and the benchmark yourself, in Docker, and read their output;
- point at the exact line of code that produces each byte of our costs.

**Reading time:** about 45 minutes, plus about 20 minutes if you do the runs. New words are in **bold** the first time
and collected in the word list at the end.

**Where the facts come from:** the Objective 1 folder itself: its
[README.md](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/README.md>), the code in [pqgrid/](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/tree/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/>), the tests in
[tests/](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/tree/c0b168fe9e7768f39f142f37bec6067b08aed652/tests/>), the tools in [tools/](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/tree/c0b168fe9e7768f39f142f37bec6067b08aed652/tools/>), the
[Dockerfile](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/docker/Dockerfile>) and the results report; and the report's Chapter 3 (§3.9) and
Chapter 4 (§4.1, §4.6).

---

## 14.1 Where the code is

The standalone Objective 1 build is in its own private repository, linked above at a pinned commit.
The tree below describes that repository; it is not a folder present in this checkout:

```
 objective 1/
   pqgrid/        the implementation (about 5,700 lines of Python)
     suite/         the cryptographic building blocks
     policy/        the policy: model, format, tier engine, validator, signature
     e2e/           the end-to-end handshake, session keys, ALERT and CONTROL envelopes
     commands/      CONTROL: signed commands, GRANT and SETPOINT, zones and broadcasts
     persistence/   the device's flash and the utility's SQLite database
     mqtt/          MQTT 5 over hybrid TLS 1.3: broker configuration, ACL, device and utility nodes
   tests/         unit, security and real-broker integration tests (493)
   tools/         demo_objective1.py, bench_objective1.py, mutation_check.py
   results/       the results report and the raw results it is built from
   docker/        the Dockerfile of the test image
```

**Do not confuse it with the `pqgrid/` folder at the top of the main repository.** That one is the full project for all
three objectives (with firmware delivery and session resumption). Our guide, the report and all our Objective 1 numbers
come from **`objective 1/pqgrid/`**.

---

## 14.2 The modules, and how big each part is

| Folder | File | Lines | What it does | Chapter |
|---|---|---|---|---|
| (top) | `wire.py` | 136 | The strict length-prefixed encoding | 4 |
| | `registry.py` | 98 | Device ID → class, public key, active flag | 8, 13 |
| | `keyring.py` | 91 | The utility's private keys, matched to the policy | 13 |
| | `errors.py` | 50 | Error types | — |
| `suite/` | `aead.py` | 60 | AES-256-GCM, ChaCha20-Poly1305, counter nonces | 4 |
| | `hkem.py` | 93 | The hybrid KEM (X-Wing: ML-KEM-768 + X25519) | 5, 6 |
| | `kdf.py` | 48 | SHA-256 with lengths, HKDF, HMAC, constant-time compare | 4 |
| | `sig.py` | 142 | ML-DSA-65; SLH-DSA verification through OpenSSL 3.5 | 5, 6 |
| | `rand.py` | 10 | The single source of random bytes | 4 |
| `policy/` | `model.py` | 109 | Tiers, `Policy`, `ClassProfile`, POLICY_INFO | 9 |
| | `engine.py` | 45 | Topic matching, `tier_for` | 9 |
| | `validator.py` | 110 | The ten rules | 9 |
| | `codec.py` | 110 | The canonical binary format | 9 |
| | `signed.py` | 98 | Signing (offline) and verifying the policy | 9 |
| `e2e/` | `handshake.py` | 570 | CH, SH, DF, FIN on both sides; revocation; resync | 10 |
| | `envelopes.py` | 254 | ALERT, CONTROL, ACK, STATUS, ZONESYNC | 11, 12 |
| | `keys.py` | 64 | The key schedule | 10 |
| | `session.py` | 49 | One session: keys and counters in RAM | 4, 10 |
| | `replay.py` | 19 | The two-phase replay guard | 4 |
| `commands/` | `codec.py` | 134 | CMD, GRANT, SETPOINT, ZONEKEY formats and signed inputs | 12 |
| | `device.py` | 292 | The device's checks, intent log, GRANT and SETPOINT rules | 12 |
| | `utility.py` | 294 | `cmd_seq`, the redelivery queue, signing, statuses | 12 |
| | `zones.py` | 363 | Zones, crypto groups, key rotation, broadcast events | 12 |
| `persistence/` | `flash.py` | 251 | The simulated NOR flash and the log-structured record store | 11, 13 |
| | `device.py` | 238 | The device's records: time floor, commands, zones, outbox, flash budget | 11, 13 |
| | `policy_store.py` | 142 | The two policy areas and their descriptors | 13 |
| | `utility_db.py` | 392 | The utility's SQLite (WAL, full sync) | 12, 13 |
| | `atomic.py` | 32 | Atomic file writes | 13 |
| `mqtt/` | `device_node.py` | 521 | A device on the broker: connect, establish, main loop | 3, 10 |
| | `utility_node.py` | 497 | The utility on the broker: answer, flush, activate, main loop | 3, 10, 13 |
| | `broker.py` | 156 | Broker configuration, its validator, the ACL compiler | 3, 5 |
| | `topics.py` | 63 | Topic names, the PUBLISH size formula, back-off | 3 |
| | `tls.py` | 47 | TLS 1.3 contexts | 5 |
| | `pki.py` | 55 | The ECDSA P-256 CA and certificates | 5 |
| | `guard.py` | 79 | Error boundaries and bounded logs | 13 |

**What we did not write:** every cryptographic algorithm comes from tested libraries: the Python `cryptography`
library (ML-KEM, ML-DSA, X25519, ECDSA, the AEADs, HKDF) and OpenSSL 3.5 (TLS, and SLH-DSA). Our code **combines**
them; it never implements a cipher itself.

### The software versions (the test image)

| Component | Version |
|---|---|
| Base system | Debian 13 "trixie" (13.7) |
| Python | 3.13.5 |
| `cryptography` | 50.0.1 |
| OpenSSL | 3.5.7 |
| Mosquitto (broker) | 2.0.21 |
| Paho MQTT client | 2.1.0 |
| pytest | 9.1.1 |

---

## 14.3 Following messages through the code

### A reading (TELEMETRY)

```
 device:   DeviceMqtt.send_telemetry(payload)            device_node.py
             └─ _publish(topic, payload)  → paho, QoS 1   (TLS only: no end-to-end layer)
 broker:   routes it; the ACL allows meter-0001 to write its own telemetry topic
 utility:  UtilityMqtt._on_message                        utility_node.py
             └─ kind == "telemetry": is the device in the registry, active, of this class?  → telemetry inbox
```

### An alert (ALERT, Chapter 11)

```
 device:   DeviceMqtt.send_alert(kind, payload)
             ├─ Outbox.add(alert_id, payload, kind)                       persistence/device.py  (flash first)
             └─ _send_live → DeviceEndpoint.seal_alert → envelopes.seal_alert → aead.seal       → publish
 utility:  UtilityMqtt._alert_topic
             └─ UtilityEndpoint.open_alert → envelopes.open_alert (tier, owner, replay, AEAD)
             └─ envelopes.alert_ack → publish on the device's control topic
 device:   DeviceMqtt._on_control (tag 0x05) → verify_alert_ack → Outbox.ack                   (deleted from flash)
```

### A command (CONTROL, Chapter 12)

```
 utility:  UtilityMqtt.command → CommandService.issue
             └─ allocate cmd_seq + sign with ML-DSA-65 + queue, in one database transaction
           CommandService.outgoing → envelopes.seal_control → publish on the device's control topic
 device:   DeviceMqtt._on_control → CommandProcessor.on_control                   commands/device.py
             └─ open_control → decode → _command: allowed? signature? DUP? SUPERSEDED? EXPIRED? capacity?
                → write PENDING → actuate → write APPLIED → envelopes.status_ack → publish on the alert topic
 utility:  _alert_topic (tag 0x06) → CommandService.on_status → the command is closed in the queue
```

### A handshake (Chapter 10)

```
 device:   DeviceMqtt.establish
             ├─ DeviceEndpoint.client_hello → _exchange: publish on pqgrid/hs/{id}/up, wait 3 s, resend identical
 utility:  UtilityMqtt._handshake (tag "CH") → UtilityEndpoint.on_client_hello → publish SH on …/down
 device:   DeviceEndpoint.on_server_hello → finished(outbox alerts) → publish DF
 utility:  _handshake (tag "DF") → on_finished → publish FIN → _flush: queued commands, zone keys, events
 device:   DeviceEndpoint.on_final → Outbox.ack_seqs → CommandProcessor.recover (settle interrupted commands)
```

---

## 14.4 The two main loops

Real devices run forever, so our programs do too ([device_node.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/tree/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/mqtt/device_node.py>) and
[utility_node.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/tree/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/mqtt/utility_node.py>), `run()`): call `tick()`, wait one second, repeat,
until told to stop. A separate network thread (Paho's) delivers incoming messages at any time.

| The device's `tick()` | The utility's `tick()` |
|---|---|
| Housekeeping: reclaim finished command intents; install a pending policy when due | Recompile the broker's ACL if one is owed |
| Send the cumulative SETPOINT ACK when due (every ≥ 30 s, or at a GRANT's end) | Activate a scheduled policy when due |
| Reconnect to the broker if needed, after a full-jitter back-off; one planned reconnect if a new policy changed CONNECT values | Rotate zone keys that are a week old, and send members the new keys |
| Make a full handshake whenever there is no confirmed session (first start, reboot, resync hint, session end, policy change) | Resend commands the broker refused; drop ended sessions and expired half-open handshakes |

Every expected failure (broker unreachable, a refused policy) is logged and retried on the next tick; nothing ends the
loop except the stop signal. `tools/demo_objective1.py --forever` shows this: after the scenarios, the meter keeps
sending a reading every 5 seconds until you press Ctrl+C.

---

## 14.5 The tests

**493 tests pass**, 42 of them over the real broker (run three times) [DOCKER]. They are in three folders:

| Folder | What they test | Needs the broker? |
|---|---|---|
| `tests/unit/` | One piece at a time: the encoding, the policy, the flash, sizes, the loops' logic | No |
| `tests/security/` | Attacks and failures: forged, replayed, tampered and downgraded messages; power cuts; restarts; revocation; key rotation; clock faults; fuzzing | No (in-process) |
| `tests/integration/` | Everything together over a **real Mosquitto** with real hybrid TLS | Yes |

Two helpers make them possible:

- [tests/conftest.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/tree/c0b168fe9e7768f39f142f37bec6067b08aed652/tests/conftest.py>): our three policy classes (`DEFAULT_CLASSES`), the four rules,
  `make_policy`, the offline policy signer, and a `World` (a utility, a registry and devices, with a clock the test
  controls).
- [tests/integration/harness.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/tree/c0b168fe9e7768f39f142f37bec6067b08aed652/tests/integration/harness.py>): starts a **real** Mosquitto with the
  generated, validated configuration, a fresh ECDSA P-256 PKI, the hybrid-only pin and a compiled ACL. Outside the
  Docker image (where there is no Mosquitto or OpenSSL 3.5) these tests are skipped, with that reason.

The test names are full sentences, so a failing test explains itself, for example:

- `test_revocation_removes_the_device_from_zones_and_rotates_their_keys`
- `test_a_policy_whose_private_keys_are_not_held_is_refused_and_nothing_changes`
- `test_df_carries_only_what_its_reply_can_acknowledge_within_the_packet_limit`

**The sizes are tests too.** [tests/unit/test_sizes.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/tree/c0b168fe9e7768f39f142f37bec6067b08aed652/tests/unit/test_sizes.py>) checks that CH is
2,493 B, SH 2,412 B, DF 46 B, FIN 47 B, an ALERT envelope 137 B, a command 3,466 B, a GRANT 3,477 B, a SETPOINT 97 B and
a status ACK 83 B. If anyone changes a format by accident, a test fails, and the numbers in the report can never drift
away from the code.

---

## 14.6 Mutation testing: do the tests really check the security?

A test suite can pass and still miss things: a test might run the code without checking the result that matters. To
find out, we use **mutation testing** ([tools/mutation_check.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/tree/c0b168fe9e7768f39f142f37bec6067b08aed652/tools/mutation_check.py>)):

1. Make a **mutant**: a copy of the code with **one** security or correctness check disabled. For example, in the
   utility's handling of CH, the check "the identity in CH equals the topic's device" becomes `if False:`, so it never
   refuses.
2. Run the tests against the mutant.
3. If some test **fails**, the mutant is **caught** ("killed"): the tests notice that check is gone. If every test still
   passes, the mutant **survives**: that check is untested.

Our result: **172 of 173 mutants caught** [DOCKER]. The 173 are the full project's mutants for the code this build
keeps (163), plus 10 new ones for the signed policy and its hand delivery.

**The one survivor** is known and harmless: it removes an **early** replay check on the zone-key request (ZONESYNC).
A later step repeats the same check after the MAC, so a replayed request is still refused; the early check only saves
one HMAC computation. A mutant that changes nothing observable is called an **equivalent mutant**.

This is how we can say, with evidence: "if someone deleted any security check from our code, a test would notice".

---

## 14.7 Hands-on: running it yourself

**Rules first** (our project's rule): nothing is installed on your Mac. Everything runs inside a Docker container that
is deleted after each run (`--rm`), with no access to your files. You need Docker Desktop running.

All commands below are run from the main project folder (the one that contains `preparation/` and `objective 1/`).

### 1. Build the test image (once, a few minutes)

```bash
docker build -f "objective 1/docker/Dockerfile" -t pqgrid-obj1-tests "objective 1"
```

### 2. Run the whole test suite

```bash
docker run --rm pqgrid-obj1-tests
```

**What to look for:** the last line should say `493 passed` (with nothing failed). The `-rs` setting lists any skipped
test with its reason.

### 3. Run every scenario live over the real broker

```bash
docker run --rm pqgrid-obj1-tests python tools/demo_objective1.py
```

**What to look for:** one block per scenario, `=== S1` to `=== S8`, each with the bytes that went over MQTT and an `OK`
line; then a summary table and `RESULT: all 11 checks passed`. Compare the sizes with Chapter 2 (§2.8) and Chapter 10:
`CH 2493 B -> SH 2412 B -> DF 46 B -> FIN 47 B`, `ALERT envelope 85 B`, `CMD envelope 3413 B`, `GRANT 3477 B`,
`SETPOINT 97 B`, `ZONEKEY 134 B`, `event 3440 B`, `signed policy 12194 B`.

To keep it running afterwards (Ctrl+C stops it):

```bash
docker run --rm -it pqgrid-obj1-tests python tools/demo_objective1.py --forever
```

### 4. Measure sizes and times, and run the attacks

```bash
docker run --rm pqgrid-obj1-tests python tools/bench_objective1.py --quick
```

`--quick` takes 40 measurements after 5 warm-up runs; without it, the full run (the report's numbers) takes 200 after
20 and is slower. **What to look for:** the tier table (Chapter 9, §9.2), the per-tier cost table (Chapter 9, §9.11),
the handshake table (Chapter 10), the attack table A1–A10 with `REFUSED as expected` on every row, the N3 TLS table,
and `RESULT: every attempt refused as expected`. Times will differ a little from the report (it is your laptop);
**bytes will be exactly the same**, on any machine.

### 5. Run one group of tests

```bash
docker run --rm pqgrid-obj1-tests python -m pytest -q tests/security/test_handshake.py
```

Swap in any test file from §14.5.

### 6. The mutation check (optional, long)

```bash
docker run --rm pqgrid-obj1-tests python tools/mutation_check.py --root /app 0 4
```

That runs one quarter of the mutants (slice 0 of 4); the report ran slices 0 to 3 in parallel. Each line says
`KILLED` or `SURVIVED`.

---

## 14.8 Exercises

Do these with the code open; each takes 5–10 minutes.

1. **Find the 73 bytes.** Open [envelopes.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/tree/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/e2e/envelopes.py>), `seal_alert`. Count the fields
   in the `enc([...])` calls (4 bytes of length each) and match them to the table in Chapter 11, §11.3.
2. **Find the 4,998 bytes.** In [handshake.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/tree/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/e2e/handshake.py>), find the four `enc([...])`
   lines that build CH, SH, DF and FIN. Match each field to Chapter 10, §10.14.
3. **Find the fail-safe default.** In [engine.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/tree/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/policy/engine.py>), find the two places
   `tier_for` returns CONTROL.
4. **Find the order of command checks.** In [commands/device.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/tree/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/commands/device.py>),
   `_command`, list the `return ack(...)` lines in order and match them to Chapter 12, §12.5.
5. **Read one mutant.** In [mutation_check.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/tree/c0b168fe9e7768f39f142f37bec6067b08aed652/tools/mutation_check.py>), pick a mutant from the first
   lines of the list `M`, and find the test whose failure would catch it.
6. **Check a measured number.** Run the benchmark (step 4) and find the line for the command envelope. Is it 3,466?

---

## 14.9 Connection cost and per-message cost: where each byte comes from in the code

| Cost | Bytes | Produced by | Pinned by |
|---|---|---|---|
| Every length field | 4 B per field | `wire.enc` | `test_wire.py` |
| A reading's PUBLISH | 108 B (64-byte reading) | MQTT; the formula in `topics.publish_size` | the benchmark |
| CH / SH / DF / FIN | 2,493 / 2,412 / 46 / 47 B | `DeviceEndpoint.client_hello`, `UtilityEndpoint.on_client_hello`, `DeviceEndpoint.finished`, `UtilityEndpoint._final` | `test_sizes.py` |
| ALERT envelope | 73 B + content | `envelopes.seal_alert` | `test_sizes.py` |
| ALERT ACK | 65 B | `envelopes.alert_ack` | the benchmark |
| Command envelope | 3,402 B + content | `commands.codec.encode` + `envelopes.seal_control` | `test_sizes.py` |
| GRANT / SETPOINT / ZONEKEY | 3,477 / 97 / 134–138 B | `CommandService.grant`, `.setpoint`, `ZoneManager._zonekey` | `test_sizes.py` |
| Status ACK | 83 B | `envelopes.status_ack` | `test_sizes.py` |
| Broadcast event | 3,420 B + content | `zones.seal_event` | `test_sizes.py` |
| Resync hint | 17 B | `UnknownSessionError.hint` | — |
| Signed policy | 12,194 B | `PolicySigner.sign` | the demo (S8) |
| A queued alert in flash | 40 B + content + kind | `Outbox.add`, `flash.record_size` | `test_device_flash.py` |

The two big cryptographic sizes come from the libraries: a hybrid public key 1,216 B and ciphertext 1,120 B
(`suite/hkem.py`, constants `PK_LEN`, `CT_LEN`), and an ML-DSA-65 signature 3,309 B (`suite/sig.py`,
`MLDSA65_SIG_LEN`).

---

## 14.10 New words in this chapter

| Word | Meaning |
|---|---|
| Module | One Python file (or folder of files) with one job |
| Main loop | `run()`: call `tick()`, wait one second, repeat until stopped |
| `tick()` | One step of a main loop: housekeeping, reconnect, establish |
| Unit test | A test of one small piece of code |
| Security test | A test that attacks the code or simulates a failure |
| Integration test | A test of everything together, here over a real broker |
| Fixture | Prepared test material, such as `World` or the policy signer |
| Harness | The code that starts a real broker with real TLS for the integration tests |
| Mutation testing | Disabling one check at a time to see whether the tests notice |
| Mutant (killed / survived) | A changed copy of the code; caught by a failing test / not caught |
| Equivalent mutant | A mutant that changes nothing observable, so no test can catch it |
| Docker image / container | A packaged system with our code and its tools / one running copy of it |
| `--rm` | Delete the container after the run |
| Benchmark | A program that measures sizes and times many times and reports the median |

---

## 14.11 Check yourself

Try to answer each one out loud before you read the answers below.

1. Where is our Objective 1 code, and how is it different from the `pqgrid/` at the top of the main repository?
2. Name the six folders of `pqgrid/` and what each does.
3. Which cryptographic algorithms did we implement ourselves?
4. Follow an alert through the code from `send_alert` to the outbox being cleared.
5. Follow a command from `CommandService.issue` to the status ACK.
6. What does the device's `tick()` do? And the utility's?
7. How are the 493 tests organised? Which ones need the real broker, and why are they skipped outside Docker?
8. How does the test suite stop the report's byte numbers from drifting away from the code?
9. What is mutation testing, and what was our result? Why is the one survivor harmless?
10. Which commands build the image, run the tests, run the demo and run the benchmark?
11. You run the benchmark on your laptop. Which numbers will match the report exactly, and which will not?
12. Which function produces the 65-byte ALERT ACK, and which the 83-byte status ACK?

### Answers

1. In `objective 1/pqgrid/` (with its own private repository). The top-level `pqgrid/` is the full three-objective
   project; our guide, report and numbers come from the Objective 1 build.
2. `suite/` (cryptographic building blocks), `policy/` (the policy), `e2e/` (handshake, sessions, envelopes),
   `commands/` (CONTROL), `persistence/` (device flash, utility database), `mqtt/` (broker configuration, ACL, device and
   utility nodes).
3. None. Every algorithm comes from the `cryptography` library or OpenSSL 3.5; our code combines them.
4. `send_alert` → `Outbox.add` (flash) → `seal_alert` → publish → utility `_alert_topic` → `open_alert` → `alert_ack`
   published on the control topic → device `_on_control` → `verify_alert_ack` → `Outbox.ack`.
5. `issue` (number, sign, queue in one transaction) → `outgoing` → `seal_control` → publish → device `on_control` →
   `open_control` → `_command` (checks, PENDING, actuate, APPLIED) → `status_ack` → published on the alert topic →
   `on_status` closes it.
6. Device: housekeeping (intents, pending policy), the cumulative SETPOINT ACK, reconnect with back-off, establish when
   there is no confirmed session. Utility: ACL recompile, scheduled policy activation, weekly zone-key rotation, resend
   refused commands, sweep ended sessions.
7. Unit, security and integration folders. The 42 integration tests need a real Mosquitto and OpenSSL 3.5, which exist
   only in the Docker image, so elsewhere they are skipped with that reason.
8. `test_sizes.py` checks the exact byte sizes of every message; a format change makes it fail.
9. Disable one check at a time and see if a test fails. 172 of 173 mutants were caught. The survivor removes an early
   replay check that a later step repeats after the MAC, so a replay is still refused.
10. `docker build -f "objective 1/docker/Dockerfile" -t pqgrid-obj1-tests "objective 1"`; `docker run --rm
    pqgrid-obj1-tests`; `… python tools/demo_objective1.py`; `… python tools/bench_objective1.py`.
11. The byte sizes match exactly on any machine; the times depend on the laptop.
12. `envelopes.alert_ack` (65 B) and `envelopes.status_ack` (83 B).

---

**Next: [Chapter 15, results, limitations, Objectives 2 and 3, and viva preparation](Chapter-15-Results-Limits-and-Viva.md).**
Everything we measured, both costs side by side, what we have not done, what comes next, and how to answer the
examiners.

## Current full-project recovery code

The stateful implementation is in `pqgrid/pasr/tickets.py`, `pqgrid/e2e/handshake.py`,
`pqgrid/persistence/utility_db.py`, `device.py` and `tls_cache.py`. Both MQTT nodes share
`pqgrid/mqtt/client.py` and the pinned native TLS adapter in `tls.py`. The old production `pasr/stek.py`
is removed. The standalone Objective 1 repository linked above is a separate frozen comparison.
