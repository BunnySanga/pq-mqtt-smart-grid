# Chapter 12: The CONTROL Tier

> **Scope checked 2026-12-03.** Objective 1 explanations and measured results below describe the standalone
> baseline. For the full project's implemented stateful Objective 3 recovery, use
> [the current contract](../docs/STATEFUL-PASR.md) and [file/evidence status](../CLAUDE.md).
> Earlier TLS lifetimes and performance figures are observations from that baseline, not universal guarantees.


**Goal of this chapter.** After this chapter you can explain how our system lets the utility give orders to devices,
safely:

- the kinds of CONTROL message, and which ones are signed;
- a signed command, field by field, and the exact order in which the device checks it;
- the command number that never repeats, even after the utility restarts;
- why we promise "applied **at most once**" and never "exactly once", and how the intent log keeps that promise
  honest across power cuts;
- GRANT and SETPOINT: fast control without a signature on every set-point;
- zones and demand-response broadcasts: one message to a whole area;
- what all of this costs, byte by byte, per day and on a meter chip.

**Reading time:** about 70 minutes. Take it in two sittings: §12.1–§12.7 (commands), then §12.8–§12.12. New words are
in **bold** the first time and collected in the word list at the end.

**Where the facts come from:** the report's Chapter 3 (§3.7) and Chapter 4 (scenarios S4–S7, attacks A9, A10); the
design document BalaMP-Master.md (§11 "Control", §13); and the code:
[pqgrid/commands/codec.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/commands/codec.py>),
[device.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/commands/device.py>),
[utility.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/commands/utility.py>),
[zones.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/commands/zones.py>) and
[pqgrid/e2e/envelopes.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/e2e/envelopes.py>).

---

## 12.1 What CONTROL covers

Everything that makes a device **act**, plus what keeps that safe:

| Message | Direction | Example in our live run | Signed with ML-DSA-65? | Size [DOCKER] |
|---|---|---|---|---|
| **CMD** (a discrete command) | utility → device | `CURTAIL 50%`, valid 300 s (S4) | **Yes** | 3,466 B for 64 B of command; 3,413 B live |
| **GRANT** | utility → device | "P_ACTIVE_W between −5,000 and +5,000 W, at most 12 a minute, for 1 hour" (S5) | **Yes**, and bound to the session | 3,477 B |
| **SETPOINT** | utility → device | `2,500 W` (S5) | No: it rides under a signed GRANT | 97 B |
| **ZONEKEY** | utility → device | the key for zone `f7` (S6) | No: it rides under the device's own session | 134 B |
| **Demand-response event** | utility → a whole zone | `SHED 20% 14:00-16:00`, valid 600 s (S6) | **Yes** | 3,484 B for 64 B; 3,440 B live |
| Status ACK | device → utility | `OK` | No: an HMAC | 83 B |

All unicast CONTROL messages travel on the device's own topic, `grid/{class}/{id}/control`, sealed under the session's
CONTROL key. Broadcast events travel on `grid/dr/{zone}/{group}/event`, sealed under a zone key.

Which of these a device accepts is fixed by its class in the signed policy (`unicast_control`, `cmd_types`): our
`der_ctrl` class accepts CMD, GRANT and SETPOINT; our meter classes accept none (Chapter 2, §2.3).

---

## 12.2 Why sign, when the envelope is already sealed?

The session's AEAD keeps the **broker** out. But anyone who holds the session keys could still seal a command:
a hacked utility front-end, or someone who stole a session key. A signature from the utility's **command key** closes
that door: only that one private key, kept apart from everything else (in an HSM in production, Chapter 8), can create
a command, and every device can check it with the public key in its signed policy (Chapter 5, §5.5).

The live test of exactly this, scenario **S7b**: a command sealed with a **valid session key** but signed with the
wrong key. The device answered `REJECTED:signature` and did not apply it [DOCKER]. Attack **A10** in the benchmark is
the same: "forged command applied: no".

---

## 12.3 The signed command (CMD)

```
 CMD plaintext = enc[ "CMD", cmd_seq, command, expires_at, idempotent, σ ]
 σ = ML-DSA-65( command key,  "pqgrid/v2/cmd" ‖ H(device_id, topic, cmd_seq, expires_at, idempotent, command) )

 CONTROL envelope = enc[ 0x03, sid, msg_seq,
                         AEAD( key|CONTROL|down,  nonce = 0x02 ‖ 000 ‖ msg_seq,
                               CMD plaintext,  AAD = H("CONTROL", topic, sid, msg_seq) ) ]
```

([codec.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/commands/codec.py>), [envelopes.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/e2e/envelopes.py>))

### Byte by byte: 3,466 B for a 64-byte command [DOCKER]

| Bytes | Field | Why it is there |
|---|---|---|
| 4 + 1 | Type `0x03` | "This is a CONTROL envelope" |
| 4 + 8 | `sid` | Which session's keys open it |
| 4 + 8 | `msg_seq` | Nonce and replay check (per session) |
| 4 | Length of the sealed part | |
| 4 + 3 | (sealed) `"CMD"` | Which CONTROL sub-type |
| 4 + 8 | (sealed) `cmd_seq` | The command number, unique for ever (§12.4) |
| 4 + 64 | (sealed) the command | The order itself |
| 4 + 8 | (sealed) `expires_at` | After this (on authenticated time) it must not be applied |
| 4 + 1 | (sealed) `idempotent` | May it be safely applied twice? (§12.6) |
| 4 + 3,309 | (sealed) **σ**, the ML-DSA-65 signature | Only the command key can make it |
| 16 | AEAD tag | Tamper seal |
| **3,466** | | = 64 + **3,402** |

The 3,402 bytes of overhead: **signature 3,309** + outer header 33 (4 lengths, type, `sid`, `msg_seq`) + tag 16 +
command fields 44 (6 lengths, `"CMD"`, `cmd_seq`, `expires_at`, `idempotent`). The signature is **97%** of it.

### What the signature covers, and what it deliberately does not

- It covers the **device ID and the topic**: a command signed for `der-0001` is useless for any other device.
- It covers `cmd_seq`, `expires_at`, `idempotent` and the command: none can be changed.
- It starts with the label `"pqgrid/v2/cmd"`, so a command signature can never be taken for a GRANT or broadcast
  signature (each has its own label).
- It does **not** cover the session (`sid`). On purpose: if a command could not be delivered before the session ended,
  the utility can **redeliver the same signed command** in the device's next session, re-sealed under the new keys. The
  device recognises it by `cmd_seq`.

---

## 12.4 The command number that never repeats

Each command carries `cmd_seq`, a 64-bit number:

```
 cmd_seq = epoch (32 bits) ‖ counter (32 bits)
 epoch   = max(the utility's start time in seconds, the last epoch + 1)      fixed once at each utility start
 counter = 1, 2, 3, …  per device
```

In our live run the command was `cmd_seq 0x6ad8365100000001` [DOCKER]: the top half, `0x6ad83651`, is the utility's
start time (in October 2026); the bottom half, `1`, means "the first command for `der-0001` since then".

**Why this design?** An earlier version of the design kept the counter in RAM. After a utility restart, new commands
reused low numbers; the device answered "I already have that one" (`DUP`), and the utility closed them: the commands
were **silently lost** (found in the design's audit, design document §13.6). Now:

- the **epoch** goes up at every start, so numbers never repeat after a restart, **or** after restoring the utility's
  database from an old backup;
- the counter and the queued signed command are saved **together, in one database transaction, before the command is
  sent** ([utility.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/commands/utility.py>), `allocate_and_enqueue`; design principle P8,
  persist then respond). The utility's database is SQLite with write-ahead logging and full synchronisation, so a
  crash leaves either the old state or the new one.

Do not confuse `cmd_seq` (which command, for ever) with `msg_seq` (which envelope, in this session; Chapter 4, §4.9).

---

## 12.5 The device's checks, in their exact order

When a CONTROL envelope arrives on its control topic ([device.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/commands/device.py>),
`CommandProcessor`), the device:

| # | Step | If it fails |
|---|---|---|
| 1 | Session not past its end; open the AEAD with the two-phase `msg_seq` check (Chapter 4) | Dropped silently: nothing authentic to answer (**A9**, **S7c**: a replayed envelope is refused here) |
| 2 | Decode the plaintext strictly | `REJECTED:malformed` |
| 3 | Does my class accept CMD? (`unicast_control` and `CMD` in `cmd_types`) | `REJECTED:not-allowed` |
| 4 | **Verify σ** with `utility_cmd_pk` from my signed policy | `REJECTED:signature` (**A10**, **S7b**) |
| 5 | Already applied (`cmd_seq` in my applied record)? | `DUP`: answer again, **never** apply again |
| 6 | Interrupted by a power cut earlier? | Settle it (§12.6) |
| 7 | `cmd_seq` lower than the newest applied? | `SUPERSEDED`: a newer command already won |
| 8 | Expired, judged on **authenticated** time? | `EXPIRED` |
| 9 | Command body over 1,024 B? Intent log full (32 records)? | `REJECTED:malformed`, `REJECTED:capacity` |
| 10 | Write **PENDING** to flash → **actuate** → write **APPLIED** to flash → answer `OK` | — |

Two orderings matter (design document §13.1, DR-046):

- **The signature is checked before anything is believed.** A forged envelope cannot even produce a `DUP` answer.
- **`DUP` and `SUPERSEDED` come before `EXPIRED`.** A command that was applied, and then redelivered after its expiry,
  is answered `DUP` (the truth: "I have it"), not `EXPIRED` (which would wrongly suggest it never ran).

The device's record of applied commands is small: the newest applied `cmd_seq` and a 64-bit map of which of the 64
numbers just below it were applied. It lives in flash, so it survives reboots.

### The statuses

| Status | Meaning |
|---|---|
| `OK` | Applied now |
| `DUP` | Already applied earlier; not applied again |
| `SUPERSEDED` | A newer command was already applied; this one is not |
| `EXPIRED` | Arrived after its expiry; not applied |
| `INTERRUPTED` | A power cut hit while applying it; the device cannot know whether it took effect (§12.6) |
| `REJECTED:<reason>` | Refused: `signature`, `not-allowed`, `malformed`, `capacity`, `sid`, `bounds`, `rate`, `time`, `no-grant`, `target`, `aead` |

---

## 12.6 "At most once", stated honestly

**Exactly-once actuation across a power loss is impossible** without feedback from the actuator: if the power dies
during actuation, the device cannot know afterwards whether the relay switched. So our project promises:

> A signed command is applied **at most once**, and an interrupted one is reported honestly as `INTERRUPTED`.
> It never claims "exactly once".

### The intent log (three flash writes per command)

```
 1. write intent = { cmd_seq, PENDING, idempotent, expires_at, body ≤ 1,024 B }   flash write 1
 2. actuate
 3. write state = { newest applied, 64-bit map }                                   flash write 2: APPLIED is durable
 4. delete the intent                                                              flash write 3
 5. send "OK"                     ← only after APPLIED is durable
```

Where a power cut can land, and what the device does after rebooting (once a new session has given it authenticated
time):

| Power cut … | After the reboot |
|---|---|
| before write 1 | Nothing happened. The utility redelivers the command in the next session; it is applied then |
| between 1 and 3 (actuation may or may not have happened) | A **PENDING** intent is found. If the command is **idempotent**, unexpired and still the newest: apply it again, then `OK`. Otherwise: mark it **INTERRUPTED** and report that; an operator decides |
| between 3 and 4 | The intent's number is already in the applied record: delete the intent; a redelivery gets `DUP` |
| after 4 | Done; a redelivery gets `DUP` |

**Idempotent** means "applying it twice is the same as once". "Set the output to 2,500 W" is idempotent; "trip the
breaker" (toggle) is not. The utility marks each command, and that mark is inside the signature.

An INTERRUPTED record keeps only the number and expiry (the body is dropped), and is removed once a newer command is
applied or once no redelivery can still arrive. The device keeps at most 32 intent records; a 33rd command is refused
explicitly (`REJECTED:capacity`), never lost silently.

This was tested in simulated flash: 300 interrupted maximum-size commands, compaction with reboots, and a power cut
at every third flash operation during compaction [SIM, design document §13.7].

---

## 12.7 The status ACK, and redelivery

Every unicast CONTROL message gets an answer, on the device's alert topic:

```
 STATUS = enc[ 0x06, sid, msg_seq, cmd_seq, status, HMAC(key|ACK|up, sid ‖ msg_seq ‖ cmd_seq ‖ status) ]   83 B for "OK"
```

It ties the answer to the exact envelope (`msg_seq`) **and** the exact command (`cmd_seq`), across redeliveries. The
status comes last in the MAC input, because it is the only field whose length varies.

**The utility's side** ([utility.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/commands/utility.py>)):

- After every new session of a device (right after FIN), it sends every **open, unexpired** command of that device
  once, in `cmd_seq` order, re-sealed under the new session. Commands that expired unsent are closed as `EXPIRED`;
  ones that were sent but never answered are closed as `UNKNOWN` (they may have run).
- A status closes the command in the queue.
- If a **fresh** command (sent only once) comes back `DUP` or `SUPERSEDED`, the utility's numbering must have gone
  backwards: it raises an **alarm**.
- At most 256 commands may be open per device, so one unreachable device cannot fill the utility's memory.

---

## 12.8 GRANT and SETPOINT: fast control without a signature each time

### The problem

Some DER control sends a new set-point every few seconds. Our class `der_ctrl` allows up to 12 a minute: one every
5 s, **17,280 a day**. Signing each one (Chapter 2, §2.10; design document §13.3):

| | Sign every set-point | One GRANT an hour + SETPOINTs |
|---|---|---|
| Bytes a day | about 61 MB | about 3.3 MB |
| Radio time a day at 20 kbit/s | **about 7 hours** | **about 35 minutes** |
| Signature checks on the device a day | 17,280 (about 652 s of a 64 MHz chip) | 24 |
| Flash writes per set-point | 3 each (the intent log, §12.6) | **none** |

So our design splits **authority** from **updates**.

### The GRANT: signed once, bound to one session

```
 GRANT plaintext = enc[ "GRANT", cmd_seq, grant_id, sid, target, min, max, max_rate, not_before, expires_at, σ ]
 σ = ML-DSA-65( "pqgrid/v2/grant" ‖ H(device_id, topic, cmd_seq, grant_id, sid, target, min, max, max_rate,
                                       not_before, expires_at) )
```

The live GRANT of S5: target `P_ACTIVE_W`, min −5,000 W, max +5,000 W, at most 12 changes a minute, valid 1 hour:
**3,477 B** [DOCKER].

| Bytes | Field |
|---|---|
| 33 | Outer envelope header (as for CMD) |
| 4 + 5 | `"GRANT"` |
| 4 + 8 | `cmd_seq` |
| 4 + 8 | `grant_id` (8 random bytes) |
| 4 + 8 | **`sid`: the session it belongs to** |
| 4 + 10 | `target` = `P_ACTIVE_W` |
| 4 + 8, 4 + 8 | `min`, `max` (signed whole numbers, never decimals) |
| 4 + 4 | `max_rate` (per minute) |
| 4 + 8, 4 + 8 | `not_before`, `expires_at` |
| 4 + 3,309 | σ |
| 16 | AEAD tag |
| **3,477** | |

Unlike a CMD, **σ covers `sid`**. A GRANT is valid only in the session it was issued for. Someone who opens a **new**
session (for example with a stolen utility E2E key) cannot get a GRANT for it without the command key.

**The device's checks on a GRANT:** class accepts GRANT; σ verifies; `sid` is the current session's (else
`REJECTED:sid`); not a duplicate; `target` is one this device controls; `min ≤ max` and `max_rate` within the class's
`max_setpoint_rate` (else `REJECTED:bounds`); `not_before < expires_at`; not expired; the newest GRANT for a target
replaces older ones. GRANTs live **in RAM only**: they die with the session, and a reboot needs a new session and a new
GRANT.

### The SETPOINT: 97 bytes, no signature

```
 SETPOINT plaintext = enc[ "SETPOINT", grant_id, value, expires_at ]
```

| Bytes | Field |
|---|---|
| 33 | Outer envelope header |
| 4 + 8 | `"SETPOINT"` |
| 4 + 8 | `grant_id`: which GRANT it falls under |
| 4 + 8 | `value` (2,500 in S5) |
| 4 + 8 | `expires_at` |
| 16 | AEAD tag |
| **97** | [DOCKER]: a thirty-sixth of a signed command |

The device applies a SETPOINT only if **all** of these hold (the report's Algorithm 3.2):

| # | Rule | Else |
|---|---|---|
| 1 | It opens under the **current** session (and its `msg_seq` is newer: a replay is dropped here) | dropped |
| 2 | The class accepts SETPOINTs | `REJECTED:not-allowed` |
| 3 | `grant_id` names a live GRANT **of this session** | `REJECTED:no-grant` |
| 4 | Authenticated time is within both the GRANT's and the SETPOINT's validity | `REJECTED:time` |
| 5 | `min ≤ value ≤ max` | `REJECTED:bounds` |
| 6 | No more than `max_rate` set-points applied in the last minute | `REJECTED:rate` |

**Why this is safe:** only the session's two ends can produce a SETPOINT that opens, and it can only move the value
**inside bounds that the command key signed for this exact session**. The GRANT's bounds also act as local safety
limits on the device, even against a utility front-end gone wrong.

**What is given up, stated honestly:** proof of origin is per GRANT, not per set-point; and someone holding the live
session key (that is, inside the utility or the device itself) can move the value, but only within the signed bounds.

**ACKs:** set-points are absolute values, so the newest wins. The device sends one **cumulative** `OK` for the newest
applied SETPOINT at most every 30 s, plus a final one when a GRANT with unacknowledged set-points ends. No flash write
per SETPOINT.

---

## 12.9 Zones and demand-response broadcasts

### The idea

On a hot afternoon the utility wants every DER in an area to cut load by 20% for two hours. It could send each device
its own signed command, or send **one** event to the whole **zone**. One event is far cheaper, but it needs a key that
every member has: a **zone key**.

### Getting the zone key: ZONEKEY (134 B in S6)

```
 ZONEKEY plaintext = enc[ "ZONEKEY", zone, key_epoch, aead, key (32 B) ]
```

The utility sends each member the zone key **under that member's own session**, on its control topic. No signature:
the session already proves it came from the utility. Live, for zone `f7` and the `der_ctrl` class's ChaCha20-Poly1305:
33 (outer header) + 16 (tag) + 85 (plaintext: five lengths 20, `ZONEKEY` 7, `f7` 2, epoch 8,
`CHACHA20POLY1305` 16, key 32) = **134 B** [DOCKER].

### The event

```
 EVENT = enc[ 0x04, zone, group, key_epoch, bseq, nonce,
              AEAD_group( zone key, nonce,  enc[event, expires_at, σ],  AAD = H("BCAST", zone, group, key_epoch, bseq) ) ]
 σ = ML-DSA-65( "pqgrid/v2/bcast" ‖ H(zone, bseq, expires_at, event) )
```

Published on `grid/dr/{zone}/{group}/event`, where the **group** is the members' AEAD (`aes256gcm` or
`chacha20poly1305`): a zone whose members use two AEADs gets the same event sealed twice, once per group, with one
signature.

| Bytes | Field |
|---|---|
| 4 + 1 | Type `0x04` |
| 4 + 2 | Zone `f7` |
| 4 + 16 | Group `chacha20poly1305` |
| 4 + 8 | `key_epoch`: which zone key |
| 4 + 8 | `bseq`: the event's number in this zone |
| 4 + 12 | Random nonce (Chapter 4, §4.7) |
| 4 + 3,409 | Sealed: event 4 + 64, `expires_at` 4 + 8, σ 4 + 3,309, tag 16 |
| **3,484** | for a 64-byte event; **3,440** for S6's 20-byte `SHED 20% 14:00-16:00` [DOCKER] |

### What makes it safe

| Property | How |
|---|---|
| Only members can read it | The zone key, delivered under each member's session |
| **Members cannot forge it** | σ needs the command key; a member holds only the zone key |
| No replay, even after a reboot | `bseq` = epoch ‖ counter never repeats; each device keeps the last accepted `bseq` per zone **in flash** |
| One signature for all groups, across key changes | σ covers the logical event (zone, `bseq`, expiry, event), not the group or key epoch |
| A new member cannot read old events | Joining rotates the key of the joiner's group |
| A removed member cannot read new events | Removal (including revocation) rotates every group key of the zone |
| Keys do not live for ever | Also rotated at every policy change and weekly |

### Missed events

- After a member (re)connects, the utility sends its zone key and then every **still-valid** event it was entitled to,
  re-sealed under the current key with the same σ and `bseq`; the device drops the ones it already accepted.
- If an event arrives before its new key (the two travel on different topics, and MQTT keeps order only per topic),
  the device refuses it, records the reason, and asks for a **zone sync** (an 83-byte HMAC-protected request on its
  alert topic); the utility answers with the current key first, then the still-valid events.
- An event has no ACK, so across a power cut delivery is **at most once** (design document §11).

---

## 12.10 The evidence

| Test | What it shows | Result [DOCKER] |
|---|---|---|
| S4 | `CURTAIL 50%`: 3,413 B, verified, applied once, status `OK` 83 B | PASS |
| S5 | GRANT 3,477 B; SETPOINT 97 B; 2,500 W applied | PASS |
| S6 | ZONEKEY 134 B; event 3,440 B verified and accepted | PASS |
| S7b | Session key valid, wrong signing key → `REJECTED:signature`, not applied | PASS |
| S7c | S4's envelope sent again → refused as a replay, applied once | PASS |
| A9 | Replayed command → "sequence 1 not newer than 1" | refused |
| A10 | Command forged with a session key but not the command key → `REJECTED:signature` | refused |

Automated tests: [test_control.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/tests/security/test_control.py>),
[test_command_persistence.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/tests/security/test_command_persistence.py>) (power cuts and the intent
log), [test_setpoint_ack.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/tests/unit/test_setpoint_ack.py>),
[test_zones_logical.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/tests/security/test_zones_logical.py>),
[test_zone_sync.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/tests/security/test_zone_sync.py>) and
[test_dr_power_loss.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/tests/security/test_dr_power_loss.py>).

---

## 12.11 Connection cost and per-message cost

### Per message [DOCKER; on the wire ANALYTICAL]

| Message | Envelope | PUBLISH (topic `grid/der_ctrl/der-0001/control`) | TLS record | Reply | Device compute |
|---|---|---|---|---|---|
| Command (64 B) | 3,466 B | 3,504 B | 3,526 B | status 83 B → 118 B PUBLISH → 140 B record | laptop 0.11 ms; **38–90 ms** on a 64 MHz Cortex-M4 [ANALYTICAL from LIT] |
| GRANT | 3,477 B | 3,515 B | 3,537 B | status 83 B | the same as a command |
| SETPOINT | **97 B** | 135 B | 157 B | one cumulative ACK per ≤ 30 s | laptop 0.0075 ms; microseconds on a chip |
| ZONEKEY | 134 B | 172 B | 194 B | status 83 B | microseconds |
| Event (64 B) | 3,484 B | 3,525 B | 3,547 B | none | one ML-DSA-65 verify |

Utility side (laptop): sign + seal a command 0.54 ms, a GRANT 0.44 ms [DOCKER].

Of a command's 3,402 bytes of overhead, **3,309 are the signature**: the one per-message post-quantum cost in our whole
system (Chapter 6, §6.11).

### Flash per message

| Message | Flash writes on the device |
|---|---|
| Command | 3 (PENDING, APPLIED, delete the intent) |
| GRANT, SETPOINT | none (RAM only) |
| Event | 1 (the zone's last accepted `bseq`) |

### A DER controller's day [ANALYTICAL, design document §13.3, §22.6]

| Way of controlling | Bytes a day | Radio time at 20 kbit/s |
|---|---|---|
| A few commands a day (IEEE 2030.5-style rates) | about 14 KB of signatures; the whole device about 0.10 MB a day | under a minute |
| A set-point every 5 s, each signed | about 61 MB | about 7 hours |
| **A set-point every 5 s under hourly GRANTs (ours)** | **about 3.3 MB** | **about 35 minutes** |

### Connection cost

CONTROL adds nothing to the handshake itself. But **right after FIN**, the utility sends what the device missed while
it was away, on its control topic:

| What | Bytes each |
|---|---|
| Each open, unexpired command (redelivered, re-sealed) | about 3.5 KB |
| One ZONEKEY per zone the device belongs to | 134 B |
| Each still-valid event of its zones | about 3.5 KB |

For a device in a zone with long-lived events, this can make every reconnect noticeably heavier; the design document
records it as a known cost (§22.6).

---

## 12.12 Where this lives in the code

| What | Where |
|---|---|
| CMD, GRANT, SETPOINT and ZONEKEY formats; the signed inputs and their labels | [pqgrid/commands/codec.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/commands/codec.py>) |
| The device: order of checks, intent log, GRANT and SETPOINT rules, cumulative ACK | [pqgrid/commands/device.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/commands/device.py>) |
| The utility: `cmd_seq` epochs, the redelivery queue, signing, GRANT issue, status handling | [pqgrid/commands/utility.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/commands/utility.py>) |
| Zones, groups, key rotation, events, re-sends, zone sync | [pqgrid/commands/zones.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/commands/zones.py>) |
| The CONTROL envelope and the status ACK | [pqgrid/e2e/envelopes.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/e2e/envelopes.py>) |
| The utility's command store in SQLite (WAL, full sync) | [pqgrid/persistence/utility_db.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/persistence/utility_db.py>) |
| The device's command state in flash | [pqgrid/persistence/device.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/persistence/device.py>) |

---

## 12.13 New words in this chapter

| Word | Meaning |
|---|---|
| CMD | A discrete, signed command, such as `CURTAIL 50%` |
| Command key | The utility's ML-DSA-65 private key; the only key that can create commands |
| `cmd_seq` | epoch ‖ counter: a command's number, never repeated for a device |
| Epoch | The utility's start time in seconds; goes up at every start |
| Redelivery | Sending the same signed command again in a later session |
| Intent log | PENDING written before actuation, APPLIED after: the device's record that keeps "at most once" honest |
| At most once | Applied once or not at all; never claimed "exactly once" |
| Idempotent | Applying it twice is the same as once (absolute set-points are; toggles are not) |
| Status (ACK) | `OK`, `DUP`, `SUPERSEDED`, `EXPIRED`, `INTERRUPTED`, `REJECTED:<reason>`, HMAC-protected |
| Sequence regression | A fresh command answered `DUP`: the utility's numbering went backwards; an alarm |
| GRANT | A signed, session-bound permission for a stream of set-points within bounds |
| SETPOINT | An unsigned 97-byte value, applied only within a live GRANT |
| Target | The quantity a GRANT controls, e.g. `P_ACTIVE_W` (active power in watts) |
| Cumulative ACK | One `OK` for the newest set-point, covering all earlier ones |
| Zone | A group of devices that receive the same demand-response events |
| Crypto group | The members of a zone that use the same AEAD; each has its own zone key and topic |
| Zone key / key epoch | The shared key of a zone's group / its version number |
| `bseq` | A broadcast event's number in its zone (epoch ‖ counter), kept per zone in device flash |
| Zone sync | A device's request for its current zone key and the still-valid events |

---

## 12.14 Check yourself

Try to answer each one out loud before you read the answers below.

1. Name the CONTROL messages. Which are signed, and why are SETPOINT and ZONEKEY not?
2. Why does a command need a signature when its envelope is already sealed? Which live test shows it?
3. Break the 3,402-byte command overhead into its parts.
4. What does the command signature cover? Why does it deliberately **not** cover the session?
5. What is `cmd_seq` made of? What went wrong when the counter lived in RAM?
6. Give the device's checks in order. Why does `DUP` come before `EXPIRED`?
7. Why is "exactly once" impossible? What do we promise instead?
8. Describe the intent log's three writes. A power cut hits during actuation; what happens after the reboot, for an
   idempotent and for a non-idempotent command?
9. What does the utility do with open commands after a device's new handshake?
10. Why do we need GRANT + SETPOINT? Give the numbers.
11. What makes a GRANT session-bound, and why does that matter?
12. Give the six rules a SETPOINT must pass. What do we give up by not signing it?
13. How does a zone key reach a member, and why can a member not forge an event?
14. What happens to the zone key when a member joins, and when one is removed?
15. An event arrives before the member's new zone key. What happens?
16. What does a command cost on the wire and on a 64 MHz chip? And a SETPOINT?
17. What does CONTROL add to a reconnect?

### Answers

1. CMD, GRANT, SETPOINT, ZONEKEY, demand-response event (and the status ACK). Signed: CMD, GRANT, event. SETPOINT rides
   under a signed GRANT bound to the session; ZONEKEY rides under the member's own session, which already proves the
   sender.
2. Anyone with the session keys could seal a command; only the command key can sign one. S7b: a command sealed with a
   valid session key but signed with the wrong key was answered `REJECTED:signature` and not applied.
3. Signature 3,309 + outer header 33 + tag 16 + command fields 44 = 3,402.
4. The device ID, topic, `cmd_seq`, expiry, idempotent flag and command (after a label). Not `sid`, so an undelivered
   command can be redelivered unchanged in the device's next session.
5. epoch (the utility's start time) ‖ a per-device counter, saved with the queued command before sending. With a RAM
   counter, a restart reused numbers, devices answered `DUP`, and the commands were silently lost.
6. Session and AEAD (with `msg_seq`); decode; class allows CMD; signature; `DUP`; interrupted; `SUPERSEDED`; `EXPIRED`;
   size and capacity; PENDING, actuate, APPLIED, `OK`. A command applied and then redelivered after expiry must be
   answered truthfully "I have it", not "expired".
7. After a power cut during actuation, the device cannot know whether the actuator acted. We promise "at most once",
   with `INTERRUPTED` reported honestly.
8. PENDING (with the body), then APPLIED (newest number and map), then delete the intent; `OK` only after APPLIED. After
   the reboot: an idempotent, unexpired, still-newest command is applied again and answered `OK`; any other is marked
   `INTERRUPTED` and reported, for an operator to decide.
9. It sends each open, unexpired command once, in `cmd_seq` order, re-sealed under the new session; expired ones are
   closed `EXPIRED` (or `UNKNOWN` if they were sent).
10. A set-point every 5 s is 17,280 a day: signing each costs about 61 MB and 7 hours of radio a day and 17,280
    signature checks; hourly GRANTs + SETPOINTs cost about 3.3 MB, 35 minutes and 24 checks.
11. Its signature covers `sid`. Someone who opens a new session (even with a stolen utility E2E key) cannot get a
    GRANT for it without the command key.
12. Opens under the current session (newer `msg_seq`); class allows SETPOINT; `grant_id` names a live GRANT of this
    session; time within both validities; value within bounds; rate within `max_rate`. We give up per-set-point proof
    of origin, and a live-session-key holder can move the value, but only within the signed bounds.
13. Under the member's own session, on its control topic. Events are signed with the command key, which members do not
    have; the zone key only lets them read.
14. A join rotates the key of the joiner's group (it cannot read earlier events); a removal rotates every group key of
    the zone (the removed device cannot read later events).
15. The device refuses it, records why, and sends a zone sync request; the utility answers with the current key first,
    then the still-valid events, which the device then accepts.
16. A command: 3,526 B on the wire plus the PUBACK and an 83-byte status (about 3.7 KB in all); 38–90 ms to verify on a
    64 MHz chip. A SETPOINT: 157 B on the wire; microseconds.
17. Nothing to the handshake; but right after FIN the utility sends the device's open commands (about 3.5 KB each), its
    zone keys (134 B each) and still-valid events (about 3.5 KB each).

---

**Next: [Chapter 13, policy updates and robustness](Chapter-13-Policy-Updates-and-Robustness.md).** How a new policy
reaches every device and takes effect at one moment, and how the system survives power cuts, restarts, duplicates and
clock faults.
