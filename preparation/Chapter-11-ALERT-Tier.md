# Chapter 11: The ALERT Tier

> **Scope checked 2026-12-03.** Objective 1 explanations and measured results below describe the standalone
> baseline. For the full project's implemented stateful Objective 3 recovery, use
> [the current contract](../docs/STATEFUL-PASR.md) and [file/evidence status](../CLAUDE.md).
> Earlier TLS lifetimes and performance figures are observations from that baseline, not universal guarantees.


**Goal of this chapter.** After this chapter you can explain everything that happens to one alarm in our system, from
the moment the meter notices the cover was opened until the utility's receipt clears it from the meter's flash:

- the ALERT envelope, field by field, and what the broker can and cannot see;
- every check on the sending side and the receiving side, and the attack each one stops;
- the ACK, and why it is a MAC and not an encryption;
- the **outbox** in flash, and why an alert survives power cuts and outages;
- how waiting alerts ride inside the handshake, and how duplicates are recognised;
- the cost of an alert in bytes, on the wire, in flash and in time.

**Reading time:** about 45 minutes. New words are in **bold** the first time and collected in the word list at the end.

**Where the facts come from:** the report's Chapter 3 (§3.6) and Chapter 4 (scenario S3, attacks A5–A8, S7a); the
design document BalaMP-Master.md (§11 "Alert", §16 "Outbox"); and the code:
[pqgrid/e2e/envelopes.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/e2e/envelopes.py>),
[pqgrid/e2e/handshake.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/e2e/handshake.py>),
[pqgrid/persistence/device.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/persistence/device.py>) (`Outbox`),
[pqgrid/mqtt/device_node.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/mqtt/device_node.py>) and
[pqgrid/mqtt/utility_node.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/mqtt/utility_node.py>).

---

## 11.1 What an alert is, and what it needs

An **alert** is an event report from a device to the utility: "meter cover opened", "power failed", "voltage out of
range". In our live run the meter sent kind `TAMPER` with the text `cover opened` (scenario S3).

Alerts are rare, but each one matters. Chapter 2 (§2.7) showed what an attacker gains from them:

| If an attacker can … | Then … |
|---|---|
| read alerts | they learn which meters are being tampered with (and can warn the thief) |
| block or delete alerts | theft goes unnoticed |
| forge alerts | repair crews are sent to fake events |
| replay alerts | the same false alarm repeats |

So an alert needs five things, and the ALERT tier gives each:

| Need | How the ALERT tier gives it | § |
|---|---|---|
| **Secret from the broker** | End-to-end AEAD under the session's ALERT key | 11.3 |
| **Genuine and unchanged** | The AEAD tag, with the topic, session and number bound in | 11.3 |
| **Not replayed** | A message number with the two-phase check | 11.5 |
| **Not lost** | Kept in flash until the utility's end-to-end ACK arrives | 11.7 |
| **Not counted twice** | A 16-byte alert ID the utility remembers | 11.8 |

---

## 11.2 The life of one alert (scenario S3)

```
 meter-0001                                       broker                                    utility
 1. tamper detected: kind TAMPER, "cover opened"
 2. new random alert ID (16 B); save in the FLASH OUTBOX        ← durable before anything is sent
 3. session confirmed? yes → seal the ALERT envelope (85 B)
 4. PUBLISH on grid/smart_meter/meter-0001/alert  ──────────►  routes it  ─────────────►  5. open, check, deliver
                                                                                          6. ACK (65 B) on the
    8. verify the ACK; delete the alert   ◄──────────────────  routes it  ◄─────────────  meter's control topic
       from the outbox
```

In the live run [DOCKER]: the envelope was 85 B (12 B of text + 73 B of protection); "the text does not appear in the
bytes the broker carries"; the ACK was 65 B; and the outbox was empty afterwards. **PASS.**

If the session is **not** confirmed at step 3 (the meter is offline, or just rebooted), nothing is sent: the alert
waits in the outbox and rides inside the next handshake's DF (§11.8).

---

## 11.3 The ALERT envelope

```
 ALERT = enc[ 0x02, sid, msg_seq,
              AEAD( key   = the session's ALERT key  (key|ALERT|up),
                    nonce = 0x01 ‖ 00 00 00 ‖ msg_seq,
                    plaintext = enc[ alert_id, payload ],
                    AAD   = H( "ALERT", topic, sid, msg_seq ) ) ]
```

([envelopes.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/e2e/envelopes.py>), `seal_alert`)

| Bytes | Field | Visible to the broker? | Why it is there |
|---|---|---|---|
| 4 + 1 | Type `0x02` | yes | "This is an ALERT envelope" |
| 4 + 8 | `sid` | yes | Which session's keys open it |
| 4 + 8 | `msg_seq` | yes | The nonce is built from it; the replay check uses it |
| 4 | Length of the sealed part | yes | |
| 4 + 16 | `alert_id` (sealed) | **no** | Recognises a second copy of the same alert (§11.8) |
| 4 + n | The alert text (sealed) | **no** | `cover opened` in S3 |
| 16 | AEAD tag | yes, but useless to it | The tamper seal |
| **73 + n** | | | 137 B for 64 B of text; **85 B** for S3's 12 B |

**What the broker sees:** the topic, the type byte, the session ID, the message number and a block of ciphertext. **What
it cannot do:** read the text, change any byte, move the envelope to another device's topic or another session (the
AAD binds the topic and `sid`), or renumber it (the AAD binds `msg_seq`). Each of these makes the AEAD open fail.

**Why `0x01` in the nonce:** it marks the direction "device → utility", so this nonce can never equal a CONTROL nonce
(`0x02`), even though both counters start at 1 (Chapter 4, §4.7).

The AEAD is the device's class AEAD: AES-256-GCM for `smart_meter`, ChaCha20-Poly1305 for `der_ctrl` and `c2_meter`.
Both give the same sizes.

---

## 11.4 The sender's checks

Before the meter seals anything ([handshake.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/e2e/handshake.py>), `DeviceEndpoint.seal_alert`,
and `envelopes.seal_alert`):

| Check | Why | Attack it stops |
|---|---|---|
| The session's 7-day end has not passed | A session never outlives its end; a new full handshake is needed | Using old keys too long |
| The session is **confirmed** (FIN received) | Before FIN, alerts travel only inside DF | Alerts arriving before the utility has the session |
| The topic is **ALERT tier under the device's own policy** | The device decides the tier itself, from its signed policy | **A7**: tricking the device into sealing an "alert" for a topic the broker may read |
| The topic is `grid/{own class}/{own id}/alert` | An envelope belongs to its own device | Using one device's session for another's topic |
| `alert_id` is 16 B; text ≤ 1,024 B; kind ≤ 16 B | Bounded sizes, so every alert fits one flash record | Flash exhaustion |

---

## 11.5 The receiver's checks

The utility, for every PUBLISH on an alert topic ([utility_node.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/mqtt/utility_node.py>),
`_alert_topic`; [handshake.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/e2e/handshake.py>), `UtilityEndpoint.open_alert`;
[envelopes.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/e2e/envelopes.py>), `open_alert`), in order:

| # | Check | If it fails | Stops |
|---|---|---|---|
| 1 | The payload decodes as an ALERT envelope | "malformed alert envelope" | **A6 / S7a**: a broker publishing plaintext on an alert topic (tier stripping) |
| 2 | The topic's device is in the registry and **active** | refused | A revoked device, at once, without waiting for the broker's ACL to change |
| 3 | A session with this `sid` exists | a **resync hint** (at most one per 30 s per device) | — (this is the utility-restart case, §11.9) |
| 4 | The session's 7-day end has not passed; it is not from an earlier provisioning | treated as "no session" | Old sessions |
| 5 | The session belongs to the **current** policy | "session belongs to an old policy" | Downgrade after a policy change |
| 6 | The topic is ALERT tier under the **utility's own** policy, and belongs to the session's device and class | refused | Moving envelopes between devices |
| 7 | **Phase 1**: `msg_seq` is higher than the highest accepted | "sequence N not newer than M" | **A8**: a replayed alert |
| 8 | The AEAD opens (with the AAD rebuilt from the topic) | "alert failed authentication" | Any change |
| 9 | **Phase 2**: record `msg_seq` as the highest accepted | — | (only after the tag is verified, so a forgery never uses up a number) |
| 10 | `alert_id` is 16 B | refused | Malformed content |
| 11 | Has this `alert_id` been seen before? | delivered, but **marked as a duplicate** | Counting one alarm twice |

Then the utility hands the text to its application and sends the ACK.

**Attack A5** in the benchmark checks the most basic promise directly: "the broker looks for the alert's text in the
envelope" → **not found** [DOCKER].

---

## 11.6 The ACK

```
 ACK = enc[ 0x05, sid, msg_seq, HMAC( key|ACK|down,  sid ‖ msg_seq ) ]          65 B
```

| Bytes | Field |
|---|---|
| 4 + 1 | Type `0x05` |
| 4 + 8 | `sid` |
| 4 + 8 | The `msg_seq` being acknowledged |
| 4 + 32 | HMAC-SHA-256 under the session's ACK key (utility → device) |
| **65** | [DOCKER] |

The ACK travels on the meter's **control** topic (the utility may write it, the meter reads it; Chapter 3, §3.2). The
meter checks that the `sid` is its session's and that the HMAC is right; then it looks up which alert it sent with
that `msg_seq` and deletes that alert from its outbox.

**Why a MAC and not an AEAD?** "I received alert number 7" is not secret, but it must be genuine: a forged ACK would
make the meter delete an alert the utility never received. A MAC gives exactly that, with the SHA-256 code the meter
already has.

**Why an end-to-end ACK when MQTT already has PUBACK?** A PUBACK comes from the **broker**. It means "the broker got
it", not "the utility got it". A hacked broker could PUBACK an alert and then throw it away. Only an ACK made with a
key the broker does not have proves the alert reached the utility.

---

## 11.7 The outbox: an alert survives power cuts and outages

An alert must not be lost if the meter loses power, or the network is down, or the ACK never comes. So **the alert is
written to flash first**, before anything is sent, and stays there until its end-to-end ACK arrives
([device.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/persistence/device.py>), `Outbox`). This is design principle P8, "persist, then
respond", applied to the device.

### How it is stored

The device's flash holds a small **record store**: a log of records, each written in one go and checked by a CRC
(a checksum that detects a half-written record after a power cut):

```
 flash record = type (1) ‖ key length (1) ‖ key ‖ write number (8) ‖ length (2) ‖ data ‖ CRC32 (4)
               └──────────────── 16 bytes of overhead, plus the key ─────────────────┘
```

An outbox entry uses the alert ID as its key and `enc[text, kind]` as its data, so each queued alert costs:

```
 flash bytes = 16 (record overhead) + 16 (alert ID) + 8 (two length fields) + text + kind  =  40 + text + kind
```

S3's alert: 40 + 12 (`cover opened`) + 6 (`TAMPER`) = **58 B of flash**. The outbox's limit is the class's
`outbox_cap`, **4,096 B** in all three of our classes: room for about 70 alerts like that one.

Our tests cut the power at **every programmed byte** of a record write (simulated flash, `FlashSim`); after each cut
the store comes back with either the old state or the new one, never a torn record (Chapter 13).

### When the outbox is full

Losing an alert silently would defeat its purpose, so a full outbox follows three rules:

1. **Merge repeats.** If older alerts of the **same kind** are waiting (say, ten `VOLTAGE` alerts during a long
   disturbance), they are removed and the new one is kept: the utility gets the newest of each kind.
2. **Then drop the oldest**, until the new alert fits.
3. **Count every loss.** The number of alerts dropped is kept in flash and sent to the utility as an alert of its own,
   `DROPPED:<n>`, first in the next DF. So the utility always learns that something was lost, and how much.

---

## 11.8 After an outage: alerts ride inside the handshake

When the meter comes back (after a reboot, a policy change or the utility's restart), it has no confirmed session. Its
waiting alerts are not lost and not published early:

1. The meter makes a full handshake (Chapter 10).
2. Its **DF** carries the waiting alerts, oldest first (the `DROPPED:<n>` alert, if any, before them), sealed under the
   **new** session's keys and covered by `MAC_D`.
3. The utility verifies `MAC_D`, installs the session, opens each alert, and returns **FIN** with one ACK per alert.
4. The meter deletes the acknowledged alerts from its outbox.

DF carries at most `min(64, (max_packet − 109) ÷ 69)` alerts, so that the FIN with its ACKs always fits the device's
packet limit: **64** for `smart_meter` and `der_ctrl`, **57** for `c2_meter`. Any others are sent as normal alerts right
after FIN.

### Duplicates are recognised, not discarded

Suppose the utility received an alert, but its ACK was lost. The alert stays in the meter's outbox and arrives again,
in the next DF, under a **new** session, with a new `msg_seq`. The replay check cannot catch it (it is a new envelope),
but the **alert ID** is the same. The utility remembers the last 4,096 alert IDs of each device, and delivers the
second copy marked as a **duplicate**. The application sees it once as new.

This gives **at-least-once delivery** from the meter's outbox to the utility, with duplicates clearly marked.

---

## 11.9 After a utility restart: the resync hint

The utility keeps sessions in RAM. After it restarts, a meter that does not know this sends an alert under its old
session:

```
 meter: ALERT (old sid)  ──►  utility: "no session with this sid"
 meter  ◄── resync hint enc[0x07, sid] (17 B) on pqgrid/hs/meter-0001/down
 meter: drops its session; full handshake; the alert, still in its outbox, rides inside the new DF
```

The hint is not authenticated (the utility no longer has the keys), so the meter only ever answers it with a new
**authenticated** handshake, and at most once every 30 s. Nothing is lost: the alert was never deleted, because no ACK
came. This is tested in [tests/security/test_restart.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/tests/security/test_restart.py>).

---

## 11.10 The evidence

| Test | What it shows | Result |
|---|---|---|
| S3 (live, over the broker) | 85-B envelope; the text is not in the bytes the broker carries; 65-B ACK; the outbox empty afterwards | PASS [DOCKER] |
| S7a (live) | Plaintext published on an ALERT topic | Refused: not an end-to-end envelope |
| A5 | The broker searches the envelope for the alert's text | Not found |
| A6 | Plaintext on an ALERT topic | "malformed alert envelope" |
| A7 | The device is asked to seal an alert for a TELEMETRY topic | "topic is not ALERT tier under the installed policy" |
| A8 | The broker replays an alert already delivered | "sequence 1 not newer than 1" |

Automated tests: [test_alerts.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/tests/security/test_alerts.py>),
[test_restart.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/tests/security/test_restart.py>),
[test_device_flash.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/tests/unit/test_device_flash.py>) (the outbox in flash),
[test_flash_capacity.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/tests/security/test_flash_capacity.py>) (the flash budget; how many alerts DF
may carry) and the broker tests in [test_mqtt.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/tests/integration/test_mqtt.py>).

---

## 11.11 Connection cost and per-message cost of an alert

### Per alert, byte by byte

| Step | 64-byte alert | S3's 12-byte alert | Label |
|---|---|---|---|
| Envelope | 137 B (64 + 73) | 85 B (12 + 73) | [DOCKER] |
| MQTT PUBLISH on `grid/smart_meter/meter-0001/alert` | 178 B | 125 B | [DOCKER] / [ANALYTICAL] |
| TLS record | 200 B | 147 B | [ANALYTICAL] |
| The broker's PUBACK | 27 B | 27 B | [DOCKER T5] |
| The utility's ACK: 65 B envelope → 107 B PUBLISH on the control topic → 129 B TLS record | 129 B | 129 B | [ANALYTICAL] |
| The meter's PUBACK for the ACK | 27 B | 27 B | [DOCKER T5] |
| **Total on the meter's link** | **about 383 B** | **about 330 B** | [ANALYTICAL] |
| Flash while waiting | 40 + 64 + kind | 58 B | [ANALYTICAL, from the record format] |
| Laptop compute | seal 0.0057 ms, open 0.0098 ms | | [DOCKER] |

Of the 383 bytes, only **73** are the ALERT tier's own protection; the rest is the alert's content and the same MQTT
and TLS wrapping every message pays (Chapter 3).

**A day of alerts.** Even a meter with 10 alerts a day spends about 3.8 KB on them [ANALYTICAL], against 15 KB of
readings and 0.44–0.62 MB of reconnects if it wakes every 15 minutes (Chapter 2). Alerts are cheap; the end-to-end
protection is worth it.

### Connection cost

The ALERT tier adds **nothing** to connecting: its keys come from the end-to-end handshake, which is paid once per
session (4,998 B, Chapter 10). The only connection-time effect is when alerts were waiting:

| | Without alerts | With one 64-byte alert |
|---|---|---|
| DF | 46 B | 193 B |
| FIN | 47 B | 122 B |

---

## 11.12 Where this lives in the code

| What | Where |
|---|---|
| Sealing and opening the envelope; the ACK; the tier and ownership checks | [pqgrid/e2e/envelopes.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/e2e/envelopes.py>) |
| The utility's session lookup, revocation check, resync hint, duplicate memory | [pqgrid/e2e/handshake.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/e2e/handshake.py>), `UtilityEndpoint.open_alert`, `_dedup` |
| Alerts inside DF; ACKs inside FIN | [pqgrid/e2e/handshake.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/e2e/handshake.py>), `finished`, `on_finished` |
| The flash outbox: merge, drop, `DROPPED:<n>` | [pqgrid/persistence/device.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/persistence/device.py>), `Outbox` |
| The flash record store with CRCs and power-loss safety | [pqgrid/persistence/flash.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/persistence/flash.py>) |
| `send_alert`, sending live or waiting for DF, handling the ACK | [pqgrid/mqtt/device_node.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/mqtt/device_node.py>) |
| Receiving, ACKing, answering with the resync hint | [pqgrid/mqtt/utility_node.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/mqtt/utility_node.py>), `_alert_topic` |

---

## 11.13 New words in this chapter

| Word | Meaning |
|---|---|
| Alert | An event report from a device to the utility (tamper, outage, voltage) |
| Alert kind | A short label such as `TAMPER`; used to merge repeats in a full outbox |
| Alert ID | 16 random bytes that identify one alert across resends |
| ALERT envelope | `0x02 ‖ sid ‖ msg_seq ‖ AEAD(...)`: the sealed alert |
| End-to-end ACK | The utility's MAC-protected receipt; unlike a PUBACK, the broker cannot fake it |
| Outbox | The device's list of unacknowledged alerts, kept in flash |
| Record store | The device's flash log of records, each checked by a CRC |
| CRC | A checksum that detects a half-written or damaged record |
| Merge | In a full outbox, newer alerts of one kind replace older ones of the same kind |
| `DROPPED:<n>` | The alert that tells the utility how many alerts were lost |
| At-least-once delivery | Every alert arrives, possibly more than once; duplicates are marked |
| Duplicate (alert) | A second copy of an alert, recognised by its alert ID |
| Tier stripping | Publishing plaintext on an ALERT topic; refused |

---

## 11.14 Check yourself

Try to answer each one out loud before you read the answers below.

1. What five things does an alert need, and which mechanism gives each?
2. Walk through scenario S3 from the tamper to the empty outbox.
3. Draw the ALERT envelope. Which fields can the broker see, and which can it not?
4. What does the AAD bind, and what three broker tricks does that stop?
5. What does the device check before sealing? Which attack does the tier check stop?
6. Give the utility's checks in order. Why is `msg_seq` recorded only after the tag is verified?
7. Why does the ACK use a MAC? Why is a PUBACK not enough?
8. Why is the alert written to flash before it is sent? How many flash bytes did S3's alert take?
9. What happens when the outbox is full? How does the utility learn about lost alerts?
10. The meter was offline for an hour and has 3 alerts waiting. What happens when it reconnects?
11. An ACK was lost, so an alert arrives twice in different sessions. Why does the replay check not catch it, and what
    does?
12. The utility restarted. What happens to the next alert the meter sends?
13. What does a 64-byte alert cost on the meter's link, and how much of that is the ALERT tier itself?
14. What does the ALERT tier add to the connection cost?

### Answers

1. Secret from the broker (end-to-end AEAD); genuine and unchanged (the tag with topic, `sid` and `msg_seq` in the AAD);
   not replayed (`msg_seq` with the two-phase check); not lost (the flash outbox until the end-to-end ACK); not counted
   twice (the alert ID).
2. Tamper detected → random alert ID → saved in the outbox → sealed (85 B) → published on the alert topic → the utility
   checks and opens it → sends a 65-byte ACK on the control topic → the meter verifies the ACK and deletes the alert.
3. Type, `sid`, `msg_seq` and the tag are visible; the alert ID and the text are sealed. The broker sees only
   ciphertext of the content.
4. `H("ALERT", topic, sid, msg_seq)`. It stops moving an envelope to another device's topic, into another session, and
   renumbering it.
5. Session not past its end; session confirmed; the topic is ALERT tier under its own policy; the topic is its own;
   sizes. The tier check stops A7: sealing an "alert" for a topic the broker may read.
6. Decodes as ALERT; device active; session exists (else resync hint); session not ended or from an earlier
   provisioning; session on the current policy; tier and ownership; `msg_seq` higher (phase 1); AEAD opens; record
   `msg_seq` (phase 2); alert ID length; duplicate check. Recording only after the tag means a forged envelope can never
   use up a number.
7. The ACK is not secret but must be genuine: a forged ACK would delete an undelivered alert. A PUBACK comes from the
   broker, which could acknowledge and then discard the alert.
8. So that a power cut or outage cannot lose it ("persist, then respond"). 58 B: 40 B of overhead + 12 B of text + 6 B
   of kind.
9. Older alerts of the same kind are merged away, then the oldest are dropped until the new one fits; the number lost
   is sent as `DROPPED:<n>`, first in the next DF.
10. It makes a full handshake; DF carries the 3 alerts (sealed under the new session, covered by `MAC_D`); the utility
    opens them and returns FIN with 3 ACKs; the meter deletes them.
11. It is a new envelope under a new session with a new `msg_seq`, so it is not a replay. The alert ID is the same, and
    the utility marks it as a duplicate.
12. The utility has no session for it and answers with a resync hint; the meter makes a new full handshake, and the
    alert, still in its outbox, rides inside the new DF.
13. About 383 B (200 B alert record, 27 B PUBACK, 129 B ACK record, 27 B PUBACK). The ALERT tier's own protection is 73
    B; the rest is content and the usual MQTT and TLS wrapping.
14. Nothing: its keys come from the handshake. Waiting alerts make DF (46 → 193 B with one alert) and FIN (47 → 122 B)
    larger.

---

**Next: [Chapter 12, the CONTROL tier](Chapter-12-CONTROL-Tier.md).** Signed commands and the order of their checks,
the intent log that makes "applied at most once" honest, GRANT and SETPOINT for fast control, and zone-wide
demand-response events.
