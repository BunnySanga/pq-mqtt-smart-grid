# Chapter 13: Policy Updates and Robustness

> **Scope checked 2026-12-03.** Objective 1 explanations and measured results below describe the standalone
> baseline. For the full project's implemented stateful Objective 3 recovery, use
> [the current contract](../docs/STATEFUL-PASR.md) and [file/evidence status](../CLAUDE.md).
> Earlier TLS lifetimes and performance figures are observations from that baseline, not universal guarantees.


**Goal of this chapter.** After this chapter you can explain:

- how a new policy reaches the utility and every device in this build, and how they all switch to it at one moment;
- what the utility and each device do at that moment, and what happens to a handshake caught in the middle;
- how a device keeps its policy safe in flash through any power cut;
- how utility keys and the trusted CA are changed through a policy;
- how our system survives power cuts, restarts, duplicates, floods, clones and clock faults;
- what a policy change costs a device and a whole fleet.

**Reading time:** about 55 minutes. New words are in **bold** the first time and collected in the word list at the end.

**Where the facts come from:** the report's Chapter 3 (§3.8) and Chapter 4 (scenario S8); the Objective 1 README
(decisions 2 and 3); the design document BalaMP-Master.md (§9.8, §10.5, §12 "Policy Updates", §16); and the code:
[pqgrid/persistence/policy_store.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/persistence/policy_store.py>),
[pqgrid/persistence/flash.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/persistence/flash.py>),
[pqgrid/persistence/utility_db.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/persistence/utility_db.py>),
[pqgrid/mqtt/device_node.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/mqtt/device_node.py>) and
[pqgrid/mqtt/utility_node.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/mqtt/utility_node.py>).

---

## 13.1 Why a policy changes

The signed policy (Chapter 9) holds the rules, the class settings, the utility's two public keys and the trusted CA. Any
of these may need to change during the 15–20 years a device is in service:

| Change | Example |
|---|---|
| A rule | Move a new, privacy-sensitive topic from TELEMETRY to ALERT |
| A class setting | Allow `der_ctrl` 6 set-points a minute instead of 12; give `c2_meter` a larger outbox |
| The utility's E2E key | A scheduled key rotation, or after a suspected theft |
| The utility's command key | The same, for the key that signs commands |
| The CA | A new CA before the old one expires, or before moving to post-quantum certificates |

Every change is a new policy with a **higher version**, signed by the offline signer.

---

## 13.2 How a new policy arrives in this build: by hand

In the full project, Objective 2 will deliver policies over the network. In this build (Objective 1 README, decision 3)
an operator **hands** the signed policy to the utility and to each device. The live run did exactly this (scenario S8
[DOCKER]): a version-2 policy, signed with SLH-DSA-SHA2-128s, **12,194 B**, set to activate 6 seconds later.

```
 Offline signer: sign version 2 ──► signed bytes (12,194 B)
                                        │ handed over by an operator
                 ┌──────────────────────┴──────────────────────┐
                 ▼                                             ▼
 Utility: schedule_policy(signed)                  Each device: receive_policy(signed)
   1. verify the signature                           1. verify the signature
   2. validator, version newer than the active one    2. validator, version newer than the installed one
   3. it holds the private keys the policy names      3. the policy defines this device's class
   4. save it in its database as "scheduled"          4. save it in flash as "pending"
                 │                                             │
                 └──────────── both wait for activate_at ──────┘
```

**Everything is checked at once, on receipt.** A forged, older or invalid policy is refused immediately, and nothing
changes. In S8: "verified and pending on the utility and both devices (meter: v2, der: v2)".

---

## 13.3 What happens at `activate_at`

### On the utility ([utility_node.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/mqtt/utility_node.py>), `activate_policy`)

Its main loop checks once a second. At `activate_at`, in this order:

| # | Step | Why this order |
|---|---|---|
| 1 | Verify the signature and the validator again | Nothing unverified is ever installed |
| 2 | Fetch the private keys the new policy names | If it does not hold them, refuse **before anything changes** |
| 3 | **Rotate every zone key** | A crash after this still leaves the old policy active (safe) |
| 4 | Save the new policy as **active** in the database | Durable before it takes effect (P8) |
| 5 | Install it: **close every session of the old POLICY_INFO**; switch to the new E2E key | Nothing more is accepted under old sessions |
| 6 | Use the new command key from now on | Keys always follow the active policy |
| 7 | **Recompile the broker's ACL** from the new signed policy and reload Mosquitto | Rights follow the new rules and classes |

From this moment the utility refuses anything under an old-policy session: alerts ("session belongs to an old
policy"), status ACKs, and it seals no commands or zone keys under one.

### On each device ([policy_store.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/persistence/policy_store.py>), `due`; [device_node.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/mqtt/device_node.py>), `_install_policy`)

At `activate_at`, on its authenticated clock:

1. Read the pending policy's bytes **back from flash**, verify the signature and the validator again, and check that
   the flash can hold everything the new class needs.
2. Make it the installed policy (one flash record, §13.6).
3. Drop the old session: it belongs to the old POLICY_INFO.
4. If the CA set changed, use the new trust anchors from the next TLS connection.
5. Wait a **random time** between 0 and the class's back-off cap (300 s), then make a new full handshake under the new
   policy.
6. If the new class changed one of the values the device declares in its MQTT CONNECT (packet limit, session expiry,
   keep-alive), reconnect to the broker once first, so the broker enforces the new values.

S8's result: "policy nitk-grid v1 → nitk-grid v2; both devices re-handshook under v2" — **PASS** [DOCKER].

### A handshake caught in the middle

What if the utility switches to the new policy **between** a device's SH and its DF? The session being built belongs to
the old policy. The utility checks this at DF (after verifying `MAC_D`): the session is **not** installed, the alerts
in the DF are **not** opened (they stay in the device's outbox), and no answer is sent. The device tries again under the
new policy. This "activation race" is tested in process and over the real broker
([test_policy_race.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/tests/security/test_policy_race.py>)).

---

## 13.4 No reconnection storm

If 10,000 devices all reconnected the instant a policy activated, the utility and the cellular network would be hit at
once. The random delay spreads them out:

```
 10,000 devices × about 5.3 KB (a full handshake with MQTT and TLS) = about 53 MB
 spread evenly over 300 s  → about 177 KB/s at the utility, instead of 53 MB in one moment      [ANALYTICAL]
```

The same idea protects every other reconnect: after any failure a device waits a random time between 0 and
`min(cap, base × 2^attempt)` (**full-jitter exponential back-off**; base 2 s, cap 300 s in our classes;
[topics.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/mqtt/topics.py>), `backoff_delay`). After a city-wide power cut, the devices come back
spread out, not all at once.

---

## 13.5 Keys and the CA change through the policy too

### Rotating the utility's keys (design document §12, DR-051)

1. The utility **prepares** the new private keys first and keeps them in its keyring (in its database here; in an HSM in
   production).
2. The new policy names the new **public** keys.
3. The utility refuses to schedule or activate a policy whose private keys it does not hold, so the policy and the keys
   in use can never disagree, even across a crash.
4. At activation it switches keys. Commands and still-valid events that were queued **before** a command-key rotation
   are **re-signed** under the new key, with the same `cmd_seq` and `bseq`, before they are sent.
5. A device still on the old policy encapsulates to the **retired** E2E key. The utility can recognise such a hello,
   only to refuse it as an old-policy hello; it can never establish a session with it.

Tested in [test_key_rotation.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/tests/security/test_key_rotation.py>), including crashes just before
and just after the activation is saved.

### Changing the CA

A device trusts exactly the CA certificates in its installed policy's `ca_set` (one or two). To move to a new CA:

1. Publish a policy whose `ca_set` holds **both** the current and the next CA.
2. Devices install it; from their next connection they accept a broker certificate from either CA.
3. Switch the broker to a certificate from the new CA.
4. Later, a policy with only the new CA.

Tested over the real broker ([test_ca_rollover.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/tests/integration/test_ca_rollover.py>)): a device on
the new policy follows the broker's switch, also after a reboot; a device still on the old policy is refused by TLS.
This is also the path to post-quantum certificates later (Chapter 5, §5.10).

---

## 13.6 Keeping the policy safe in the device's flash

A power cut can happen at any moment, including while a policy is being written. The device must always wake up with a
**complete, verified** policy: the old one or the new one, never a torn mixture.

### Two policy areas

The device has **two policy areas**, A and B, 16 KiB each. Small **descriptor records** in its flash record store say
which area holds the installed policy and which the pending one, with each one's length and SHA-256:

```
 receiving a new policy (staging):
   1. write the signed bytes into the area that does NOT hold the installed policy
   2. write the "pending" descriptor (area, length, SHA-256)         ← now it counts as pending

 activating it:
   3. write the "installed" descriptor pointing at the new area      ← the switch: one record
   4. delete the "pending" descriptor
```

| Power cut … | At the next boot |
|---|---|
| during step 1 | No pending descriptor yet: the half-written area is ignored. The old policy runs; the policy must be handed over again |
| after 2, before 3 | The pending policy is still waiting; it activates when due |
| after 3, before 4 | "Pending" equals "installed": the leftover pending descriptor is deleted |
| after 4 | The new policy runs |

At every boot the installed policy's bytes are checked against their SHA-256. If no policy was ever installed, the
device runs the factory policy it was provisioned with.

### The flash record store underneath

([flash.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/persistence/flash.py>)) The device's flash is used as a **log**: new records are
appended; the newest record for a key wins; a deletion is a record too. Each record ends with a **CRC32**, so a record
cut short by a power failure is detected and ignored. When one half (**bank**) of the flash fills up, the live records
are copied to the other bank, and that bank counts only once a final **COMMIT** record is written; so an interrupted
copy is simply finished or undone at the next boot.

The test flash (`FlashSim`) can cut the power at **every single programmed byte**. The policy delivery and the policy
activation were tested at every byte: the device always came back on a verified policy, old or new
([test_signed_policy.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/tests/security/test_signed_policy.py>)).

### Does it all fit?

At start-up, and before adopting a new policy, the device checks that its flash can hold the **worst case** of
everything that can coexist: the outbox at its cap, 32 command intents, 16 zones, the time floor, the policy
descriptors. Our default: 32 KiB (2 banks × 4 pages × 4 KiB). A policy that would need more is refused before anything
changes ([device.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/persistence/device.py>), `require_capacity`).

---

## 13.7 Robustness: what survives what

Design principle P7: duplicates, loss, reordering, crashes and restarts are **normal**, not exceptions. Here is every
kind of failure, and what our system does:

### Power cuts and reboots

| Failure | What survives | What happens | Chapter |
|---|---|---|---|
| **Device power cut / reboot** | In flash: keys, certificate, installed policy, outbox, command state and intents, zone `bseq`s, time floor. Lost (RAM): the session keys | A full handshake; waiting alerts ride in DF; PENDING intents are settled (`OK` or `INTERRUPTED`) | 10, 11, 12 |
| **Utility restart** | In SQLite: the registry, command numbers and queue, zones and their keys, retained events, active and scheduled policies, its private keys. Lost (RAM): sessions, half-open handshakes, the duplicate cache | Devices get a resync hint at their next alert and handshake again; open commands are redelivered; a scheduled policy still activates | 10, 11, 12 |
| **Utility crash in the middle of a write** | SQLite in WAL mode with full synchronisation: a transaction commits completely or not at all | No torn state | 12 |
| **Broker restart** | `persistence true`: MQTT sessions and queued messages | Devices reconnect with TLS; their MQTT sessions are still there | 3 |
| **Network drop** | Everything; the end-to-end session stays in RAM | TLS reconnect only (resume if still eligible) | 2, 5 |

### MQTT behaviour

| Situation | What happens |
|---|---|
| Duplicate handshake message | Identical reply from the duplicate cache; data not processed twice (Chapter 10) |
| Duplicate alert | Marked as a duplicate by its alert ID (Chapter 11) |
| Duplicate command | `DUP`; never applied twice (Chapter 12) |
| Reordering across topics | Never relied on: alerts ride inside DF; zone sync for keys and events (Chapters 10, 12) |
| A message too big for the device | The utility refuses to publish it; the broker would drop it silently (Chapter 3) |
| A command published while the broker refuses it | The record that it was sent is undone and it is sent again later |

### Time

| Situation | What happens |
|---|---|
| Device clock reset to 1970 | TLS skips certificate dates; the clock is set from the authenticated utility time in SH; it never starts before the time floor in flash (Chapters 5, 10) |
| A broker holds back a genuine SH to roll the clock back | Refused as stale (older than 120 s) |
| A session older than 7 days | Ended; a new full handshake |

### Floods and bad actors

| Situation | Bound or response |
|---|---|
| A flood of handshakes | One half-open handshake per device; duplicate cache at most 4,096 entries |
| A flood of refusals or valid traffic | Every log and inbox keeps at most 1,000 entries; what falls off is counted, never silent |
| Many open commands for one device | At most 256 at the utility; at most 32 intents on the device |
| A flood of alert IDs | At most 4,096 remembered per device |
| A **cloned** device | MQTT allows one connection per ID; 5 connections in 10 minutes raises a takeover alarm (Chapter 3) |
| A crash inside an MQTT callback | Caught at a boundary, recorded with its type and code location only (never key material), and the network thread keeps running |

### Revocation and re-provisioning

**Revoking** a device (it was stolen, or behaves badly) happens in this order: the registry records it first (durable);
then every live session and half-open handshake of the device is closed at once; its alerts, statuses and new commands
are refused; it leaves every zone and those zones get new keys; finally the broker's ACL is recompiled without it. The
end-to-end refusal **does not wait** for the ACL. Tested in
[test_revocation.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/tests/security/test_revocation.py>), including a crash between steps.

**Re-provisioning** (a new key or class for an existing device) works the same way: everything authorised under the
old record ends ([test_reprovision.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/tests/security/test_reprovision.py>)).

---

## 13.8 What this build does not do yet

| Limitation | Consequence | Fixed by |
|---|---|---|
| Policies are **handed over**, not sent over the network | Practical for a test, not for a fleet of thousands | Objective 2 (PQC-FOTA) |
| **One** policy-signing key, **no revocation** | If that key were stolen, this build alone could not recover | Objective 2: two keys with revocation |
| Every new session is a **full** handshake | A policy change costs every device 4,998 B | Objective 3 (PASR-MQTT) |

---

## 13.9 Connection cost and per-message cost of a policy change

### For one device

| Step | Cost | Label |
|---|---|---|
| Receive the signed policy | 12,194 B, **by hand** in this build (no network bytes) | [DOCKER] |
| Verify it (on receipt, again at activation) | 0.164 ms on a laptop; about 117 ms each on a 64 MHz Cortex-M4 | [DOCKER]; [ANALYTICAL from LIT] |
| Store it | 12,194 B in a 16 KiB policy area, plus 3 small flash records (2 descriptors, 1 deletion) | [ANALYTICAL] |
| An MQTT reconnect, only if CONNECT values changed | up to about 6.3 KB (full TLS) or 4.4 KB (resumed) | [DOCKER T5] |
| A new full end-to-end handshake | 4,998 B; about 5.3 KB with MQTT and TLS | [DOCKER]; [ANALYTICAL] |
| Zone keys again, and still-valid events | 134 B per zone; about 3.5 KB per event | [DOCKER] |

### For a fleet of 10,000 devices [ANALYTICAL]

- Handshakes: about 53 MB in all, spread over up to 300 s by the random delay (about 177 KB/s at the utility).
- Over the network in Objective 2, the policy itself would add about 122 MB (10,000 × 12,194 B), which is why
  Objective 2 sends it once per device class as a shared, retained artifact, in parts that fit each device's packet
  limit.

### Per message

A policy change adds **nothing** per message: the tiers' costs stay +0 / +73 / +3,402 B. Robustness has a few small
per-message costs, all counted in earlier chapters: the alert ID (16 B), the outbox's flash record (40 B + the alert),
three flash writes per command, and the HMAC-protected ACKs.

---

## 13.10 Where this lives in the code

| What | Where |
|---|---|
| The device's two policy areas, descriptors, staging and activation | [pqgrid/persistence/policy_store.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/persistence/policy_store.py>) |
| The flash model and the log-structured record store | [pqgrid/persistence/flash.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/persistence/flash.py>) |
| The device's records: time floor, command state, zones, outbox, flash budget | [pqgrid/persistence/device.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/persistence/device.py>) |
| The utility's SQLite: commands, registry, zones, events, policies, keys | [pqgrid/persistence/utility_db.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/persistence/utility_db.py>) |
| `receive_policy`, activation, random delay, planned reconnect, back-off | [pqgrid/mqtt/device_node.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/mqtt/device_node.py>) |
| `schedule_policy`, `activate_policy`, ACL recompilation, weekly zone-key rotation | [pqgrid/mqtt/utility_node.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/mqtt/utility_node.py>) |
| Revocation, re-provisioning, policy install at the endpoint | [pqgrid/e2e/handshake.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/e2e/handshake.py>), `UtilityEndpoint` |
| The callback error boundaries and bounded logs | [pqgrid/mqtt/guard.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/mqtt/guard.py>) |

---

## 13.11 New words in this chapter

| Word | Meaning |
|---|---|
| Hand delivery | Giving the signed policy to the utility and each device directly, not over the network (this build) |
| Scheduled / pending policy | A verified new policy waiting for its `activate_at` (utility / device) |
| Activation | The moment a pending policy becomes the installed one |
| Activation race | A handshake that passed SH under the old policy when the new one activated; refused at DF |
| Reconnection storm | Many devices reconnecting at the same moment |
| Full-jitter back-off | Waiting a random time up to a limit that doubles after each failure |
| Policy areas (A/B) | Two flash regions that alternate, so a new policy never overwrites the installed one |
| Descriptor | A small record saying which area holds which policy, with its length and SHA-256 |
| Log-structured store | Flash used as an append-only log; the newest record per key wins |
| Bank / COMMIT | One half of the flash / the record that makes a copied bank count |
| Flash budget | The worst-case space everything on the device can need at once |
| Key rotation | Replacing the utility's E2E or command key through a new policy |
| Retired key | An old utility E2E key, recognised only to refuse old-policy hellos |
| CA roll-over | Moving devices to a new CA, through a policy that trusts both for a while |
| Revocation | Cutting a device off: registry first, then sessions, zones and the ACL |
| Re-provisioning | Giving an existing device a new key or class; everything under the old record ends |
| WAL (write-ahead logging) | SQLite's mode where a transaction is all or nothing, even across a crash |

---

## 13.12 Check yourself

Try to answer each one out loud before you read the answers below.

1. Give three reasons a policy might change during a meter's life.
2. How does a new policy reach the utility and the devices in this build? What do they check on receipt?
3. List the utility's steps at `activate_at`, in order. Why are the zone keys rotated before the policy is saved?
4. What does each device do at `activate_at`?
5. A device's handshake passed SH when the new policy activated. What happens at its DF, and to the alerts inside it?
6. Why do devices wait a random time before re-handshaking? Estimate the load for 10,000 devices.
7. How does the utility rotate its command key without ever running with keys its policy does not name?
8. How is a new CA introduced?
9. Explain the two policy areas and the descriptors. What happens if the power fails just after the "installed"
   descriptor is written?
10. How was power-loss safety tested?
11. The utility restarts. What survives, what is lost, and how do devices recover?
12. A device's clock resets to 1970 after a power cut. Walk through its reconnect.
13. How does our system notice a cloned device?
14. Describe revocation, in order. Why does the end-to-end refusal not wait for the ACL?
15. What does a policy change cost one device, and a fleet of 10,000? What does it add per message?
16. What are this build's three limitations around policies and sessions, and what fixes each?

### Answers

1. Any three of: a rule change (e.g. a topic moved to ALERT); a class setting; the utility's E2E key; its command key;
   the CA.
2. By hand: an operator gives the signed bytes to the utility (`schedule_policy`) and each device (`receive_policy`).
   Both check the signature and the validator (including a newer version); the utility checks it holds the private keys
   the policy names; the device checks the policy defines its class.
3. Verify again; fetch the named private keys (refuse before any change); rotate all zone keys; save as active; close
   every old-policy session and switch E2E key; switch command key; recompile the ACL. Rotating first means a crash
   before the save still leaves the old policy active: a safe state.
4. Re-read the pending policy from flash and verify it again; check the flash budget; install it; drop the old session;
   take the new CA set from the next connection; wait a random time up to 300 s; reconnect to MQTT if CONNECT values
   changed; make a full handshake.
5. The utility verifies `MAC_D`, sees the session belongs to the old policy, and refuses it without opening the alerts
   and without answering. The alerts stay in the device's outbox and ride in the next DF under the new policy.
6. To avoid a reconnection storm. About 53 MB of handshakes spread over 300 s: about 177 KB/s at the utility.
7. It prepares the new private keys in its keyring first; it refuses to schedule or activate a policy whose keys it
   does not hold; at activation it switches to the keys the new policy names; queued commands and events are re-signed
   with the new key.
8. A policy with both the current and the next CA; devices accept either from their next connection; the broker
   switches its certificate; later a policy with only the new CA.
9. Two 16 KiB areas alternate; descriptors (area, length, SHA-256) say which is installed and which pending. If the
   power fails just after "installed" is written, "pending" equals "installed" at boot, and the leftover pending
   descriptor is deleted.
10. With the simulated flash, which cuts the power at every single programmed byte, during both delivery and
    activation; each time the device came back on a verified policy, old or new.
11. Survives (SQLite): registry, command numbers and queue, zones and keys, retained events, policies, private keys.
    Lost (RAM): sessions, half-open handshakes, duplicate cache. Devices get a resync hint at their next alert and
    handshake again; open commands are redelivered.
12. TLS succeeds because devices do not check certificate dates; the end-to-end handshake's SH carries authenticated
    utility time, which sets the clock; the clock never starts before the time floor in flash.
13. MQTT allows one connection per device ID, so a clone and the real device keep pushing each other out; the utility
    counts `online` announcements, and 5 in 10 minutes raises a takeover alarm.
14. Registry first (durable); close all sessions and half-open handshakes; refuse its alerts, statuses and commands;
    remove it from its zones and rotate their keys; recompile the ACL. The utility checks the registry on every
    message, so the device is refused even before the broker's ACL changes.
15. One device: 12,194 B by hand, two 117 ms verifications on a meter chip, a full handshake (about 5.3 KB on the
    wire), maybe an MQTT reconnect, and its zone keys and events. A fleet of 10,000: about 53 MB of handshakes over up
    to 300 s. Per message: nothing.
16. Hand delivery and a single non-revocable policy key (fixed by Objective 2); every new session is a full handshake
    (fixed by Objective 3).

---

**Next: [Chapter 14, a tour of the code, with hands-on runs in Docker](Chapter-14-Code-Tour-and-Docker.md).** Where
everything lives in `pqgrid`, how one message flows through the code, and how to run the tests, the live demo and the
benchmark yourself.

## Current Objective 3 crash behavior

RH/RS no longer consumes the current credential. After a reboot, use a fresh attempt. A verified DF commits
the replacement before NT; if NT is lost beyond the retry cache, use independent full authentication.
An external restore-fence mismatch stops utility authority until trusted reconciliation. Revoked devices
cannot use full authentication as a bypass. See the current contract for the complete recovery matrix.
