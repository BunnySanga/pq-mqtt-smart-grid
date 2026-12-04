# Chapter 9: The Tiers and the Signed Policy

> **Scope checked 2026-12-03.** Objective 1 explanations and measured results below describe the standalone
> baseline. For the full project's implemented stateful Objective 3 recovery, use
> [the current contract](../docs/STATEFUL-PASR.md) and [file/evidence status](../CLAUDE.md).
> Earlier TLS lifetimes and performance figures are observations from that baseline, not universal guarantees.


**Goal of this chapter.** After this chapter you can explain the heart of Objective 1:

- the three tiers, what each adds, and why there are exactly three;
- how our code decides a topic's tier (the strongest rule wins; an unlisted topic gets CONTROL);
- what is inside our policy, how it is encoded, and the ten checks it must pass;
- how it is signed, and why the device, the utility **and** the broker each check that signature (your question after
  Chapter 1);
- how POLICY_INFO stops a downgrade;
- what all this costs, byte by byte.

**Reading time:** about 55 minutes. New words are in **bold** the first time and collected in the word list at the end.

**Where the facts come from:** the report's Chapter 3 (§3.3); the design document BalaMP-Master.md (§11, §12); the
results ([OBJECTIVE1-REPORT.md](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/results/OBJECTIVE1-REPORT.md>) §6–§8); and the code:
[pqgrid/policy/model.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/policy/model.py>),
[engine.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/policy/engine.py>),
[validator.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/policy/validator.py>),
[codec.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/policy/codec.py>),
[signed.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/policy/signed.py>) and
[pqgrid/mqtt/broker.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/mqtt/broker.py>).

---

## 9.1 The three tiers

| Tier | Our topics | Protection | Who can read it | Who can forge it | Extra bytes (64-byte content) |
|---|---|---|---|---|---|
| **TELEMETRY** | `grid/{class}/{id}/telemetry` | Hybrid TLS 1.3 on every hop | Broker, utility | Broker | **0** |
| **ALERT** | `grid/{class}/{id}/alert` | + end-to-end AEAD under the session's ALERT key, a message number, an end-to-end ACK, a flash outbox | **Only the utility** | **Only the device** | **+73 B** |
| **CONTROL** | `grid/{class}/{id}/control`, `grid/dr/{zone}/{group}/event` | + end-to-end AEAD (or a zone key) + an **ML-DSA-65 signature** by the utility's command key (except SETPOINTs, which ride under a signed GRANT, and zone keys) | Only the target device (or the zone's members) | **Nobody without the command key** | **+3,402 B** for a command |

(All byte figures [DOCKER], Chapter 2 §2.8.)

### Each tier adds exactly one protection, against one more attacker

| Tier | Needs protection from |
|---|---|
| TELEMETRY | the **network** (the utility runs the broker and bills from readings anyway) |
| ALERT | the network **and the broker** |
| CONTROL | the network, the broker, **and anyone without the utility's authority** (captured devices, anyone holding a session key) |

That is why there are three tiers, not two and not five (design document §11):

- **Fewer tiers** would over-protect readings or under-protect commands.
- **More tiers** would add rules and complexity without a new security property: there is no fourth attacker that a
  fourth tier would stop.

### Why not one level for everything?

| If everything were … | What goes wrong |
|---|---|
| CONTROL | A 3,309-byte signature on every reading: about **+318 KB a day** for a meter whose readings are 15 KB a day |
| TELEMETRY | The broker could read alarms and **forge commands** |

**An honest note** (design document §11): for meters, the bytes are dominated by reconnecting (97–98% when waking every
15 minutes, Chapter 2), not by the tiers. The tiers decide **what** is protected; the reconnect strategy decides how
many bytes a meter spends. Both matter, for different reasons.

---

## 9.2 How a topic gets its tier

Our policy has four rules (the same in the demo and the tests, [conftest.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/tests/conftest.py>)):

```
 grid/+/+/telemetry     →  TELEMETRY
 grid/+/+/alert         →  ALERT
 grid/+/+/control       →  CONTROL
 grid/dr/+/+/event      →  CONTROL
 default (no rule)      →  CONTROL
```

### The algorithm

From [engine.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/policy/engine.py>), `tier_for` (the report's Algorithm 3.1):

```
 tier(topic):
   if the topic is empty, contains + or #, or contains a NUL byte   → CONTROL
   H = the tiers of every rule whose filter matches the topic
   if H is empty                                                     → CONTROL      (no rule: maximum protection)
   otherwise                                                         → the strongest tier in H
                                                                        (TELEMETRY < ALERT < CONTROL)
```

In the code the tiers are numbers (TELEMETRY = 1, ALERT = 2, CONTROL = 3), so "the strongest" is simply `max()`.

### The two rules that make it fail-safe

1. **The strongest matching rule wins.** Adding a rule can never weaken a topic that another rule protects, and the
   order of the rules does not matter. A careless broad rule such as `grid/# → TELEMETRY` cannot weaken
   `grid/+/+/alert`.
2. **No match means CONTROL.** A topic nobody thought of gets the **strongest** protection. A mistake in the policy
   costs bytes, never exposure. This is design principle P4: fail closed, never fail weak.

### Worked examples (measured by the benchmark [DOCKER])

| Topic | Tier | Why |
|---|---|---|
| `grid/smart_meter/meter-0001/telemetry` | TELEMETRY | rule 1 matches |
| `grid/smart_meter/meter-0001/alert` | ALERT | rule 2 matches |
| `grid/der_ctrl/der-0001/control` | CONTROL | rule 3 matches |
| `grid/dr/f7/AES256GCM/event` | CONTROL | rule 4 matches (a broadcast) |
| `grid/smart_meter/meter-0001/debug` | **CONTROL** | no rule matches: the default |
| `grid/smart_meter/meter-0001/alert`, with an extra careless rule `grid/# → TELEMETRY` | **ALERT** | two rules match; the strongest wins |
| `grid/+/meter-0001/alert` | **CONTROL** | not a valid topic name (it contains a wildcard) |

---

## 9.3 Every receiver checks the tier itself

A tier is useless if the receiver simply trusts what arrives. So **each side looks up the tier in its own installed
policy** before it accepts or sends anything ([envelopes.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/e2e/envelopes.py>)):

| Check | Where | Stops | Test |
|---|---|---|---|
| The utility accepts on an ALERT topic **only** a valid ALERT envelope | `open_alert` | A broker that strips the protection and publishes plaintext on an ALERT topic | A6, and live S7a: "not an end-to-end envelope" |
| A device refuses to seal an ALERT for a topic its policy does not call ALERT | `seal_alert` | Tricking a device into sending a sealed alert on a topic the broker can read | A7: "topic is not ALERT tier under the installed policy" |
| The topic must belong to the session's own device and class | `_check_alert_topic`, `_check_control_topic` | Moving one device's envelope to another device's topic | — |
| A device opens CONTROL only on a CONTROL topic of its own | `open_control` | Commands arriving on the wrong topic | — |

So nobody can **change the tier** of a message in transit: the broker does not decide tiers, and neither side takes
the other's word for it.

---

## 9.4 What is inside our policy

A **policy** is a small document the utility writes and the offline signer signs. Its fields
([model.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/policy/model.py>), `Policy`), with our build's values:

| Field | Our value | What it is for |
|---|---|---|
| `policy_id` | `nitk-grid` | The policy's name |
| `version` | 1 in the live run, then 2 (scenario S8) | Must go up with every release (no rollback) |
| `activate_at` | a time | When the policy takes effect (Chapter 13) |
| `default_tier` | CONTROL | The tier for topics no rule matches; the validator demands CONTROL |
| `rules` | the four rules of §9.2 | Topic filter → tier |
| `classes` | `smart_meter`, `der_ctrl`, `c2_meter` | 21 settings for each kind of device (Chapter 2, §2.3) |
| `utility_kem_pk` | 1,216 B | The utility's hybrid public key: every device encapsulates to it in the handshake |
| `utility_cmd_pk` | 1,952 B | The utility's ML-DSA-65 key: every device checks commands with it |
| `ca_set` | one ECDSA P-256 CA certificate | The CA(s) devices trust for TLS (one or two during a CA change) |

So the policy is much more than a list of rules. It also says **which keys are the utility's** and **which CA is
trusted**. That is exactly why it must be signed (§9.7).

**POLICY_INFO**, the policy's identity, is made from two of these fields:

```
 POLICY_INFO = policy_id ‖ "|" ‖ version (4 bytes)
             = "nitk-grid" (9 B) ‖ "|" (1 B) ‖ 00 00 00 01 (4 B)          = 14 bytes
```

Two different versions can never share a POLICY_INFO (the validator requires the version to fit 4 bytes).

---

## 9.5 How the policy is encoded: one way only

The policy uses the same strict length-prefixed encoding as every message (Chapter 4, §4.10)
([codec.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/policy/codec.py>)):

```
 policy = enc[ "PQPOL2", policy_id, u64 version, u64 activate_at, u8 default_tier,
               rules, classes, utility_kem_pk, utility_cmd_pk, ca_set ]
 rules   = counted list of enc[pattern, u8 tier]            (in the order written)
 classes = counted list of class records                     (sorted by name)
 ca_set  = counted list of DER certificates
```

`"PQPOL2"` is a format tag: a decoder refuses anything that does not start with it.

**The encoding is canonical:** after decoding, the code encodes the result again and demands **exactly the same
bytes**; otherwise the policy is refused. So a signed policy has one and only one byte form. Why does that matter?
Because a signature covers bytes. If two different byte strings could decode to "the same" policy, an attacker could
look for a second byte string that a buggy decoder reads differently while the signature still covers the first. With
one byte form, "what was signed" and "what is used" are always the same thing. The design adds a matching rule: **the
exact signed bytes are verified and installed; nothing is ever re-encoded before verification** (design document §12).

---

## 9.6 The ten checks a policy must pass

A correctly signed policy can still be a bad policy (a typing mistake by the utility, or an old release). So before any
policy is installed, the code runs the **validator** ([validator.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/policy/validator.py>)). A
policy that fails any rule is never installed:

| # | Rule | Why |
|---|---|---|
| 1 | `default_tier` is CONTROL | The fail-safe default cannot be switched off |
| 2 | Every rule has a valid tier and a valid MQTT topic filter | No rule that could mean two things |
| 3 | Every class's `resume` is `NONE` (this build) | Session resumption is Objective 3, not part of this build |
| 4 | 0 < `ticket_lifetime_s` ≤ `max_chain_age_s` ≤ 7 days | A session can never live longer than 7 days (the ticket field is reserved for Objective 3) |
| 5 | `version` is **newer** than the installed one | **No rollback** to an older, genuine policy |
| 6 | A class that accepts SETPOINTs also accepts GRANTs, with a positive `max_setpoint_rate` | A SETPOINT is only ever allowed under a signed GRANT (Chapter 12) |
| 7 | `fota_chunk_size` + 677 B ≤ `max_packet` | A reserved field for Objective 2, checked now so every policy stays valid for the full system |
| 8 | `tls_max_record` and `aead` are known values | No unknown cipher or record size |
| 9 | `dup_window_s` ≥ 120 s and `pending_ttl_s` ≥ 60 s | The handshake's duplicate and half-open windows are never too short for slow links (Chapter 10) |
| 10 | `ca_set` holds one or two real CA certificates | Devices always have a valid TLS trust anchor |

Plus structural checks (all fail closed): the policy name matches `^[a-z0-9][a-z0-9-]{0,31}$`; the version fits 4
bytes; the two utility keys have exactly the right lengths (1,216 B and 1,952 B); there is at least one class; class
names are valid and unique; a BATCH class has a positive wake interval; `0 < backoff_base_s ≤ backoff_cap_s`.

**Rule 5 is the partner of the signature.** The signature stops **fake** policies; rule 5 stops **old genuine** ones.
An attacker who saved last year's signed policy cannot bring it back.

---

## 9.7 Signing the policy

### How

```
 signed = enc[ policy, σ ]
 σ = SLH-DSA-SHA2-128s( policy-signing private key,  "pqgrid-policy-v1" ‖ policy )
```

([signed.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/policy/signed.py>)). The **offline policy signer** (`PolicySigner`) holds the
private key and signs with OpenSSL 3.5's command-line tool, once per policy release, on a computer that never touches a
network. Every device, the utility and the broker's ACL compiler hold the matching **32-byte public key**, put in at
provisioning.

**Why the label `"pqgrid-policy-v1"`?** If the same key ever signed something else, a signature made for that other
thing could never be mistaken for a policy signature, because every policy signature covers this label first. This is
domain separation again (Chapter 4, §4.8), applied to signatures.

**Why SLH-DSA?** Rule P2 (Chapter 6): in this build the policy key can never be replaced, so it gets the most
conservative signature, whose security rests on SHA-256 alone. Its big signature (7,856 B) and slow signing (168 ms on a
laptop) do not matter for something signed a few times a year.

### Who checks it, and why each one must (your question after Chapter 1)

Your question was: "the messages are already encrypted, so why must the policy be signed, and why does the broker check
it too?" The answer is that **encryption protects each message; the signature protects the rulebook that decides the
protection and names the keys.** Three parties use the policy for three different jobs:

| Who checks | What it uses the policy for | What a forged policy could do to it |
|---|---|---|
| **The device** | Which tier each topic gets; its own class settings; the utility's **two public keys**; the trusted CA | Replace `utility_cmd_pk` → the attacker's commands verify. Replace `utility_kem_pk` → the device encapsulates to the attacker, who reads its alerts. Move `control` to TELEMETRY → commands travel unprotected. Add a CA → a fake broker passes TLS |
| **The utility** | Tiers; class settings; which policy is current (POLICY_INFO) | Accept weaker sessions or wrong class limits |
| **The broker's ACL compiler** | Generates the access list: which topics each device may use ([broker.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/mqtt/broker.py>), `compile_acl` verifies the signature first) | Grant a meter read access to other meters' commands, or write access to their topics |

Each party verifies the signature itself, because each is attacked separately: the device's policy travels to it and
sits in its flash; the utility's sits in its database; the ACL compiler reads a file. Wherever the policy is kept or
carried, the signature lets the receiver detect any change.

### Why signed, and not encrypted or MACed

- **It is not secret.** Every device must read it; there is nothing to hide.
- **One writer, many readers.** A signature is checked with a public key that cannot make signatures. A MAC would need
  the same secret key in every meter, and one stolen meter could then make valid policies for the whole fleet
  (Chapter 5, §5.5).

---

## 9.8 POLICY_INFO: how a downgrade is stopped

The signature and rule 5 protect the policy **file**. One more attack remains: a broker in the middle of a handshake
could try to make a device and the utility run **different** policies, for example by telling the utility that the
device runs the current policy while the device still runs an old, weaker one.

Our handshake closes this (Chapter 10 shows every step):

1. The device puts **its** POLICY_INFO inside CH, encrypted and authenticated under the early key `K_B`. The utility
   refuses a device whose POLICY_INFO is not the current one.
2. The utility puts **its** POLICY_INFO inside SH, encrypted under `K1`. The device refuses if it differs from its own.
3. Both messages are in the **transcript**, and the transcript hash is the salt of `K_master`, from which every session
   key comes (Chapter 4, §4.8).

So a session's keys depend on the policy's identity. If the two sides disagree about the policy, or anyone changes
POLICY_INFO on the way, there is no shared key and the handshake fails. Measured [DOCKER, `results/objective1.md`]:

| Attack | Result |
|---|---|
| A1: the broker changes POLICY_INFO in CH | `client hello failed authentication` |
| A2: the broker changes POLICY_INFO in SH | `server hello failed authentication` |
| A2b: the broker changes the utility's key confirmation | `utility key confirmation failed` |
| A4: a device still on an older, weaker policy | `POLICY_INFO mismatch: device must install the current policy` |
| An old genuine policy handed to a device or the utility | refused by rule 5 (rollback) |
| A forged policy | refused: `policy signature invalid` |

**The three safety rules from Chapter 1, precisely:**

| Rule | Stops | Mechanism |
|---|---|---|
| 1. It is signed | **Fake** policies | SLH-DSA signature, checked by device, utility and ACL compiler |
| 2. Strongest wins; default CONTROL | **Mistakes** in a genuine policy | `tier_for`; validator rule 1 |
| 3. No downgrade | **Old** policies, and policy mismatches in a session | Validator rule 5; POLICY_INFO in the handshake and the keys |

---

## 9.9 The policy's settings for each device class

The policy's `classes` field holds 21 settings per class; Chapter 2 (§2.3) explained the main ones. Two points belong
here:

- **They are fixed in the signed policy, never agreed on the wire.** If a device could say "I am small, give me the
  light settings", an attacker could say it on the device's behalf. So the device, the utility and the broker all read
  the settings from the same signed policy (design principle P9; design document §5).
- **They reach MQTT itself.** A device's CONNECT carries three of them (`max_packet`, `session_expiry_s`,
  `keepalive_s`), so the broker enforces the policy's packet limit for that device (Chapter 3).

---

## 9.10 Byte by byte: the signed policy

The live version-2 policy is **12,194 B** [DOCKER, scenario S8]. Chapter 2 (§2.3) gave the split; here is each part's
inside [ANALYTICAL, from the format in the code]:

| Part | Bytes | Inside it |
|---|---|---|
| SLH-DSA signature | 7,856 | The signature itself (its length field is counted in the last row) |
| `utility_cmd_pk` (ML-DSA-65) | 1,952 | The key itself (likewise for the next row) |
| `utility_kem_pk` (hybrid) | 1,216 | 1,184 B ML-KEM-768 + 32 B X25519 |
| Class records | 556 | `smart_meter` 176 + `der_ctrl` 180 + `c2_meter` 182, each with a 4-byte length (12), plus the list count (6) |
| CA set | 411 | One certificate of about 401 B, with its length and the list count |
| Rules | 123 | Four rules of 27, 23, 25 and 26 B, each with a 4-byte length (16), plus the list count (6) |
| Header and length fields | 80 | `PQPOL2` 6, `nitk-grid` 9, version 8, activate_at 8, default tier 1, ten 4-byte lengths 40, and the signed wrapper's two lengths 8 |
| **Total** | **12,194** | |

**Inside one class record** (`smart_meter`, 176 B): 21 fields, so **84 B of length fields** and 92 B of values
(`smart_meter` 11, `FULL` 4, `NONE` 4, `AES256GCM` 9, `PERSISTENT` 10, twelve 4-byte numbers 48, two 2-byte numbers 4,
two 1-byte flags 2). Almost half of each record is length fields: the price of one strict format everywhere.

**Inside one rule** (`grid/+/+/telemetry → TELEMETRY`, 27 B): length 4 + the filter 18 + length 4 + the tier 1.

The lesson stays the one from Chapter 2: **90% of the policy is one signature and two keys; the rules and settings are
under 800 bytes.**

---

## 9.11 Connection cost and per-message cost of the tier system

### Per message: what each tier costs [DOCKER]

| Message | End-to-end envelope | Added by the tier | MQTT PUBLISH | Device time (laptop) | Utility time (laptop) |
|---|---|---|---|---|---|
| TELEMETRY | none: 64 B as is | **0** | 108 B | — | — |
| ALERT | 137 B | **+73 B** | 178 B | seal 0.0057 ms | open 0.0098 ms |
| CONTROL: command | 3,466 B | **+3,402 B** | 3,504 B | open + verify + apply 0.1122 ms | sign + seal 0.5394 ms |
| CONTROL: GRANT | 3,477 B | — | 3,515 B | open + verify 0.1123 ms | sign + seal 0.4368 ms |
| CONTROL: SETPOINT | 97 B | — | 135 B | 0.0075 ms | 0.0070 ms |
| CONTROL: broadcast event | 3,484 B | +3,420 B | 3,525 B | — | — |

The overhead of each tier is **fixed**, whatever the content: the live run's 12-byte alert became 85 B (12 + 73), and
its 11-byte command became 3,413 B (11 + 3,402). Looking up a topic's tier is a few string comparisons: microseconds.

### Connection cost: what the policy adds to each session

| Item | Bytes | Where |
|---|---|---|
| POLICY_INFO in CH | 14 B + its 4-byte length | inside the 2,493-byte CH |
| POLICY_INFO in SH | 14 B + its 4-byte length | inside the 2,412-byte SH |
| The resume mode (`NONE`) in SH | 4 B + 4 | inside SH |
| **Total policy binding** | **about 44 B of 4,998 B (under 1%)** | [ANALYTICAL] |

Binding the policy into every session costs less than 1% of the handshake.

### Once per policy release

| Item | Cost |
|---|---|
| The signed policy | 12,194 B per device. **In this build it is handed over by hand**, so it costs no network bytes; over the network it is Objective 2's job |
| Verifying it | 0.164 ms on a laptop [DOCKER]; about 117 ms on a 64 MHz Cortex-M4 [ANALYTICAL from LIT] |
| Signing it | 167.5 ms, once, on the offline signer [DOCKER] |
| After activation | Every device makes a new full handshake: 4,998 B each (Chapter 13) |

---

## 9.12 Where this lives in the code

| What | Where |
|---|---|
| Tiers, the `Policy` and `ClassProfile` records, POLICY_INFO | [pqgrid/policy/model.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/policy/model.py>) |
| Topic matching and `tier_for` | [pqgrid/policy/engine.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/policy/engine.py>) |
| The ten validator rules | [pqgrid/policy/validator.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/policy/validator.py>) |
| The canonical binary format | [pqgrid/policy/codec.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/policy/codec.py>) |
| Signing (offline) and verifying | [pqgrid/policy/signed.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/policy/signed.py>) |
| Tier checks on every envelope | [pqgrid/e2e/envelopes.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/e2e/envelopes.py>) |
| POLICY_INFO in CH and SH | [pqgrid/e2e/handshake.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/e2e/handshake.py>) |
| The ACL compiler, which verifies the signed policy first | [pqgrid/mqtt/broker.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/mqtt/broker.py>), `compile_acl` |
| Tests of the signed policy (forged, tampered, re-used and unlabelled signatures; old and invalid policies) | [tests/security/test_signed_policy.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/tests/security/test_signed_policy.py>) |

---

## 9.13 New words in this chapter

| Word | Meaning |
|---|---|
| Tier | A level of protection: TELEMETRY, ALERT or CONTROL |
| Policy | The signed rulebook: rules, class settings, the utility's public keys, the trusted CA |
| Rule | A topic filter and the tier it gives |
| Strongest-wins | When several rules match, the strongest tier applies |
| Default tier | The tier for a topic no rule matches: always CONTROL |
| Fail-safe | A mistake leads to more protection, never less |
| POLICY_INFO | The policy's identity: name ‖ "\|" ‖ 4-byte version, 14 B for ours |
| Canonical encoding | Exactly one byte form for each policy |
| Format tag | `PQPOL2`: the first field, naming the format |
| Validator | The code that checks the ten rules before a policy is installed |
| Rollback | Bringing back an older version; refused by rule 5 |
| Offline policy signer | The never-networked computer that signs policies with SLH-DSA |
| Policy-signing key | The SLH-DSA key pair; its 32-byte public key is in every device, the utility and the ACL compiler |
| Label | `pqgrid-policy-v1`: signed before the policy, so the signature cannot be reused for anything else |
| Tier stripping | Publishing plaintext on a topic of a stronger tier; refused by the receiver |
| ACL compiler | The utility component that builds the broker's access list from the signed policy |

---

## 9.14 Check yourself

Try to answer each one out loud before you read the answers below.

1. Name the three tiers, what each adds, and which attacker each one adds protection against.
2. Why exactly three tiers? What would go wrong with only TELEMETRY, or with everything as CONTROL?
3. State the tier algorithm. Which tier does `grid/smart_meter/meter-0001/debug` get, and why?
4. Someone adds the rule `grid/# → TELEMETRY`. What happens to the alert topics?
5. The broker publishes a plaintext message on `grid/smart_meter/meter-0001/alert`. What happens?
6. List the fields of our policy. Why is it more than a list of rules?
7. What is POLICY_INFO for our live policy, and how many bytes is it?
8. Why must the encoding be canonical?
9. Name five of the ten validator rules. Which one stops an old genuine policy?
10. How is the policy signed, by whom, and why the label?
11. Why do the device, the utility and the broker's ACL compiler all check the signature?
12. Why is the policy signed rather than encrypted or MACed?
13. How does POLICY_INFO stop a downgrade? Which attacks test it, and what happened?
14. Where do the 12,194 bytes go? What is inside one class record?
15. What does policy binding cost per handshake, and what does a policy release cost?

### Answers

1. TELEMETRY: hybrid TLS on every hop (against the network). ALERT: plus end-to-end encryption, numbers and ACKs
   (against the broker). CONTROL: plus an ML-DSA-65 signature by the command key (against anyone without the utility's
   authority, such as captured devices or session-key holders).
2. Each tier adds exactly one protection against one more attacker; there is no fourth attacker for a fourth tier. Only
   TELEMETRY: the broker could read alarms and forge commands. Everything CONTROL: +318 KB a day of signatures on a
   meter's 15 KB of readings.
3. Invalid topic (empty, wildcard or NUL) → CONTROL; otherwise the strongest tier of all matching rules; no match →
   CONTROL. `…/debug` matches no rule, so it gets CONTROL.
4. Nothing weakens: the alert topics match both `grid/+/+/alert → ALERT` and `grid/#`, and the strongest (ALERT) wins.
5. The utility refuses it: on an ALERT topic it accepts only a valid ALERT envelope (attack A6; live S7a).
6. `policy_id`, `version`, `activate_at`, `default_tier`, `rules`, `classes`, `utility_kem_pk`, `utility_cmd_pk`,
   `ca_set`. It also names the utility's two public keys and the trusted CA, so it decides who devices trust.
7. `nitk-grid` ‖ `|` ‖ `00 00 00 01` (version 1): 9 + 1 + 4 = 14 bytes.
8. A signature covers bytes; with one byte form per policy, what was signed and what is used can never differ.
9. Any five of §9.6. Rule 5 (version newer than installed) stops an old genuine policy.
10. σ = SLH-DSA-SHA2-128s over `"pqgrid-policy-v1" ‖ policy`, by the offline signer, with OpenSSL 3.5. The label stops
    a signature made for anything else from being taken as a policy signature.
11. Each uses the policy for a different job and keeps or receives it separately: the device takes its tiers, settings,
    the utility's keys and the CA from it; the utility its tiers, settings and current version; the ACL compiler the
    access rights of every device. A forged policy could swap keys, weaken tiers or grant rights, at any of them.
12. It is not secret, and it has one writer and many readers. A MAC would need the same key in every meter, so one
    stolen meter could forge policies for all.
13. POLICY_INFO travels authenticated inside CH and SH, both sides check it, and it is in the transcript that salts
    `K_master`, so any disagreement or change means no shared key. A1 and A2 (changed in CH or SH): authentication
    failed; A2b: key confirmation failed; A4 (old policy): POLICY_INFO mismatch.
14. Signature 7,856, command key 1,952, handshake key 1,216, classes 556, CA 411, rules 123, header and lengths 80. A
    176-byte class record is 84 B of length fields (21 × 4) and 92 B of values.
15. About 44 B of the 4,998-byte handshake (under 1%). A release costs 12,194 B per device (handed over by hand in this
    build), a 117 ms verification on a meter chip, and a new full handshake (4,998 B) for every device.

---

**Next: [Chapter 10, the end-to-end handshake](Chapter-10-End-to-End-Handshake.md).** CH, SH, DF and FIN step by step
and byte by byte: the three hybrid KEMs, the key schedule, every check, and how it survives MQTT's duplicates, delays
and restarts.
