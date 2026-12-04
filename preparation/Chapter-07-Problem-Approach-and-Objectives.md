# Chapter 7: The Problem, Our Approach, and the Objectives

> **Scope checked 2026-12-03.** Objective 1 explanations and measured results below describe the standalone
> baseline. For the full project's implemented stateful Objective 3 recovery, use
> [the current contract](../docs/STATEFUL-PASR.md) and [file/evidence status](../CLAUDE.md).
> Earlier TLS lifetimes and performance figures are observations from that baseline, not universal guarantees.


**Goal of this chapter.** After this chapter you can:

- state the problem our project solves, in our own words;
- say what is missing in the usual way MQTT is secured today (the **gap**), and how our design fills each part;
- explain our approach on one page;
- say where each building block of our design comes from, and how **our implementation** uses it;
- state the problem statement and the three objectives;
- explain why Objective 1 has to come first;
- answer "what is new in your project?" in 30 seconds.

**Reading time:** about 30 minutes. New words are in **bold** the first time and collected in the word list at the end.

**Where the facts come from:** the report's Chapter 1 (motivation), Chapter 2 (problem statement, objectives) and
Chapter 3 (our design), and the design document BalaMP-Master.md.

---

## 7.1 The problem, in our project's words

Our setting (Chapters 2 and 3): smart meters and DER controllers talk to the utility's control centre through an MQTT
broker. The usual protection is TLS from each device to the broker. That leaves three problems:

| # | Problem | Why it matters for a grid |
|---|---|---|
| 1 | **The broker sees everything.** TLS ends at the broker, so the broker reads every message and could change, drop or replay it | A hacked broker could read tamper alarms, change `CURTAIL 50%` to `0%`, or replay yesterday's command |
| 2 | **Quantum computers will break today's public-key cryptography**, and traffic recorded today can be decrypted later | Meters stay on the wall for 15–20 years: long enough for both threats to arrive while they are still in service |
| 3 | **Post-quantum cryptography is heavy.** Keys are 37×, signatures 52× bigger | Devices are small and links are slow; protecting every message the strongest way would waste radio time, battery and processing |

---

## 7.2 The gap: what usual MQTT security does not give

The report's literature review ends with a list of what is missing (§2.2, "Outcome of Literature Review"). In plain
words, and with our answer to each:

| # | What is missing | Our answer | Chapter |
|---|---|---|---|
| 1 | Post-quantum protection for MQTT stops at the broker; the broker still sees every message | An **end-to-end session** between each device and the utility, through the broker | 10 |
| 2 | Protection that does hide messages from the broker uses classical cryptography, so recorded traffic can be decrypted later | That end-to-end session is **hybrid post-quantum** (X25519 + ML-KEM-768) | 6, 10 |
| 3 | Every message gets the same protection level, chosen once for the whole system; nothing stops it being quietly weakened | **Three tiers chosen per topic by a signed policy**; strongest rule wins; unlisted topics get CONTROL; the policy's identity is in the session keys | 9 |
| 4 | A command is only as safe as the session key; signing every message is too costly at high set-point rates | **ML-DSA-65 signatures on commands**; one signed **GRANT** for many cheap **SETPOINTs** | 12 |
| 5 | Few systems are attacked over a real broker, or checked to see that their tests would catch a broken security check | **Live attacks over a real broker**; **mutation testing** | 14, 15 |

One more line from the same review is not a gap but a lesson our design **uses**: authenticating with key
encapsulation instead of signatures is markedly cheaper, so our handshake has no signatures (§7.4).

---

## 7.3 Our approach on one page

| Problem | Our answer |
|---|---|
| The broker sees everything | An **end-to-end session** between each device and the utility. ALERT and CONTROL messages are sealed with its keys; the broker relays ciphertext it can neither read nor forge |
| Quantum computers | **Hybrid** key exchange (X25519 + ML-KEM-768) on every TLS hop **and** in the end-to-end handshake; **ML-DSA-65** signatures on commands; **SLH-DSA** on the policy; TLS certificates stay ECDSA because they are checked live only |
| Post-quantum is heavy | **Three tiers**, chosen per topic by a **signed policy**: TELEMETRY +0 B, ALERT +73 B, CONTROL +3,402 B. Frequent set-points: one signed GRANT, then 97-byte SETPOINTs |

Two properties hold it together:

- **The choice of protection cannot be weakened quietly.** The policy is signed with SLH-DSA; the strongest matching rule
  wins; a topic nobody listed gets CONTROL; and the policy's identity (POLICY_INFO) is mixed into the session keys, so
  a device shown a different policy cannot finish its handshake (Chapter 9).
- **The handshake needs no signatures.** Each side proves who it is by opening a secret that only its own private key
  can open: three hybrid key encapsulations (Chapter 10).

And we checked it on a real broker: 11 of 11 live scenario checks pass, every attack is refused, 493 automated tests
pass, and the tests catch 172 of 173 deliberately injected bugs (Chapter 15).

---

## 7.4 What our design is built from

Our design is new as a whole, but it is built from standard, published parts. Each part below is **used in our
implementation**, so it is part of our project:

| Building block | Where it comes from | How our implementation uses it |
|---|---|---|
| ML-KEM-768 | NIST FIPS 203 (2024) | The post-quantum half of every key exchange, TLS and end to end |
| ML-DSA-65 | NIST FIPS 204 (2024) | Signs commands, GRANTs and demand-response events |
| SLH-DSA-SHA2-128s | NIST FIPS 205 (2024) | Signs the policy |
| X25519MLKEM768 | IETF draft for hybrid TLS 1.3; built into OpenSSL 3.5 | The key exchange on every TLS hop |
| X-Wing | IETF draft hybrid KEM | Combines ML-KEM-768 and X25519 in our end-to-end handshake |
| TLS 1.3 | RFC 8446 | Every hop, TLS 1.3 only, hybrid only |
| HKDF, HMAC-SHA-256 | RFC 5869, RFC 2104 | Our key schedule and key confirmations |
| AES-256-GCM, ChaCha20-Poly1305 | NIST, RFC 8439 | Seal every ALERT and CONTROL message |
| MQTT 5 | OASIS standard (2019) | Sessions, QoS 1, Maximum Packet Size, topics |
| **KEM-based authentication** | **Our base paper**: Kim & Seo, ASIA CCS 2025 (KEM-MQTT) | **The shape of our end-to-end handshake** |

### Our handshake and the base paper

Our base paper showed that both sides of an MQTT handshake can prove who they are with three key encapsulations and no
signatures. **Our implementation uses exactly that shape**, and even keeps its names for the two early keys (`K_B` and
`K1`, Chapter 10):

| KEM in our handshake | Only … can open it | What it gives our session |
|---|---|---|
| To the utility's static key (`ct_U`) | the utility | proves the **utility** |
| To the device's static key (`ct_D`) | the device | proves the **device** |
| To a throw-away key (`ct_e`) | this session | **forward secrecy** |

What our implementation adds, so that it works for our grid:

| Our addition | Why |
|---|---|
| It runs between the **device and the utility**, through the broker | So the broker cannot read or forge alerts and commands (problem 1) |
| Every KEM is **hybrid** (ML-KEM-768 + X25519) | Safe if either algorithm falls (problem 2) |
| **POLICY_INFO** travels inside it and is mixed into every key | Stops policy downgrades (Chapter 9) |
| It runs **on top of** hybrid TLS 1.3 on every hop | Topic names and TELEMETRY are protected from outsiders too |
| The device's public key is never sent: the utility keeps it in its **registry** | Fewer bytes; the registry is also where devices are revoked |
| It survives **MQTT behaviour**: identical replies to duplicates, one half-open handshake per device, refusal of stale replies, alerts carried inside its last message, recovery after a utility restart | MQTT QoS 1 makes duplicates and delays normal (Chapter 3) |

It costs **4,998 bytes** in all [DOCKER]; Chapter 10 goes through it byte by byte.

---

## 7.5 The problem statement

From the report (§2.3), word for word:

> To design, implement and evaluate a post-quantum secure communication framework for MQTT-based smart grids in which
> the protection of every message (hybrid post-quantum transport security, end-to-end encryption against the broker,
> and post-quantum command authentication) is chosen per topic by a signed, downgrade-resistant policy, at a cost that
> constrained devices can afford.

Each phrase is a part of our implementation:

| Phrase | Our mechanism | Chapter |
|---|---|---|
| "hybrid post-quantum transport security" | X25519MLKEM768 TLS 1.3 on every hop, hybrid only | 5 |
| "end-to-end encryption against the broker" | The end-to-end session; ALERT and CONTROL envelopes | 10, 11 |
| "post-quantum command authentication" | ML-DSA-65 under the utility's command key | 12 |
| "chosen per topic by a signed, downgrade-resistant policy" | The SLH-DSA-signed policy, its tier rules, POLICY_INFO in the keys | 9 |
| "at a cost that constrained devices can afford" | Tiers; GRANT + SETPOINT; class profiles sized to each device | 2, 9, 12 |
| "design, implement and evaluate" | The `pqgrid` code, the Docker testbed, live attacks, mutation testing | 14, 15 |

---

## 7.6 The three objectives

From the report (§2.4):

| Objective | In one line | When |
|---|---|---|
| **1. PCHC-MQTT**, Per-topic Cryptographic Hierarchy Control | Everything in §7.3: tiers from a signed policy, hybrid TLS, the end-to-end session with the policy bound in, signed commands, GRANT + SETPOINT | **Completed** this semester |
| **2. PQC-FOTA**, Post-Quantum Firmware and policy Over-The-Air | Deliver firmware **and the policy itself** to the whole fleet over MQTT: SLH-DSA-signed manifests from an offline station, chunks checked with a Merkle tree, A/B firmware slots, anti-rollback counters, two signing keys with revocation | Next semester |
| **3. PASR-MQTT**, Policy-Aware Session Resumption | After an outage, reconnect without repeating the full post-quantum handshake, only as far as the policy allows: per-device stateful handles, PSK_KEM recovery, bounded rotation and independent full-authentication fallback | Implemented prototype; formal and hardware validation pending |

Chapter 15 previews Objectives 2 and 3.

---

## 7.7 Why Objective 1 comes first

Objective 1 is the **ground floor**; the other two are built on top of it.

```
              ┌───────────────────────────┐   ┌───────────────────────────────┐
              │ Objective 2: PQC-FOTA     │   │ Objective 3: PASR-MQTT        │
              │ delivers new POLICIES     │   │ resumes the END-TO-END        │
              │ (and firmware) over the   │   │ SESSION, only as far as the   │
              │ network                   │   │ POLICY allows                 │
              └─────────────┬─────────────┘   └───────────────┬───────────────┘
                            │ needs: what a policy is,        │ needs: a session to resume,
                            │ how it is signed and checked,   │ and a policy field that says
                            │ what devices do with it         │ who may resume and how
              ┌─────────────┴─────────────────────────────────┴───────────────┐
              │ Objective 1: PCHC-MQTT                                         │
              │ the signed policy · the tiers · the end-to-end session         │
              └────────────────────────────────────────────────────────────────┘
```

- Objective 2 delivers **policies**. First you must define what a policy is, how it is signed and checked, and what a
  device does with it. That is Objective 1.
- Objective 3 resumes **sessions**. First you need an end-to-end session, and a policy field saying which classes may
  resume. That is Objective 1 too: our policy already has a `resume` field in every class, set to `NONE` in this build
  (Chapter 9).
- Objective 1 is useful **on its own**: every message already gets the right protection. Objectives 2 and 3 make the
  system easier to run and cheaper to reconnect.

In this build the two things Objectives 2 and 3 will improve are done the simple way: a new policy is **handed over**
to the utility and each device (Chapter 13), and a new end-to-end session is always a **full handshake** (Chapter 10).

---

## 7.8 Costs: why our choices, shown on our own system

The clearest way to justify a design choice is to keep **our** system and change one choice at a time
[ANALYTICAL unless marked].

### The end-to-end handshake (connection cost)

| Our handshake built with … | Bytes | Why we did not, or did |
|---|---|---|
| **Hybrid ML-KEM-768 + X25519 (ours)** | **4,998 B** [DOCKER] | Category 3 strength plus a classical safety net, for 15–20-year devices |
| ML-KEM-512 alone | about 3.5 KB | Smallest safety margin (category 1) and no classical safety net, to save 1.5 KB once per session |
| X25519 alone | about 550 B | Not post-quantum: recorded traffic falls to a future quantum computer |

### Protecting a meter reading (per-message cost)

| If our meter's 64-byte readings were … | Extra bytes per reading | Extra per day (96 readings) |
|---|---|---|
| **TELEMETRY tier (ours)** | **0** | **0** |
| Signed with a small signature (Falcon-512, 666 B) | about 666 B | about 64 KB |
| Sent as CONTROL, signed with ML-DSA-65 | 3,309 B | about **318 KB** (design document §11) |

A meter's readings are about 15 KB a day. Signing each one would add 4 to 21 times that, for a property readings do not
need. **That is the cost argument for our tiers**: our project pays signatures only on commands (+3,402 B each), and
replaces per-set-point signatures with GRANT + SETPOINT (97 B each).

---

## 7.9 Answering "what is new in your project?" in the viva

A 30-second answer:

> "Usually MQTT is protected only up to the broker, so the broker reads everything, and every message gets the same
> protection. Our project does three things together: a hybrid post-quantum end-to-end session from each device to the
> utility, through the broker; protection chosen per topic by a signed policy that cannot be downgraded, because the
> policy's identity is inside the session keys; and post-quantum signed commands, with GRANTs for frequent set-points.
> Our handshake uses KEM-based authentication, so it needs no signatures. We tested it over a real broker: every
> scenario works and every attack is refused."

Three rules:

1. **Talk about our project first and mostly.** If asked about the other works in the report's Chapter 2, one sentence
   is enough: they protect only up to the broker, or use classical cryptography, or give every message one fixed
   level.
2. **Say where our handshake's idea comes from** (our base paper's KEM-based authentication), and that our
   implementation lifted it to device ↔ utility, made it hybrid and bound the policy into it.
3. **Never claim more than we did**: no formal proof and no hardware measurements yet; both are future work.

---

## 7.10 New words in this chapter

| Word | Meaning |
|---|---|
| Gap | What the usual approach does not give, and our project does |
| Base paper | The paper our design builds on most directly; ours gave the KEM-based authentication of our handshake |
| KEM-based authentication | Proving who you are by opening a secret locked to your public key, instead of signing |
| Problem statement | One sentence saying exactly what the project does |
| PCHC-MQTT / PQC-FOTA / PASR-MQTT | Objectives 1 / 2 / 3 |
| Formal proof | A mathematical check of a protocol by a tool such as ProVerif or Tamarin (our future work) |

---

## 7.11 Check yourself

Try to answer each one out loud before you read the answers below.

1. State the three problems our project solves, and why each matters for a grid.
2. Name the five parts of the gap and our answer to each.
3. Explain our approach on one page, from memory.
4. Which building blocks of our design come from standards, and which idea comes from our base paper?
5. What does each of the three KEMs in our handshake give us?
6. What did our implementation add to the base paper's handshake shape, and why?
7. Say the problem statement and match each phrase to our mechanism.
8. Why must Objective 1 come before Objectives 2 and 3? What does this build do instead of them?
9. What would our handshake cost with ML-KEM-512 alone, or with X25519 alone? Why neither?
10. What would signing every meter reading cost a day? What does our project add instead?
11. Give the 30-second answer to "what is new in your project?"

### Answers

1. The broker sees everything (a hacked broker could read alarms and change commands); quantum computers will break
   today's public-key cryptography, and meters live 15–20 years; post-quantum cryptography is heavy for small devices
   on slow links.
2. Protection stops at the broker → end-to-end session. Broker-hiding protection is classical → that session is
   hybrid. One fixed level, no downgrade protection → signed per-topic tiers with POLICY_INFO in the keys. Commands
   rest on the session key → ML-DSA-65 signatures, GRANT + SETPOINT. Little real testing → live attacks over a real
   broker and mutation testing.
3. See §7.3.
4. From standards: ML-KEM, ML-DSA, SLH-DSA (NIST), hybrid TLS and X-Wing (IETF), TLS 1.3, HKDF and HMAC, the AEADs,
   MQTT 5. From our base paper: KEM-based authentication, which is the shape of our handshake.
5. The KEM to the utility's key proves the utility; the KEM to the device's key proves the device; the KEM to a
   throw-away key gives forward secrecy.
6. It runs device ↔ utility (against the broker), every KEM is hybrid (against quantum), POLICY_INFO is inside and in
   every key (against downgrade), it runs on top of hybrid TLS, the device's key comes from the registry, and it
   copes with MQTT duplicates, delays and utility restarts.
7. See the table in §7.5.
8. Objective 2 delivers policies and Objective 3 resumes sessions; both need Objective 1's policy and session first.
   This build hands a new policy over by hand, and every new end-to-end session is a full handshake.
9. About 3.5 KB with ML-KEM-512 alone, about 550 B with X25519 alone. ML-KEM-512 has the smallest margin and no
   classical safety net; X25519 alone is not post-quantum. Our 4,998 B buys both margins for 15–20-year devices.
10. About 318 KB a day with ML-DSA-65 (64 KB with Falcon-512), for 15 KB of readings. We add 0 bytes to readings and
    pay signatures only on commands.
11. See §7.9.

---

**Next: [Chapter 8, the architecture and the threat model](Chapter-08-Architecture-and-Threat-Model.md).** Who the
parties are, what each one is trusted with, every attacker we defend against (and the ones we do not), and how the
layers of our approach map onto them.
