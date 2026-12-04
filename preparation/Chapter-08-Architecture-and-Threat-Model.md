# Chapter 8: The Architecture and the Threat Model

> **Scope checked 2026-12-03.** Objective 1 explanations and measured results below describe the standalone
> baseline. For the full project's implemented stateful Objective 3 recovery, use
> [the current contract](../docs/STATEFUL-PASR.md) and [file/evidence status](../CLAUDE.md).
> Earlier TLS lifetimes and performance figures are observations from that baseline, not universal guarantees.


**Goal of this chapter.** After this chapter you can:

- draw the architecture of Objective 1 and name every party and every key it holds;
- say exactly whom the system trusts, and for what;
- describe each attacker we defend against (including the network attacker on the physical path you asked about
  after Chapter 1), what each one can do, and what stops it;
- list what is deliberately **out of scope**, and why;
- follow one message through all the layers and say who can see which byte;
- give the connection cost and per-message cost layer by layer.

This is the chapter to know best for the viva: almost every "why" question is answered by "because of this attacker".

**Reading time:** about 50 minutes. New words are in **bold** the first time and collected in the word list at the end.

**Where the facts come from:** the report's Chapter 3 (§3.1 threat model, §3.2 architecture); the design document
BalaMP-Master.md: §2 (threat model, goals, constraints, non-goals), §3 (principles), §4 (architecture, key
management), §23 (security analysis); and the Objective 1 code.

---

## 8.1 The parties

| Party | What it is | Trusted? |
|---|---|---|
| **Field device** | A smart meter or DER controller (emulated in our testbed: `meter-0001`, `der-0001`) | Only for itself. A captured device must not harm any other device |
| **MQTT broker** | Mosquitto: routes every message | **Only for availability and honest routing.** Not for reading or changing alerts and commands |
| **Utility control centre** | Runs the end-to-end endpoint, the command service, the device registry, the ACL compiler and the zone manager | **Yes** |
| **Offline policy signer** | A computer that never touches a network; signs the policy | **Yes** |
| **Private certificate authority (CA)** | Issues the ECDSA certificates for the TLS hops; its key is kept offline | **Yes** |
| Manufacturing and provisioning | Puts each device's keys, certificate and first policy into it at the factory | **Yes** |

"Trusted" has a precise meaning here: **if this party is compromised, the system's promises may fail, and we accept
that.** A design that trusts nothing is impossible; a good design trusts as little as possible, and says so openly.

### The utility's parts

The utility is not one box. Its parts have separate jobs and, in production, separate keys (design document §4.4):

| Part | Job | Key it holds |
|---|---|---|
| End-to-end endpoint | Runs the utility side of the handshake; opens alerts; sends ACKs | The utility's static **E2E key** (X25519 + ML-KEM-768) |
| **Command service** | Numbers, signs and queues commands and GRANTs | The **command key** (ML-DSA-65), held **apart** from the E2E key |
| Registry | device ID → policy class, device public key, active or revoked | — |
| ACL compiler | Builds the broker's access list from the signed policy and the registry | — (it verifies the policy signature) |
| Zone manager | Holds the zone keys for demand-response broadcasts | Zone keys |

**Separation of duties.** If one process held both the E2E key and the command key, one break-in would let an attacker
both read sessions and forge commands; the command signature would add nothing. So the design requires the command key
to live apart, ideally in a hardware security module (**HSM**). **Honest note:** our prototype keeps both keys in one
process (in its keyring in the utility database). The separation is a production requirement, stated in the design
document, not something our build implements.

---

## 8.2 The architecture

```
                         Offline policy signer (never networked)
                     signs the policy with SLH-DSA-SHA2-128s; the signed
                     policy is handed over by hand in this build (Chapter 13)
              ┌──────────────────────────────┼──────────────────────────────┐
              ▼                              ▼                              ▼
 ┌──────────────────────┐            ┌───────────────┐            ┌──────────────────────────┐
 │ Field device         │  hybrid    │ MQTT broker   │  hybrid    │ Utility control centre   │
 │ (meter, DER          │  TLS 1.3   │ (Mosquitto)   │  TLS 1.3   │ E2E endpoint · command   │
 │  controller, gateway)│◄══════════►│ TLS 1.3 only  │◄══════════►│ service · registry · ACL │
 │                      │ X25519-    │ hybrid only   │ X25519-    │ compiler · zone manager  │
 │                      │ MLKEM768   │ ACL from the  │ MLKEM768   │                          │
 │                      │            │ signed policy │            │                          │
 └──────────┬───────────┘            └───────────────┘            └─────────────┬────────────┘
            │                                                                   │
            └═══════════ end-to-end session (ALERT and CONTROL) ════════════════┘
                   the broker relays this ciphertext but can neither read nor forge it

 Private CA (ECDSA P-256): issues the broker's and the devices' certificates; its certificate is in the signed policy.
```

### The four layers

| Layer | What it protects | Against whom | Between |
|---|---|---|---|
| **Application tiers** | The content of alerts and commands; who may create a command | The broker; captured devices | Device ↔ utility |
| **End-to-end session** | The keys for ALERT and CONTROL, with the policy bound in | The broker; the network; a quantum recorder | Device ↔ utility |
| **MQTT 5** | Routing, sessions, QoS | Nobody: **it is not a security layer** | Client ↔ broker |
| **Hybrid TLS 1.3** | Everything on each hop, including TELEMETRY and topic names | The network; a quantum recorder | Device ↔ broker, utility ↔ broker |

Read it from the bottom: TLS protects **everything** from **outsiders**. The end-to-end session protects **the
important messages** from **the broker**. The signature on commands protects **authority** from **everyone who is not
the utility's command key**.

---

## 8.3 The attackers we defend against

The report's Table 3.1, with what each attacker can actually do, and what stops it:

| Attacker | Can do | In scope? | What stops it |
|---|---|---|---|
| **Network attacker** | Watch, inject, replay, delay and drop traffic on any link, and **record** it for a future quantum computer | Yes | Hybrid TLS on every hop (Chapter 5) |
| **Curious or compromised broker** | Everything above, plus read what its TLS ends, serve stale messages, reorder, try to change relayed messages | Yes, for secrecy and integrity (not for availability) | The end-to-end session; signatures; the signed policy |
| **Captured device** | Full access to its own keys and flash; tries to act beyond its rights (other devices' topics, forged commands) | Yes: damage must stay with that one device | Per-device keys and certificates; the ACL; command signatures |
| **Future quantum computer** | Breaks X25519, ECDSA and RSA, on recorded data or live | Yes | Hybrid key exchange everywhere; post-quantum signatures |
| Denial of service | Flooding, radio jamming, a broker dropping messages | **No**: it can be detected, not prevented | — |

### The network attacker on the physical path

This answers the second half of your question after Chapter 1. Chapter 2 showed that one TLS "hop" from a meter to the
broker crosses many machines:

```
 meter's modem ──radio──► cell tower ──► operator's network ──► internet routers ──► broker
               └──────── any of these can be the network attacker ───────────────┘
```

The attacker might be someone with a radio receiver near the house, a dishonest employee at the mobile operator, or
anyone who controls a router on the internet path. What they can and cannot do:

| They try to … | Result | Evidence |
|---|---|---|
| Read the traffic | They see only TLS records: encrypted bytes. Not the topic, not the content, not even the device's certificate (TLS 1.3 encrypts it) | — |
| Record it now and decrypt later with a quantum computer | Fails: the key exchange is hybrid X25519MLKEM768; breaking X25519 alone is not enough | [DOCKER N3]: our broker accepts only hybrid groups |
| Change a byte | The TLS record's tag fails; the record is refused and the connection drops | One flipped bit: not delivered, connection dropped [DOCKER N2, full project] |
| Replay recorded bytes on a new connection | Nothing is delivered: a new connection has new keys | 16,043 captured bytes replayed: 0 delivered [DOCKER N1, full project] |
| Pretend to be the broker | Fails the certificate check against the pinned CA and the broker's name | — |
| Force classical-only TLS | The broker refuses: `handshake failure` | [DOCKER N3] |
| See who talks, when, and how much | **Possible**: sizes and timing are visible | Out of scope (traffic analysis, §8.5) |
| Block or delay traffic | **Possible** | Out of scope (denial of service) |

### The broker: the attacker inside

The broker is the reason Objective 1 exists. Because it ends TLS, it sees every PUBLISH in full. The design document
lists what a compromised broker can and cannot do (§23.8):

| A compromised broker **can** | A compromised broker **cannot** |
|---|---|
| Read TELEMETRY (by design: the utility runs it) | Read ALERT or CONTROL content |
| Drop, delay or reorder messages (denial of service) | Forge or change an alert or command (AEAD tags; signatures) |
| Replay messages | Get a replay accepted (sequence numbers, command numbers) |
| Try to show a device an older or different policy | Make the device use it (POLICY_INFO bound into the keys; versions) |
| Strip a message's protection (send plaintext on an ALERT topic) | Get it accepted (receivers check the tier from their **own** policy) |
| Pretend to be a device at the TLS hop (it holds no device keys, but it controls routing) | Create an end-to-end session or a signature in the device's name |

### The captured device

A meter on a wall can be opened, and its flash read. The design accepts that one device can be fully captured, and
makes sure the damage stops there (design document §23.9):

- It holds **only its own** keys: its E2E key pair, its TLS key and certificate. It never holds a key that lets it act
  for another device or for the utility.
- The ACL lets it use **only its own topics** (Chapter 3).
- It cannot replay other devices' envelopes: every envelope is bound to its owner's topic and session.
- It cannot forge commands or demand-response events: those need the utility's command key.
- **What it can do:** act as itself, and read its own zone's demand-response events until the zone key is rotated.
  The response is to revoke it in the registry (Chapter 13).

### The quantum computer

Chapter 6. In short: every key exchange is hybrid (P1), every long-lived authority is post-quantum signed (commands,
the policy), and the classical TLS certificates are acceptable because they are checked live only (P3).

---

## 8.4 What the system trusts

From the report (§3.1) and the design document (§2.1):

- the **utility control centre** (with the command key kept apart from the E2E key in production);
- the **offline policy signer**;
- **manufacturing and provisioning** (devices start with correct keys and a correct first policy);
- the **private CA**.

A compromised **utility head-end** is out of scope, but even then the design limits harm a little: a GRANT's signed
bounds are checked by the device itself, so set-points outside them are refused (Chapter 12).

---

## 8.5 What is deliberately out of scope

Saying clearly what you do **not** defend against is part of a good design (design document §2.4):

| Out of scope | Why |
|---|---|
| **Denial of service** (flooding, jamming, a broker dropping messages) | No protocol can force a hostile network to deliver. It can be noticed (missing ACKs, timeouts), not prevented |
| **Traffic analysis** (who talks to whom, when, how much) | Hiding sizes and timing would need padding and dummy traffic on battery devices: very costly |
| A **compromised utility head-end** | It is the authority; GRANT bounds limit some damage |
| **Side-channel attacks** on devices (power, timing, radio leaks) | Needs hardware work; per-device keys limit the damage from any one device |
| **A formal proof** | Future work (ProVerif or Tamarin). The project never claims "formally verified" |
| The **meter ↔ gateway link** of C0/C1 meters | It uses DLMS/COSEM's own classical security (Chapter 2, §2.4) |
| Wire compatibility with other KEM-MQTT implementations | Not a goal |
| Production PKI and HSM operation | Requirements are stated; operating them is not part of the project |

---

## 8.6 The security goals of Objective 1

From the design document §2.2, the goals that Objective 1 covers (the others belong to Objectives 2 and 3):

| # | Goal | How Objective 1 meets it | Chapter |
|---|---|---|---|
| G1 | All traffic secret from the network, including against record-now-decrypt-later | Hybrid TLS 1.3, hybrid-only, TLS 1.3-only | 5 |
| G2 | Alerts and commands secret and unchanged against the broker | End-to-end hybrid KEM-MQTT session | 10, 11 |
| G3 | Commands genuine against the broker and captured devices | ML-DSA-65 on commands and GRANTs; SETPOINTs only within a signed GRANT | 12 |
| G4 | No silent downgrade of the policy or a tier | Signed, versioned policy; POLICY_INFO bound into the keys; strongest rule wins with CONTROL as default; receivers check the tier from their own policy | 9 |
| G5 | Replay protection for messages, handshakes and commands | Two-phase sequence checks; fresh nonces; key confirmation; command numbers | 4, 10, 12 |
| G7 | Least privilege for captured devices | Per-device certificates, ACL and keys; only the utility signs | 3, 8 |
| G8 | Forward secrecy | An ephemeral hybrid KEM in every full handshake; sessions capped at 7 days | 10 |
| G10 | Correct behaviour despite duplicates, loss, crashes, restarts and clock faults | Idempotent handlers; alerts carried in DF; outbox and ACKs; intent log; crash-safe storage; clock from the utility | 10–13 |
| G11 | Feasible on the target device classes | Class profiles in the signed policy; a constrained profile; messages sized to packet limits | 2, 9 |

---

## 8.7 The design principles

The twelve rules the whole design follows (design document §3). You have met most of them already:

| # | Principle | In one line |
|---|---|---|
| P1 | Record-now rule | Key exchange for recordable traffic is post-quantum and hybrid **today** |
| P2 | Replaceability rule | A key that can never be replaced gets the most conservative scheme (SLH-DSA); a rotatable key gets ML-DSA-65 |
| P3 | Live-only authentication may be classical | TLS certificates are checked only at connection time, so ECDSA is acceptable for now |
| P4 | Fail closed, never fail weak | Every failed check leads to refusal or a full handshake, never a weaker session. Unknown topics get CONTROL |
| P5 | The broker is not trusted with alerts or commands | End-to-end protection between device and utility |
| P6 | Nothing depends on the device clock to connect | Time comes from the authenticated handshake; devices skip certificate dates |
| P7 | Idempotent under MQTT reality | Duplicates, loss, reordering, crashes and restarts are normal; every handler copes |
| P8 | Persist, then respond | Anything that makes a promise (a command number, an applied command) is saved before the promise is sent |
| P9 | Fit the device, not the laptop | Every message and buffer fits the smallest class that must receive it |
| P10 | Round trips and wake-ups before cycles | On cellular links, remove round trips and reconnects first |
| P11 | Evidence before claims | No number without a label; no claim without a test; laptop numbers are never meter numbers |
| P12 | Frozen decisions | A decision changes only through a new written decision record, with evidence |

---

## 8.8 The keys of Objective 1, and what happens if each is stolen

From the design document §4.7 and §23.7, for the keys that exist in this build:

| Key | Algorithm | Private part held by | Public part known to | If stolen | Containment |
|---|---|---|---|---|---|
| Device E2E static key | X25519 + ML-KEM-768 (private part stored as 96 B) | The device | The utility's registry | Impersonate **that** device end to end | Revoke in the registry |
| Device TLS key + certificate | ECDSA P-256 | The device | The broker, through the CA | Impersonate that device at the hop (TELEMETRY only) | Registry and ACL |
| Utility E2E static key | X25519 + ML-KEM-768 | The utility | Devices, through the signed policy | Read **new** sessions of devices that use it; **cannot forge commands**; cannot read past sessions (forward secrecy) | A new policy naming a new key |
| **Utility command key** | ML-DSA-65 | The command service (an HSM in production) | Devices, through the signed policy | **Forge commands and GRANTs** | HSM; separation of duties; rotation through a new policy |
| Policy-signing key | SLH-DSA-SHA2-128s | The offline signer | Devices, the utility and the ACL compiler (32 B public key) | Sign any policy | **None in this build**: no revocation (Objective 2 adds two keys with revocation) |
| CA key | ECDSA P-256 | The CA, offline | Pinned in the policy | Impersonate anyone at the hop | ALERT and CONTROL stay end-to-end protected; CA roll-over through a new policy |
| Zone keys | 256-bit symmetric | The utility and the zone's members | — | Read that zone's demand-response events; **cannot forge** them (they are signed) | Rotation: on membership change, on policy change, and weekly |
| Session keys | HKDF outputs | Device and utility, **in RAM only** | — | That one session only | Ends with the session (at most 7 days) |

Notice the pattern: **no single stolen key, except the command key and the policy key, lets an attacker give orders to
the grid.** Those two are the most valuable keys in the system; the design keeps one in an HSM and the other offline.

---

## 8.9 Following one alert through the layers

Take the live alert of scenario S3: the meter reports `cover opened` (12 B). Here is what exists at each point, and who
can see it [DOCKER sizes; on-the-wire sizes ANALYTICAL]:

```
 1. Meter application      "cover opened" (12 B), kind TAMPER
                                  │  saved in the flash outbox first (Chapter 11)
 2. End-to-end envelope    0x02 ‖ sid ‖ msg_seq ‖ AEAD(...)              85 B  (12 + 73)
                                  │
 3. MQTT PUBLISH           topic grid/smart_meter/meter-0001/alert + envelope    125 B
                                  │
 4. TLS record             encrypted PUBLISH + 22 B                     147 B
                                  │
 5. Radio, tower, operator, internet: see only the 147 encrypted bytes, their size and time
                                  │
 6. Broker                 ends TLS: sees the topic and the 85-B envelope.
                           Inside the envelope it sees: type 0x02, sid, msg_seq, and 52 B of ciphertext + tag.
                           It cannot see "cover opened". It routes the PUBLISH to the utility.
                                  │
 7. TLS to the utility     a new TLS record on the utility's own hybrid TLS connection
                                  │
 8. Utility                opens the envelope with the session's ALERT key: "cover opened"
                           and sends a 65-B ACK back on the meter's control topic
```

| Observer | Sees the topic? | Sees the size? | Sees "cover opened"? | Can change it unnoticed? |
|---|---|---|---|---|
| Radio listener, operator, internet router | No | Yes | No | No |
| The broker | **Yes** | Yes | **No** | **No** |
| The utility | Yes | Yes | Yes | — |

The demo checked step 6 directly: "the text does not appear in the bytes the broker carries" (scenario S3, PASS
[DOCKER]).

---

## 8.10 Connection cost, layer by layer

What each layer costs when a meter connects from cold, and **which attacker each part defends against**:

| Layer | Bytes | Of which | Defends against | Label |
|---|---|---|---|---|
| TCP | a few small packets | — | — | — |
| TLS 1.3 handshake | 4,695 B | 2,336 B hybrid key shares | the quantum recorder | [DOCKER T5] |
| | | about 820 B of certificates + about 140 B of CertificateVerify signatures | impersonation by the network attacker | [ANALYTICAL] |
| | | Finished MACs, hellos, headers | tampering with the handshake | |
| MQTT CONNECT, CONNACK and two TLS tickets | +1,567 B (6,262 B in all) | tickets carry the device certificate | (cheaper reconnects) | [DOCKER T5] |
| MQTT SUBSCRIBE, `online` | about 200 B with TLS | — | (not a security layer) | [ANALYTICAL] |
| End-to-end handshake | 4,998 B | 4,576 B of hybrid KEM objects | the broker and the quantum recorder | [DOCKER] |
| | | 216 B of nonces, tags and MACs | tampering; replay; downgrade | [ANALYTICAL] |
| **Cold start on the meter's link** | **about 11.6 KB** | | | [ANALYTICAL from DOCKER] |

The end-to-end handshake's four messages each travel in an MQTT PUBLISH inside a TLS record, with a 27-byte PUBACK for
each: CH 2,524 B → 2,546 B, SH 2,445 → 2,467 B, DF 76 → 98 B, FIN 79 → 101 B, plus four PUBACKs, about 5.3 KB on the
meter's link [ANALYTICAL]. That is how the "about 11.3 KB plus wrapping" of Chapter 2 becomes about 11.6 KB. (The design
document's measured cold start for the full project is 11,870 B, with the 271-byte NT message where our build has the
47-byte FIN [DOCKER/SIM, §22.13].)

**The broker carries every message twice:** once in on the sender's TLS connection, once out on the receiver's. The
utility's single TLS connection carries the traffic of every device it serves.

---

## 8.11 Per-message cost, layer by layer

For a 64-byte payload [DOCKER]:

| Tier | End-to-end layer adds | MQTT adds | TLS adds (one record) | Reply | Total on the sender's link |
|---|---|---|---|---|---|
| TELEMETRY | 0 | 44 B | 22 B | the broker's PUBACK, 27 B | **157 B** [DOCKER T5] |
| ALERT | 73 B | 41 B | 22 B | PUBACK 27 B, then the utility's 65-B ACK arrives (107 B PUBLISH + 22 B TLS) and the meter PUBACKs it | about 200 + 27 + 129 + 27 = **383 B** [ANALYTICAL] |
| CONTROL command | 3,402 B | 38 B | 22 B | the device's PUBACK, then its 83-B status ACK (118 B PUBLISH + 22 B TLS) | about 3,526 + 27 + 140 + 27 = **3.7 KB** [ANALYTICAL] |

Each layer's cost is fixed per message; only the end-to-end layer depends on the tier. And only one item in this
whole table is post-quantum: the 3,309-byte signature inside the command's 3,402 bytes.

---

## 8.12 What remains: residual risks, stated honestly

| Residual risk | Why it remains | Where it is addressed |
|---|---|---|
| The broker reads TELEMETRY | By design: the utility runs the broker and bills from readings. Sensitive data belongs on ALERT topics (the policy can put any topic there) | Policy choice (Chapter 9) |
| TLS certificates are classical (ECDSA) | Checked live only (P3); post-quantum certificates are 5–7 times bigger today | Replace through the policy's CA set before quantum computers arrive |
| The policy-signing key cannot be revoked | This build has one policy key, delivered by hand | Objective 2: two keys with revocation |
| The command key and E2E key share one process in the prototype | Separation is a production requirement | HSM in production |
| C0/C1 meters behind a gateway use classical DLMS/COSEM to the gateway | Out of scope (§8.5) | — |
| Denial of service and traffic analysis | Out of scope (§8.5) | Detection only |
| A captured device reads its zone's events until rotation | It legitimately held the zone key | Revocation rotates the zone keys |
| No formal proof; no hardware measurements | Time and equipment | Future work (Chapter 15) |

---

## 8.13 New words in this chapter

| Word | Meaning |
|---|---|
| Threat model | The list of attackers a system defends against, and what each can do |
| Trusted party | A party whose compromise the design accepts it cannot survive |
| Network attacker | Controls links: watches, records, injects, replays, delays, drops |
| Curious / compromised broker | A broker that reads what it can, or is controlled by an attacker |
| Captured device | A device whose keys and flash an attacker fully controls |
| Denial of service (DoS) | Stopping a system from working, e.g. by flooding or jamming |
| Traffic analysis | Learning from who talks to whom, when and how much, without reading content |
| Side channel | Leakage through power use, timing or radio emissions |
| Separation of duties | Keeping keys for different jobs in different hands, so one break-in is not enough |
| HSM | Hardware security module: a device that keeps private keys and never releases them |
| Head-end | The utility's system that talks to field devices |
| Layer model | The system seen as stacked layers, each protecting against particular attackers |
| Residual risk | A risk the design knowingly leaves, stated openly |
| Revocation | Cancelling a key or a device so it is no longer accepted |

---

## 8.14 Check yourself

Try to answer each one out loud before you read the answers below.

1. Name the parties of Objective 1 and say which are trusted.
2. Why must the command key be kept apart from the utility's E2E key? Does our prototype do this?
3. Draw the four layers. Which protects against the network, and which against the broker?
4. A dishonest employee at the mobile operator records a meter's traffic. What can they learn now, and in 15 years with
   a quantum computer?
5. What did tests N1 and N2 show?
6. List four things a compromised broker can do and four it cannot.
7. A meter is stolen and its flash read. What can the thief do with it, and what can they not do?
8. Which attackers are out of scope, and why is denial of service among them?
9. Match goals G1–G5 to their mechanisms.
10. Which two keys are the most dangerous to lose? How is each protected?
11. If the utility's E2E key is stolen, can the thief forge commands? Read past sessions?
12. Follow the S3 alert from the meter to the utility. What does the broker see?
13. Which parts of the cold-start bytes defend against which attacker?
14. Which single item in the per-message cost table is post-quantum?
15. Name three residual risks and how each is (or will be) handled.

### Answers

1. Field devices (trusted only for themselves), the broker (trusted only for availability and honest routing), the
   utility control centre (trusted), the offline policy signer (trusted), the private CA (trusted), and manufacturing
   and provisioning (trusted).
2. If one process held both, one break-in would let an attacker both read sessions and forge commands, making the
   signature pointless. Our prototype keeps both in one process; separation (ideally an HSM) is a production
   requirement.
3. Application tiers, end-to-end session, MQTT 5, hybrid TLS 1.3 (top to bottom). TLS protects against the network
   (and the quantum recorder); the end-to-end session and tiers protect against the broker.
4. Now: only sizes and timing. In 15 years: still nothing, because the TLS key exchange is hybrid: breaking X25519
   alone does not give the key.
5. N2: flipping one bit on the wire means the record is not delivered and the connection drops. N1: replaying 16,043
   captured bytes on a new connection delivers nothing.
6. Can: read TELEMETRY; drop, delay or reorder; replay; try to show an old policy. Cannot: read ALERT or CONTROL;
   forge or change them; get a replay accepted; make a device use an old policy.
7. Act as that meter and read its zone's demand-response events until rotation. Not: use other devices' topics, replay
   other devices' envelopes, or forge commands or events. Revoking it in the registry ends even what it can do.
8. Denial of service, traffic analysis, a compromised utility head-end, side channels, a formal proof, the C0/C1 meter
   ↔ gateway link, wire compatibility, production PKI/HSM operation. No protocol can force a hostile network to deliver
   messages; it can only notice when they are missing.
9. G1: hybrid TLS 1.3 only. G2: the end-to-end KEM-MQTT session. G3: ML-DSA-65 on commands and GRANTs. G4: signed,
   versioned policy, POLICY_INFO in the keys, strongest rule wins, default CONTROL, receivers check tiers. G5:
   two-phase sequence checks, nonces, key confirmation, command numbers.
10. The command key (forges commands and GRANTs): kept in an HSM, separate from the E2E key, rotatable through a new
    policy. The policy-signing key (signs any policy): kept on an offline signer; not revocable in this build.
11. No: commands need the command key. No for past sessions: each full handshake used an ephemeral key (forward
    secrecy). The thief can read **new** sessions until a new policy names a new utility key.
12. Envelope 85 B → PUBLISH 125 B → TLS record 147 B. The broker sees the topic, the type byte, `sid`, `msg_seq` and
    52 bytes of ciphertext and tag, but not "cover opened", and cannot change it unnoticed.
13. TLS key shares (2,336 B): the quantum recorder. Certificates and CertificateVerify: impersonation by the network
    attacker. E2E KEM objects (4,576 B): the broker and the quantum recorder. E2E MACs and nonces (216 B): tampering,
    replay and downgrade.
14. The 3,309-byte ML-DSA-65 signature inside a command. Everything else per message is symmetric or plain wrapping.
15. Any three of the table in §8.12, for example: TELEMETRY readable by the broker (move sensitive topics to ALERT);
    classical certificates (replace via the policy's CA set); policy key not revocable (Objective 2).

---

**Next: [Chapter 9, the tiers and the signed policy](Chapter-09-Tiers-and-Signed-Policy.md).** How a topic gets its
tier, the strongest-rule-wins algorithm, the policy's format and its ten validator rules, why the policy is signed
and checked by three parties, and how POLICY_INFO stops downgrades.

## Current resumption and device capture

A captured device's unique PSK does not derive another device's keys. It can still impersonate itself,
falsify its reports, learn authorized group data and attempt DoS. Shared vulnerabilities or excessive
permissions can cause wider harm. Fresh KEM does not repair a stolen PSK; revoke and recover with independent
uncompromised credentials, rotating group keys as required. A utility database compromise is a separate fleet-wide risk.
