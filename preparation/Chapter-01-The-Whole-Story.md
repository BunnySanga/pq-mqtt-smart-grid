# Chapter 1: The Whole Story in Plain Words

> **Scope checked 2026-12-03.** Objective 1 explanations and measured results below describe the standalone
> baseline. For the full project's implemented stateful Objective 3 recovery, use
> [the current contract](../docs/STATEFUL-PASR.md) and [file/evidence status](../CLAUDE.md).
> Earlier TLS lifetimes and performance figures are observations from that baseline, not universal guarantees.


**Goal of this chapter.** After this chapter you can explain the whole project to a friend in two minutes: what
problem we solve, what our idea is, what we built, and how we know it works. You will not know the details yet;
every later chapter zooms into one part of this story.

**Reading time:** about 40 minutes. No maths. New words are in **bold** the first time and collected in the word
list at the end.

---

## 1.1 The project in one sentence

> We make the messages of a smart electricity grid safe against future quantum computers, and we spend the
> expensive new protection only on the messages that really need it, according to a rulebook that nobody can
> secretly weaken.

That is all of Objective 1. The rest of this chapter unpacks that sentence.

---

## 1.2 What the names mean

| Name | What it means |
|---|---|
| **Post-Quantum Secure MQTT for Smart Grid Communication** | The whole project (all three objectives). |
| **MQTT** | The messaging system the grid devices use to talk (Section 1.4). |
| **Post-quantum** | Still secure after quantum computers arrive (Section 1.6). |
| **PCHC-MQTT** | **P**er-topic **C**ryptographic **H**ierarchy **C**ontrol: Objective 1, this semester's work. "Per-topic" = decided separately for every kind of message. "Hierarchy" = three levels of protection, weak to strong. "Control" = a signed rulebook decides the level. |
| **PQC-FOTA** | Objective 2 (next semester): **P**ost-**Q**uantum **C**ryptography **F**irmware **O**ver **T**he **A**ir, safely sending new software and new rulebooks to devices. |
| **PASR-MQTT** | Objective 3 (next semester): **P**olicy-**A**ware **S**ession **R**esumption, letting devices reconnect quickly after a power or network cut. |

---

## 1.3 The setting: a smart grid

Think of one house in Mangaluru:

- It has a **smart meter**: an electricity meter with a small computer and a mobile-network modem inside. It
  reports how much electricity the house used, for example every 15 minutes.
- It has **rooftop solar panels and a battery**. These are called **DER** (Distributed Energy Resources). A small
  computer, the **DER controller**, manages them.
- Far away is the electricity company, the **utility**, with its **control centre**.

Messages flow in both directions:

| Direction | Example | How often | What goes wrong if an attacker controls it |
|---|---|---|---|
| Device → utility | "Used 1.4 kWh in the last 15 minutes" (a **reading**) | Very often | Wrong bills, some privacy loss |
| Device → utility | "Someone opened the meter cover!" (an **alarm**) | Rarely | Electricity theft goes unnoticed |
| Utility → device | "Reduce solar output to 50%" (a **command**) | Sometimes | Thousands of homes switched at once can destabilise the grid |

Already you can see the key point of the whole project: **these messages are not equally important.** A fake
reading is annoying. A fake command sent to 10,000 solar controllers at once is dangerous.

---

## 1.4 How the devices talk: MQTT and the broker

The devices do not talk to the utility directly. They use **MQTT**, a lightweight messaging system made for
small devices on weak networks. MQTT works like a **post office**:

- In the middle is the **broker** (in our project, a program called **Mosquitto**). Every message goes through it.
- Every message carries a **topic**, which is like the address written on the outside of the envelope, for
  example `grid/smart_meter/meter-0001/telemetry`.
- A device **publishes** a message to a topic ("drops a letter at the post office").
- Whoever **subscribed** to that topic ("rented that mailbox") receives it. The utility subscribes to all the
  meter topics; each meter subscribes to its own command topic.

```
   Smart meter ──publish──►  BROKER  ──deliver──►  Utility
                           (post office)
   Smart meter ◄─deliver───  BROKER  ◄─publish───  Utility
```

The broker is useful: devices only need to know one address, and messages wait there if someone is offline. But
remember this: **every message passes through the broker.** That causes Problem 1.

---

## 1.5 Problem 1: the broker sees everything

Today, the connection between a device and the broker is usually protected by **TLS**, the same protection your
browser uses for `https://` websites. TLS **encrypts** the data (scrambles it so outsiders can't read it) on the
way.

But TLS only protects one **hop** at a time: device → broker is one hop, broker → utility is another. At the
broker the protection ends, the broker reads the message to see where it goes, and then protects it again for the
next hop.

```
   Device ══TLS══►  BROKER  ══TLS══►  Utility
                       │
            message is readable here
            (and could be changed here)
```

**Post-office picture:** TLS is a locked courier bag between your house and the post office. At the post office
the bag is opened, and if the letter inside is not sealed, the clerk can read it, change it, or post a copy again
later.

So if the broker is **hacked**, or run by a careless or dishonest insider, it can:

- **read** alarms (for example, learn which meters are being tampered with, or hide that fact);
- **change** commands ("50%" becomes "0%");
- **replay** old messages (send yesterday's "switch off" command again today).

**What we need:** for the important messages, protection that runs **end to end**, from the device all the way
to the utility. In post-office terms: seal the letter itself, so the post office can still read the address on the
outside (the topic) but not the letter, and cannot change it without anyone noticing.

---

## 1.6 Problem 2: quantum computers will break today's locks

All of today's internet security rests on a few mathematical "locks":

- **Key exchange** (how two sides agree on a secret key over an open network): algorithms like **X25519**.
- **Digital signatures** (how you prove a message really came from you): algorithms like **ECDSA** and **RSA**.

In 1994 Peter Shor found a method, **Shor's algorithm**, which lets a large enough **quantum computer** break
these locks: it can work out the secret key from the public one. It is like a master key for every lock of this
kind. Such a quantum computer does not exist yet, but many experts expect one within the next 10 to 20 years.

Why worry today? Two reasons:

1. **"Record now, decrypt later."** An attacker can record our encrypted grid traffic today, store it, and
   decrypt it on the day a quantum computer becomes available.
2. **Grid devices live a long time.** A smart meter installed today stays on the wall for 15 to 20 years. On
   the day quantum computers arrive, those same meters will still be accepting commands. If commands are
   protected only by ECDSA, an attacker with a quantum computer can forge them.

**What we need:** new locks that a quantum computer cannot break. These are called **post-quantum
cryptography (PQC)**.

---

## 1.7 Problem 3: the new locks are heavy

In August 2024 the US standards body **NIST** published the first post-quantum standards:

| Standard | Common name | Job |
|---|---|---|
| **ML-KEM** (FIPS 203) | "Kyber" | Agreeing on a secret key (replaces X25519) |
| **ML-DSA** (FIPS 204) | "Dilithium" | Digital signatures (replaces ECDSA) |
| **SLH-DSA** (FIPS 205) | "SPHINCS+" | Digital signatures built only from hash functions: very conservative, but big and slow |

The problem: they are **much bigger** than the old ones.

| What is sent | Old (breakable by quantum) | New (post-quantum) | How much bigger |
|---|---|---|---|
| Public key for key exchange | X25519: 32 bytes | ML-KEM-768: 1,184 bytes | 37× |
| A signature | ECDSA P-256: 64 bytes | ML-DSA-65: 3,309 bytes | 52× |

A smart meter has a small processor, a weak mobile link, often a limited data plan, and millions of siblings
doing the same thing. If every 15-minute reading carried a 3,309-byte signature, the network would carry about
50 times more data than the reading itself, for no good reason.

**What we need:** use the heavy post-quantum protection **where it matters**, not everywhere.

---

## 1.8 Our idea: protect each message according to how important it is

This is the heart of Objective 1. Every topic gets one of three **tiers** (levels of protection):

| Tier | Example | Protection | Who can read it | Who can fake it | Extra bytes per message |
|---|---|---|---|---|---|
| **TELEMETRY** | Meter reading | Hybrid post-quantum TLS on every hop | Broker, utility | Broker | **0** |
| **ALERT** | "Meter cover opened" | + end-to-end encryption, numbered, acknowledged | Only the utility | Only the device | **+73** |
| **CONTROL** | "Reduce solar to 50%" | + an ML-DSA-65 signature made with the utility's command key | Only the target device | Nobody without the utility's command key | **+3,402** |

(The extra-byte numbers are measured in our testbed, for a 64-byte message.)

**Post-office picture:**

- **TELEMETRY** = a postcard carried in a locked, quantum-proof van. Outsiders can't see it; the post office can.
- **ALERT** = a sealed letter. The post office sees only the address. Each letter has a serial number, so an
  old letter posted again is spotted, and the utility sends back a receipt (an **ACK**).
- **CONTROL** = a sealed letter containing an **official signed order**. Even someone who somehow got the key to
  the envelope cannot write a new order, because only the utility's head office has the signing stamp.

Some details you will meet later (just remember the names for now):

- **"Hybrid"** means we always combine an old algorithm and a new one (for example X25519 + ML-KEM-768). An
  attacker must break **both**. If the new algorithm has a hidden weakness, the old one still protects us
  today; if a quantum computer breaks the old one, the new one still protects us.
- The end-to-end protection needs the device and the utility to share secret keys that the broker never learns.
  They create these keys in a four-message **handshake** (an introduction conversation) when the device
  connects. It costs **4,998 bytes, once per connection** (Chapter 10).
- For frequent control (a battery set-point every few seconds), signing every message would be too costly. So
  the utility signs **one permission slip**, a **GRANT** ("you may accept set-points between 0 and 5,000 W for
  the next hour"). After that, each small **SETPOINT** costs only 97 bytes (Chapter 12).

---

## 1.9 The rulebook: the signed policy

Who decides which topic gets which tier? A **policy**: a small rulebook written by the utility, for example:

```
grid/+/+/telemetry   →  TELEMETRY      (every device's readings)
grid/+/+/alert       →  ALERT          (every device's alarms)
grid/+/+/control     →  CONTROL        (commands to each device)
grid/dr/+/+/event    →  CONTROL        (demand-response broadcasts to a zone)
```

(`+` means "any one word here", so `grid/+/+/alert` matches `grid/smart_meter/meter-0001/alert`.)

Three safety rules make the policy trustworthy:

1. **It is signed.** The policy is signed with **SLH-DSA**, the most conservative post-quantum signature, by a
   signing computer kept offline. Devices, the utility and the broker check the signature before using it.
   Nobody can edit the rulebook without breaking the signature.
   **Why SLH-DSA and not ML-DSA?** The policy's public key is built into every device and, in this build, can
   never be replaced. So it gets the most conservative signature there is: SLH-DSA's security rests only on hash
   functions (SHA-256), which are far older and better understood than the lattice maths behind ML-DSA. Its
   signature is big (7,856 bytes) and slow to make, but a policy is signed rarely, on an offline computer, so
   neither matters.
2. **The strongest rule wins, and forgotten topics get CONTROL.** If a topic matches two rules, it gets the
   stronger tier. If no rule matches a topic at all, it gets the strongest tier, CONTROL. A mistake in the
   rulebook can make things slower, never weaker. This is called **fail-safe**.
3. **No downgrade.** The policy's name and version (called **POLICY_INFO**) are mixed into the secret keys during
   the handshake. Suppose a hacked broker shows a device an older, weaker rulebook. Then the device and the utility
   end up with different keys, the conversation fails, and the attack is detected. Tricking a system into using
   weaker protection is called a **downgrade attack**; this is how we block it (Chapter 9).

---

## 1.10 The whole picture

```
                                       Offline policy signer
                            (signs the rulebook with SLH-DSA-SHA2-128s)
          │                                      │                                    │
    signed policy                          signed policy                        signed policy
      (by hand)                              (by hand)                            (by hand)
          ▼                                      ▼                                    ▼
 ┌──────────────────┐  layer 1: TLS 1.3  ┌──────────────┐  layer 1: TLS 1.3  ┌──────────────────┐
 │ Smart meter,     │◄──────────────────►│ MQTT broker  │◄──────────────────►│ Utility          │
 │ DER controller   │   X25519MLKEM768   │ (Mosquitto)  │   X25519MLKEM768   │ control centre   │
 └──────────────────┘                    └──────────────┘                    └──────────────────┘
          ▲                                                                           ▲
          └══════════════ layer 2: end-to-end session (ALERT and CONTROL) ════════════┘
             handshake, once per session: X-Wing (X25519 + ML-KEM-768)
             every ALERT and CONTROL message: AES-256-GCM or ChaCha20-Poly1305
             CONTROL only: + an ML-DSA-65 signature made with the utility's command key
             the broker passes these on, but can neither read nor forge them
```

Three layers, from bottom to top, with the algorithms each one uses:

1. **Layer 1, every hop: hybrid post-quantum TLS 1.3.** The two ends agree their keys with **X25519MLKEM768**:
   classical X25519 plus post-quantum **ML-KEM-768**. The broker refuses any device that cannot speak it. The
   certificates that prove who is who are classical **ECDSA P-256**, on purpose (Chapter 8). The data is sealed
   with TLS's own symmetric cipher. This layer alone stops "record now, decrypt later" by outsiders, for **all**
   messages.
2. **Layer 2, end to end:** a secret session between each device and the utility. Its handshake agrees the keys
   with **X-Wing**, which is X25519 + **ML-KEM-768** again. After that, every ALERT and CONTROL message is sealed
   with **AES-256-GCM** or **ChaCha20-Poly1305** (the policy picks one per device class). CONTROL messages also
   carry an **ML-DSA-65** signature. This layer protects ALERT and CONTROL messages from the broker itself.
3. **Layer 3, the rulebook:** the policy, signed with **SLH-DSA-SHA2-128s**, decides which topics use layer 2 and
   which also need a signature.

**Which algorithm does which job:**

| Algorithm | Kind | Where we use it | Its job |
|---|---|---|---|
| **ML-KEM-768** (FIPS 203) | Post-quantum key exchange (a KEM) | Layer 1 (inside X25519MLKEM768) and layer 2 (inside X-Wing) | Agree a secret key that a future quantum computer cannot recover |
| **X25519** | Classical key exchange | Paired with ML-KEM-768 in both layers | Safety net in case ML-KEM has a hidden flaw |
| **ML-DSA-65** (FIPS 204) | Post-quantum signature | CONTROL: commands, GRANTs, demand-response broadcasts | Prove that a command came from the utility's command key |
| **SLH-DSA-SHA2-128s** (FIPS 205) | Post-quantum signature built only from hashes | The policy only | Prove that the rulebook is genuine |
| **ECDSA P-256** | Classical signature | Layer 1 certificates | Prove who the broker and the devices are, checked live |
| **AES-256-GCM / ChaCha20-Poly1305** | Symmetric encryption with a tamper seal (AEAD) | Every message (TLS has its own in layer 1) | Hide the data and detect any change; quantum computers do not break it |
| **SHA-256** (HKDF, HMAC) | Hash | Layer 2 handshake | Turn the shared secrets into keys; make confirmation codes |

The architecture and the attacker model are Chapter 8.

---

## 1.11 The three objectives, and why Objective 1 comes first

| Objective | In one line | When |
|---|---|---|
| **1. PCHC-MQTT** | Per-topic protection chosen by a signed rulebook (everything above) | This semester: **done** |
| **2. PQC-FOTA** | Send new firmware and new rulebooks to thousands of devices over the network, safely | Next semester |
| **3. PASR-MQTT** | After a power or network cut, let devices reconnect quickly without the full 4,998-byte handshake, but only where the rulebook allows it | Next semester |

**Why Objective 1 first?** It is the foundation that the other two stand on, like building the ground floor
before the first floor:

- Objective 2 delivers **rulebooks** (and firmware) over the air. You must first define what a rulebook is, how it
  is signed and checked, and what devices do with it. That is Objective 1.
- Objective 3 **resumes sessions**. You must first have a session to resume, and a rulebook that says which topics
  may resume. That is Objective 1 too.
- Objective 1 is also useful **on its own**: it already gives every message the right protection. Objectives 2
  and 3 make it easier to manage and faster to recover.

In this semester's build, the two things Objectives 2 and 3 will improve are done the simple way: a new rulebook
is **handed over manually** to the utility and the devices, and every time the end-to-end session has to be set up
again (after a power cut, for example) it is a **full handshake**. A network drop alone keeps the session (Chapter 2).

---

## 1.12 What we built, and how we proved it works

**What we built.**

- The software, in Python, in the folder `pqgrid/` (inside the `objective 1/` folder). Chapter 14 is a tour of it.
- A test laboratory (**testbed**) inside **Docker** (a tool that runs programs in a sealed box on a laptop):
  - a **real** Mosquitto broker;
  - **real** hybrid TLS (OpenSSL 3.5) and the **real** NIST algorithms;
  - **emulated** devices: programs that behave like a smart meter and a DER controller, including a pretend flash
    memory. We had no real meter hardware.

**How we proved it** (the details are Chapter 15):

| Check | Result | In plain words |
|---|---|---|
| Live scenarios over the real broker | **11 of 11 checks pass** | Readings, alarms, commands, GRANT and SETPOINT, broadcasts and a policy change all worked end to end, and the four live attacks were refused |
| Attacks tried | **All refused** | Changing the rulebook, reading alarms, replaying, forging commands and connecting with old-style TLS all failed |
| Automated tests | **493 pass** | Small programs that check every part of the code, 42 of them over the real broker |
| Mutation testing | **172 of 173 caught** | We broke the code on purpose in 173 ways to see whether the tests notice. They noticed 172. The one they missed changes nothing, because a later check repeats the same test |
| Handshake size | **4,998 bytes** | Paid once per connection |

Every number in the report carries a label:

- **[DOCKER]** measured in our testbed on a laptop;
- **[LIT]** taken from published papers (literature);
- **[ANALYTICAL]** calculated.

Never present a laptop number as a smart-meter number.

---

## 1.13 What we have NOT done (be honest about this in the viva)

1. **No real devices.** Speed numbers come from a laptop. How fast it would run on a real meter chip is
   **estimated** from published measurements (for example about 91 ms of handshake computation on a 64 MHz chip,
   calculated from published cycle counts [ANALYTICAL]).
2. **The rulebook is delivered by hand, under one signing key that can't be revoked.** If that key were stolen,
   this build has no way to cancel it. Objective 2 fixes this.
3. **Every new end-to-end session is a full handshake** (after a power cut, for example). Objective 3 fixes this.
4. **The TLS certificates on each hop are still classical (ECDSA P-256).** The key exchange on each hop is
   hybrid, so recorded traffic stays safe. The important messages (ALERT and CONTROL) do not depend on these
   certificates, because they have their own post-quantum end-to-end protection. Post-quantum certificates come
   later, once small devices' TLS software supports them.
5. **No formal mathematical proof of the handshake yet.** That is planned with a tool such as ProVerif or Tamarin.

---

## 1.14 The two-minute explanation (practise saying this)

> "Smart meters and solar controllers talk to the electricity company through an MQTT broker. Today that traffic
> has two weaknesses. First, the broker can read and change every message, because TLS protects only each hop.
> Second, today's encryption and signatures will be broken by quantum computers, and an attacker can record traffic
> now and decrypt it later, while meters stay in service for 15 to 20 years.
>
> Post-quantum algorithms fix the second problem, but they are 37 to 52 times bigger, too costly for every message.
> So our idea, PCHC-MQTT, protects each topic according to its importance, using a signed policy. Telemetry gets
> hybrid post-quantum TLS on every hop, at zero extra cost. Alerts are also encrypted end to end, so even the
> broker can't read them, for 73 extra bytes. Commands are also signed with ML-DSA-65, so nobody without the
> utility's command key can create one. The policy is signed with SLH-DSA. A topic it forgets gets the strongest
> tier. Its identity is mixed into the session keys, so nobody can downgrade it.
>
> We built it in Python and tested it over a real Mosquitto broker with real hybrid TLS. 11 of 11 live checks
> pass, every attack is refused, there are 493 automated tests, and they catch 172 of 173 deliberately injected
> bugs. Next semester, Objective 2 delivers firmware and policies over the air, and Objective 3 makes reconnection
> cheap."

---

## 1.15 New words in this chapter

| Word | Meaning |
|---|---|
| Smart grid | An electricity network whose devices exchange data with the utility |
| Smart meter | Electricity meter with a computer and modem that reports usage |
| DER | Distributed Energy Resource: rooftop solar, home battery, etc. |
| Utility | The electricity company; its control centre runs the grid |
| MQTT | Lightweight publish/subscribe messaging protocol for small devices |
| Broker | The MQTT "post office" every message passes through (ours: Mosquitto) |
| Topic | The "address" of an MQTT message, e.g. `grid/smart_meter/meter-0001/alert` |
| Publish / subscribe | Send to a topic / ask to receive a topic's messages |
| TLS | Standard protection for a network connection (as in `https`) |
| Hop | One link of the path, e.g. device → broker |
| End to end | Protected all the way from sender to receiver; the middle can't read it |
| Encryption | Scrambling data so only key holders can read it |
| Digital signature | Proof, checkable by anyone, that a message came from the key's owner and wasn't changed |
| Quantum computer | A new kind of computer; a large one breaks today's public-key cryptography |
| Shor's algorithm | The quantum method that breaks X25519, ECDSA and RSA |
| Record now, decrypt later | Storing encrypted traffic today to decrypt it with a future quantum computer |
| Post-quantum cryptography (PQC) | Algorithms believed safe against quantum computers |
| NIST | US standards institute that published the PQC standards in 2024 |
| ML-KEM / ML-DSA / SLH-DSA | The NIST post-quantum standards: key exchange / signature / conservative hash-based signature |
| Hybrid | Combining an old and a new algorithm so an attacker must break both |
| X25519MLKEM768 | The hybrid key exchange used in our TLS |
| Tier | Level of protection: TELEMETRY, ALERT or CONTROL |
| Policy | The signed rulebook that gives each topic a tier |
| POLICY_INFO | The policy's name and version, mixed into the session keys |
| Downgrade attack | Tricking a system into using weaker protection |
| Fail-safe | When something is missing or wrong, fall back to the safe (strongest) choice |
| Handshake | The opening conversation where two sides agree on secret keys |
| ACK | Acknowledgement: "I received your message" |
| GRANT / SETPOINT | A signed permission slip with limits / small control messages sent within it |
| Testbed | The lab setup we test in (ours: Docker on a laptop) |
| Mutation testing | Breaking the code on purpose to check that the tests notice |

---

## 1.16 Check yourself

Try to answer each one out loud before you read the answers below.

1. What is the broker, and why is it a security problem?
2. TLS already encrypts the traffic. Why do we need end-to-end encryption as well?
3. What does "record now, decrypt later" mean, and why does it matter more for smart meters than for, say, a chat app?
4. Why don't we simply put the strongest protection on every message?
5. Name the three tiers and give one example message for each.
6. What tier does a topic get if the policy has no rule for it? Why that choice?
7. Why is the policy signed? What could an attacker do if it weren't?
8. What is a downgrade attack, and how do we stop it, in one sentence?
9. Why do we build Objective 1 before Objectives 2 and 3?
10. Meter readings can reveal when a family is away from home. Doesn't the TELEMETRY tier leave that exposed?
11. Which of our numbers were measured, and which were estimated?

### Answers

1. The broker is the central MQTT server that every message passes through. TLS protection ends at the broker,
   so a hacked or dishonest broker can read, change or replay messages.
2. TLS protects each hop separately and is removed at the broker. End-to-end encryption protects the message from
   the device all the way to the utility, so even the broker can't read or change it.
3. An attacker stores encrypted traffic today and decrypts it once a quantum computer exists. Smart meters stay
   installed for 15 to 20 years, so traffic and commands from devices installed today will still matter, and the
   devices will still be running, when quantum computers arrive.
4. Post-quantum signatures and keys are large (an ML-DSA-65 signature is 3,309 bytes against 64 for ECDSA). Readings
   are frequent and low risk, so signing every one would waste bandwidth, battery and processing on millions of
   small devices.
5. TELEMETRY: a meter reading. ALERT: "meter cover opened". CONTROL: "reduce solar output to 50%".
6. CONTROL, the strongest. A mistake in the rulebook should make things slower, never weaker (fail-safe).
7. So that nobody (including a hacked broker) can change the rulebook. Without the signature, an attacker could move
   the command topic to TELEMETRY and then read or forge commands.
8. A downgrade attack tricks a system into weaker protection. We stop it by mixing the policy's name and version into
   the session keys, so a device shown a different policy ends up with different keys and the connection fails.
9. Objective 1 defines the rulebook, the tiers and the session. Objective 2 delivers rulebooks and firmware, and
   Objective 3 resumes sessions, so both need those definitions first. Objective 1 is also useful on its own.
10. Outsiders can't read readings, even with a future quantum computer, because every hop uses hybrid post-quantum
    TLS. Only the broker and the utility can. If a utility decides readings must be hidden from the broker too, it
    simply puts that topic in the ALERT tier in the policy. The tiers are a per-topic choice, not fixed.
11. Sizes, test results and laptop timings were measured in our Docker testbed ([DOCKER]). Speeds on real meter
    chips are estimates from published papers ([LIT]) or calculations ([ANALYTICAL]).

---

**Next: [Chapter 2, the smart grid and its messages](Chapter-02-Smart-Grid-and-Its-Messages.md).** Who the devices are, what each message type carries, how
often it is sent, and exactly what an attacker gains from each.
