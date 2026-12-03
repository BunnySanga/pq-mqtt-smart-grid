# Chapter 6: The Quantum Threat and Post-Quantum Cryptography

> **Scope checked 2026-12-03.** Objective 1 explanations and measured results below describe the standalone
> baseline. For the full project's implemented stateful Objective 3 recovery, use
> [the current contract](../docs/STATEFUL-PASR.md) and [file/evidence status](../CLAUDE.md).
> Earlier TLS lifetimes and performance figures are observations from that baseline, not universal guarantees.


**Goal of this chapter.** After this chapter you can explain:

- what a quantum computer is, in plain words, and what it can and cannot break;
- why a smart grid has to act **now**, years before such a computer exists;
- the new NIST standards (ML-KEM, ML-DSA, SLH-DSA), how they work in one paragraph each, and how big and fast they are;
- **hybrid** cryptography: why we always pair an old algorithm with a new one, and how the two are combined;
- why we chose each parameter set, including the ML-DSA-65 vs SLH-DSA comparison you asked about;
- the full burden: what post-quantum protection adds, connection by connection and message by message;
- whether any of this is used in the real world today.

**Reading time:** about 55 minutes. No maths. New words are in **bold** the first time and collected in the word list
at the end.

**Where the facts come from:** the report (Chapter 1, Chapter 2 and Table 2.1), the design document BalaMP-Master.md
(§3 design principles, §6.2–§6.4, §7, §22.1), and [pqgrid/suite/hkem.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/suite/hkem.py>). A few
facts about the world outside our project are marked **(outside the report)**; they come from public announcements up
to October 2026, and you should say so if you use them in the viva.

---

## 6.1 What a quantum computer is

An ordinary computer stores **bits**: each is 0 or 1. A quantum computer stores **qubits**. A qubit can be in a blend
of 0 and 1 at the same time (**superposition**), and several qubits can be linked so that their values depend on each
other (**entanglement**). A computation then works with many possibilities at once and uses **interference**, the way
waves add up or cancel out, to make the wrong answers cancel and the right answer stand out.

Three things to understand clearly:

1. **It is not simply a faster computer.** For most tasks (word processing, video, most maths) it is no better. It is
   dramatically better only for a few problems with a hidden regular structure. Unfortunately, the problems behind
   today's public-key cryptography are exactly such problems.
2. **It does not exist yet at the needed size.** A machine that can break today's public-key cryptography is called a
   **cryptographically relevant quantum computer (CRQC)**. Today's machines have far fewer, and far noisier, qubits
   than that. One published estimate (outside the report): breaking RSA-2048 would need just under a million noisy
   qubits running for under a week (Gidney, Google, 2025). Estimates have been falling for years as the methods
   improve.
3. **Nobody knows when one will exist.** Chapter 1 used the common expert view of "within the next 10 to 20 years".
   The honest answer is that the date is uncertain, which is exactly why the design must not bet on it being late.

---

## 6.2 What it breaks: Shor's algorithm

In 1994 Peter Shor found a quantum algorithm (published in a journal in 1997, the report's [shor1997]) that solves two
problems quickly:

- **factoring** large numbers (the basis of **RSA**);
- the **discrete logarithm** problem, including on elliptic curves (the basis of **X25519**, **ECDH** and **ECDSA**).

Both problems hide a repeating pattern (a "period"), and a quantum computer is very good at finding periods. On an
ordinary computer these problems take longer than the age of the universe for real key sizes; with **Shor's
algorithm** on a CRQC they would take hours or days.

So, once a CRQC exists, an attacker can take any of these public keys and compute the private key. Every classical
key exchange and every classical signature on the internet falls together.

## 6.3 What it only weakens: Grover's algorithm

**Grover's algorithm** (1996) speeds up searching: finding one right key among N possible keys takes about √N quantum
steps instead of N. For a 128-bit key that is 2⁶⁴ steps instead of 2¹²⁸; for a **256-bit key, 2¹²⁸ steps**, which is
still far out of reach. In practice Grover is even weaker than this sounds, because its steps must run one after
another and cannot be spread over many machines efficiently.

So symmetric cryptography survives by using 256-bit keys. That is why our project uses AES-**256**-GCM and 256-bit
ChaCha20 keys, and why Chapter 4 could say that symmetric protection does not grow in the post-quantum world.

### What breaks and what does not

| Algorithm | Job | After a CRQC exists |
|---|---|---|
| RSA, ECDSA P-256 | Signatures | **Broken** (Shor) |
| X25519, ECDH | Key exchange | **Broken** (Shor) |
| AES-256, ChaCha20 | Encryption | Safe (Grover halves the bits: still about 128-bit strength) |
| SHA-256, SHA3-256, HMAC-SHA-256 | Hashes and MACs | Safe |
| ML-KEM, ML-DSA, SLH-DSA | The new standards | Designed to stay safe |

---

## 6.4 Why act now, before a quantum computer exists

There are two different threats, with two different deadlines.

### Threat 1: record now, decrypt later (secrecy)

An attacker can record encrypted traffic **today** and store it. Encrypted data is cheap to keep. The day a CRQC
exists, they break the recorded key exchange and decrypt everything. So any traffic that must still be secret on that
day must use a post-quantum key exchange **from today**. This is why the design's first principle is:

> **P1, the record-now rule:** any key exchange protecting traffic that can be recorded is post-quantum **today**, and
> hybrid. (design document §3)

### Threat 2: forging live, once the computer exists (authenticity)

Signatures are different: forging a signature only helps an attacker **while** someone still accepts it. A recorded
ECDSA signature from 2026 is useless in 2040. But a smart meter installed in 2026 will still be on the wall in 2040,
still checking commands. If its command-checking key is ECDSA, an attacker with a CRQC in 2040 can forge commands to
it. So devices that live long must **ship** with post-quantum signature checking, even though the threat is years
away.

### Mosca's rule (outside the report, but a standard way to explain urgency)

Michele Mosca proposed a simple test. Let:

- **x** = how many years the data (or the device) must stay secure;
- **y** = how many years it takes to move a whole system to new cryptography;
- **z** = how many years until a CRQC exists.

If **x + y > z**, you are already late. For a smart grid, x is 15–20 years (device lifetime) and y is several years
(a meter fleet is replaced slowly, and firmware updates are rare). Even with a generous z, x + y is larger. This is the
argument behind the whole project.

---

## 6.5 The new standards: what NIST chose

In 2016 the US standards body **NIST** opened a public competition for post-quantum algorithms. After eight years of
analysis by researchers worldwide, it published the first three standards in **August 2024**:

| Standard | Name | Old name | Job | Based on |
|---|---|---|---|---|
| **FIPS 203** | **ML-KEM** (Module-Lattice-based KEM) | Kyber | Key encapsulation | Lattices (Module-LWE) |
| **FIPS 204** | **ML-DSA** (Module-Lattice-based Digital Signature Algorithm) | Dilithium | Signatures | Lattices (Module-LWE and Module-SIS) |
| **FIPS 205** | **SLH-DSA** (Stateless Hash-based DSA) | SPHINCS+ | Signatures | Hash functions only |

Two more are on the way (design document §7.2, §7.6): **FN-DSA** (Falcon; small signatures, but its standard,
FIPS 206, is not final), and **HQC**, a code-based KEM NIST selected in 2025 as a backup to ML-KEM.

### How the lattice schemes work, in one paragraph

Solving a set of linear equations ("3a + 5b = 17, 2a − b = 4, find a and b") is easy: school algebra does it. Now add a
small random error to each equation ("3a + 5b ≈ 17, give or take a little"). With many unknowns and many equations,
finding the exact solution suddenly becomes extremely hard, and no known quantum algorithm makes it easy. This problem
is called **Learning With Errors (LWE)**; ML-KEM and ML-DSA use a structured version of it (**Module-LWE**). A public
key is essentially a big table of such noisy equations. That is why the keys are kilobytes rather than 32 bytes: the
hardness needs many numbers.

### How the hash-based scheme works, in one paragraph

You can build a signature from a hash function alone: publish the hashes of some secret random values, and later
"sign" by revealing some of those values, chosen by the message. Such a key can sign only once. SLH-DSA arranges a
huge number of these one-time keys into trees of hashes, so that one small public key (32 bytes, the top of the tree)
covers them all. A signature must include the revealed values plus the path of hashes from them up to the top of the
trees. That path is why an SLH-DSA signature is **7,856 bytes**. In return, its security rests only on the hash
function (SHA-256 here), the best-understood building block in all of cryptography.

### Security categories

NIST rates each parameter set by a **security category**:

| Category | As hard to break as … |
|---|---|
| 1 | finding an AES-128 key |
| 3 | finding an AES-192 key |
| 5 | finding an AES-256 key |

ML-KEM-768 and ML-DSA-65 are **category 3**. SLH-DSA-SHA2-128s is **category 1**, still post-quantum, and judged
adequate by NIST (more on this choice in §6.9).

---

## 6.6 How big, how fast: the numbers

### Sizes (the report's Table 2.1; [hkem.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/suite/hkem.py>), [sig.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/suite/sig.py>))

| Algorithm | Public key | Ciphertext or signature | Compared with classical |
|---|---|---|---|
| X25519 | 32 B | 32 B | — |
| **ML-KEM-768** | 1,184 B | 1,088 B | public key **37×**, ciphertext **34×** X25519 |
| **Hybrid X-Wing** (ML-KEM-768 + X25519) | 1,216 B | 1,120 B | +32 B each over ML-KEM alone |
| ECDSA P-256 | 64 B | 64 B | — |
| **ML-DSA-65** | 1,952 B | 3,309 B | public key 31×, signature **52×** ECDSA |
| **SLH-DSA-SHA2-128s** | 32 B | 7,856 B | public key the same size; signature **123×** ECDSA |

### Speed on a meter-class chip (Cortex-M4) [LIT pqm4 and others, design document §7, §22.1]

| Operation | Cycles | Time at 64 MHz |
|---|---|---|
| X25519, one scalar multiplication | 0.63 M | about 10 ms |
| ML-KEM-768 keygen / encaps / decaps | 0.64 / 0.66 / 0.71 M | about 10–11 ms each |
| ECDSA P-256 sign / verify | 2.2 M / 4.5 M | about 34 / 70 ms |
| **ML-DSA-65 verify** | 2.42 M (fast code) / 5.73 M (small-memory code) | **38 / 90 ms** |
| **SLH-DSA-128s verify** | 7.47 M | **117 ms** |

The surprise in this table: **ML-KEM is about as fast as X25519, and much faster than ECDSA.** The post-quantum cost
of key exchange is **bytes**, not processor time. For signatures, ML-DSA verification costs about the same as ECDSA
verification.

### On a laptop [DOCKER]

| Operation | Time |
|---|---|
| ML-DSA-65 sign / verify | 0.556 / 0.101 ms |
| SLH-DSA-SHA2-128s sign / verify | **167.5** / 0.164 ms |
| Our full end-to-end handshake, device / utility | 0.275 / 0.203 ms |

SLH-DSA signing is slow (about 300 times slower than ML-DSA), but it is done rarely, by the offline signer, not by a
device.

---

## 6.7 Hybrid: never trust one algorithm alone

ML-KEM is young. Lattice cryptography has been studied for about 30 years, but ML-KEM itself only since about 2017,
and new attacks on new schemes are found regularly. (Outside the report: one candidate from NIST's own competition,
SIKE, was broken in 2022 by an ordinary computer in about an hour. In 2024 timing leaks called **KyberSlash** were
found in several Kyber implementations, though not in the mathematics; the design document §7.2 records this.) X25519
is the opposite: old, well understood, but broken by a future CRQC.

**Hybrid** means using both at once, so that an attacker must break **both**:

| If … | X25519 alone | ML-KEM alone | Hybrid |
|---|---|---|---|
| A CRQC is built | broken | safe | **safe** |
| A classical flaw is found in ML-KEM | safe | broken | **safe** |
| Both happen | broken | broken | broken |

The cost is small: 32 bytes per key or ciphertext, and about one more X25519 operation (about 10 ms on a meter chip)
per use. European security agencies (France's ANSSI, Germany's BSI) recommend hybrid during the transition (design
document §7.1).

### How the two halves are combined

**In TLS (X25519MLKEM768):** the key share is the ML-KEM public key followed by the X25519 public key (1,184 + 32 =
1,216 B); the answer is the ML-KEM ciphertext followed by an X25519 public key (1,088 + 32 = 1,120 B). The two shared
secrets are concatenated and fed into TLS's key schedule, which also hashes the whole transcript.

**In our end-to-end handshake (X-Wing):** our KEM is also used outside a transcript (to derive the early keys K_B and
K1, Chapter 10), so it needs a combiner that is safe on its own. We use **X-Wing**, an IETF draft with a published
security analysis for exactly ML-KEM-768 + X25519 ([hkem.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/suite/hkem.py>), `_combine`):

```
 ss = SHA3-256( ss_ML-KEM ‖ ss_X25519 ‖ ct_X25519 ‖ pk_X25519 ‖ "\.//^\" )
```

| Part | Why it is in the hash |
|---|---|
| `ss_ML-KEM`, `ss_X25519` | The two secrets: knowing only one gives nothing |
| `ct_X25519`, `pk_X25519` | Ties the classical half to this exact exchange, so an attacker cannot mix halves from different exchanges |
| `"\.//^\"` | X-Wing's fixed label (it looks like a little X-Wing fighter), so this hash is never confused with any other use of SHA3-256 |

SHA3-256 costs nothing extra: ML-KEM already uses the same Keccak code internally.

---

## 6.8 The design rules that pick an algorithm for each job

Three of the design document's principles (§3) decide which algorithm goes where:

| Rule | Says | Consequence |
|---|---|---|
| **P1, record-now** | Key exchange for recordable traffic is post-quantum today, and hybrid | Hybrid ML-KEM-768 on every TLS hop and in the end-to-end handshake |
| **P2, replaceability** | A key that can **never** be replaced uses the most conservative scheme (hash-based SLH-DSA); a key that **can** be rotated uses the standard lattice scheme (ML-DSA-65) | Policy key: SLH-DSA. Command key: ML-DSA-65 (it can be changed by a new policy) |
| **P3, live-only authentication may be classical** | Authentication checked only at connection time, and replaceable later, may stay classical for now | TLS certificates stay ECDSA P-256 (Chapter 5, §5.10) |

---

## 6.9 Why these parameter sets, and not the others

From the design document §7 (each choice is a "decision record" there, with its trade-offs):

**ML-KEM-768, not 512 or 1024.**

- **512** (category 1) has the smallest safety margin for secrets that must last 15–20 years, and would save only a few
  hundred bytes per handshake. 512 suits only 8-bit chips that cannot afford more; our directly connected devices
  (C2 and up, Chapter 2) can.
- **1024** adds 384 B per key and 480 B per ciphertext and about 60% more cycles, with no need at our threat level.
- 768 is NIST's recommended default, and it is what OpenSSL 3.5 and browsers use.

**ML-DSA-65, not 44 or 87, not Falcon.**

- **44**: 27% fewer bytes and 41% fewer verify cycles, but category 2. Not enough gain once frequent set-points move to
  GRANTs (Chapter 12).
- **87**: 40% more bytes and 73% more verify cycles, with no need.
- **FN-DSA-512 (Falcon)** is "the best future fit": 666-byte signatures and very fast verification. But its standard is
  not final and there is no vetted library in our software stack. It is recorded as a future migration.

**SLH-DSA-SHA2-128s for the policy, not ML-DSA, not 192s, not a stateful scheme.**

- **Not ML-DSA**: rule P2. In this build the policy-signing key can never be replaced (Chapter 13), so it must rest on
  the most conservative assumption available: hash functions only.
- **Not SLH-DSA-192s**: its signature is 16,224 B. Category 3 and 5 variants also need SHA-512, which some meter chips'
  hash hardware does not have. In the full project (Objective 2) a 192s-signed manifest of 16,405 B was **silently
  dropped** by the broker for devices with a 16 KiB packet limit [DOCKER T1]. 128s fits.
- **Not the "f" (fast) variants**: they sign faster, but have larger signatures (17–36 KB) and slower verification.
  Signing is done offline, so its speed does not matter.
- **Not LMS/XMSS** (stateful hash-based signatures): reusing one internal key even once breaks them completely, so the
  signer must never lose track of its state. That needs a hardware security module; it is the right choice for a
  production signing station, too risky for a student-run one.

---

## 6.10 ML-DSA-65 against SLH-DSA: the comparison you asked for

| | **ML-DSA-65** | **SLH-DSA-SHA2-128s** |
|---|---|---|
| Standard | FIPS 204 | FIPS 205 |
| Security rests on | Lattice problems (Module-LWE, Module-SIS): strong, but young | **Hash functions only**: the most conservative choice there is |
| Security category | 3 | 1 |
| Public key | 1,952 B | **32 B** |
| Signature | **3,309 B** | 7,856 B |
| Sign (laptop) [DOCKER] | **0.556 ms** | 167.5 ms |
| Verify (laptop) [DOCKER] | 0.101 ms | 0.164 ms |
| Verify on a 64 MHz Cortex-M4 [ANALYTICAL from LIT] | 38–90 ms | 117 ms |
| Can its key be replaced in our build? | **Yes**: a new signed policy names a new command key | **No**: provisioned into every device, the utility and the broker |
| How often it signs | Every command, GRANT and broadcast: possibly many a day, online | Once per policy release, offline |
| **Used for** | **Commands, GRANTs, demand-response events** | **The policy** |

The pattern: **ML-DSA for the frequent, online, replaceable job; SLH-DSA for the rare, offline, irreplaceable job.**
ML-DSA's faster signing and smaller signature matter for commands. SLH-DSA's slow signing and big signature do not
matter for a policy signed a few times a year, while its conservative security matters a lot for a key that can never
be changed.

---

## 6.11 The burden: what post-quantum protection adds

This is the classical-vs-ours comparison promised in Chapter 1. "Classical" means the same design built with X25519
and ECDSA only [ANALYTICAL unless marked].

### Connection cost (paid once per connection or session)

| What | Classical | Ours (post-quantum) | Added |
|---|---|---|---|
| TLS key shares | 32 + 32 = 64 B | 1,216 + 1,120 = 2,336 B | +2.3 KB |
| TLS handshake | about 2.4 KB | 4,695 B [DOCKER T5] | +2.3 KB |
| End-to-end handshake | about 550 B (X25519 instead of the 4 hybrid objects) | 4,998 B [DOCKER] | +4.4 KB |
| **Cold start (TLS with CONNECT and tickets, + end to end)** | **about 4.5 KB** | **about 11.3 KB** | **+6.7 KB, about 2.5×** |
| Device compute for the cold start (64 MHz) | about 240 ms | about 308 ms [ANALYTICAL from LIT] | about +65 ms, the ML-KEM share (21%) |

### Per-message cost

| Message | Classical | Ours | Added |
|---|---|---|---|
| TELEMETRY | +0 | +0 | **0** |
| ALERT | +73 B | +73 B | **0**: symmetric only (Chapter 4) |
| Command (64 B content) | envelope about 221 B (a 64-byte ECDSA signature) | 3,466 B [DOCKER] | **+3,245 B** (the bigger signature) |
| SETPOINT | 97 B | 97 B | **0**: no signature, thanks to the GRANT |

### Once per policy release

| What | Classical | Ours | Added |
|---|---|---|---|
| The signed policy | about 1.3 KB | 12,194 B [DOCKER] | +10.9 KB (Chapter 2, §2.3) |

**Reading this table:** post-quantum protection roughly doubles the bytes of a **connection** and adds 3.2 KB to each
**command**, and nothing else. That is why the two levers of the design are (1) connecting less often (reconnect
strategy; Objective 3) and (2) signing only what must be signed (the tiers; GRANT + SETPOINT).

---

## 6.12 Is post-quantum cryptography used in the real world today?

Yes, for **key exchange**; much less so for signatures. **(Outside the report**, from public announcements up to
October 2026; check before quoting exact dates.)

| Where | What |
|---|---|
| NIST | FIPS 203, 204 and 205 published in August 2024. A draft transition plan (NIST IR 8547, 2024) proposes deprecating RSA and elliptic-curve cryptography from 2030 and disallowing them from 2035 |
| Web browsers | Chrome (from version 131, late 2024) and other browsers use X25519MLKEM768 by default |
| Operating systems | Apple announced hybrid post-quantum TLS for iOS 26 and macOS 26 (2025) |
| OpenSSL | Version 3.5 (2025): ML-KEM, ML-DSA and SLH-DSA built in; X25519MLKEM768 offered first by default. **Our build uses it** |
| OpenSSH | Version 10 (2025): `mlkem768x25519-sha256` is the default key exchange |
| Cloudflare | Reported that more than two-thirds of human web traffic to it used post-quantum key exchange by April 2026 (second-hand report) |
| Signatures and certificates | Still mostly classical on the public web: post-quantum certificates are large and the ecosystem is not ready, the same reason our hop certificates are still ECDSA |

So our choices follow the industry exactly: **hybrid ML-KEM key exchange now, everywhere; post-quantum signatures where
they protect long-lived authority (commands, the policy); classical certificates for live authentication until
post-quantum certificates become practical.**

---

## 6.13 Connection cost and per-message cost: the post-quantum part

| | Post-quantum objects | Bytes | Paid |
|---|---|---|---|
| **Connection: TLS** | 2 hybrid key shares | 2,336 B of 4,695 B (50%) | Every TLS connection, full or resumed |
| **Connection: end-to-end** | 1 hybrid public key + 3 hybrid ciphertexts | 4,576 B of 4,998 B (92%) | Every new end-to-end session |
| **Per message: TELEMETRY, ALERT, SETPOINT** | none | 0 B | — |
| **Per message: command, GRANT, broadcast** | 1 ML-DSA-65 signature | 3,309 B | Every such message |
| **Per policy release** | 1 SLH-DSA signature + 2 utility public keys | 11,024 B of 12,194 B (90%) | Once per policy, per device |

---

## 6.14 New words in this chapter

| Word | Meaning |
|---|---|
| Qubit | The quantum version of a bit; can be in a blend of 0 and 1 |
| Superposition / entanglement / interference | A blend of values / linked qubits / waves adding up or cancelling, used to make right answers stand out |
| CRQC | Cryptographically relevant quantum computer: one big enough to break today's public-key cryptography |
| Shor's algorithm | Quantum algorithm that breaks RSA, X25519, ECDH and ECDSA |
| Grover's algorithm | Quantum search: square-root speed-up; 256-bit keys keep about 128-bit strength |
| Mosca's rule | If x (years secure) + y (years to migrate) > z (years to a CRQC), you are already late |
| NIST | The US standards institute that ran the post-quantum competition (2016–2024) |
| FIPS 203 / 204 / 205 | The standards for ML-KEM / ML-DSA / SLH-DSA (August 2024) |
| Lattice cryptography | Cryptography based on noisy linear equations (LWE) |
| LWE / Module-LWE | Learning With Errors: solving linear equations with small random errors; hard even for quantum computers |
| Hash-based signature | A signature built from hash functions only (SLH-DSA) |
| Stateful signature (LMS, XMSS) | A hash-based signature whose signer must never reuse its internal state |
| Security category (1, 3, 5) | NIST's strength rating: as hard as breaking AES-128, -192, -256 |
| FN-DSA (Falcon) | A future NIST signature standard with small signatures; not final yet |
| HQC | A code-based KEM chosen by NIST in 2025 as a backup |
| Hybrid | Using a classical and a post-quantum algorithm together; an attacker must break both |
| X-Wing | The hybrid KEM combiner we use end to end (ML-KEM-768 + X25519, joined with SHA3-256) |
| KyberSlash | Timing leaks found in 2024 in some Kyber implementations |
| SIKE | A post-quantum candidate broken in 2022 by a classical attack |
| Replaceability rule (P2) | Irreplaceable keys get the most conservative scheme; replaceable ones the standard lattice scheme |

---

## 6.15 Check yourself

Try to answer each one out loud before you read the answers below.

1. Is a quantum computer a faster version of an ordinary computer? What is it good at?
2. Which of these does a CRQC break: X25519, ECDSA, AES-256, SHA-256, HMAC, ML-KEM? Why the difference?
3. Why does Grover's algorithm not force us to change AES-256 or our 16-byte tags?
4. Explain "record now, decrypt later". Why does it force post-quantum **key exchange** today?
5. Signatures cannot be "recorded and broken later". So why must a meter installed today check post-quantum signatures?
6. Explain Mosca's rule with smart-meter numbers.
7. Name the three NIST standards, their old names, and their jobs.
8. In one sentence each: why are lattice keys kilobytes, and why is an SLH-DSA signature 7,856 bytes?
9. Which is faster on a meter chip, ML-KEM-768 or ECDSA verification? What is the real cost of post-quantum key
   exchange?
10. What is hybrid cryptography, and what does it protect against that ML-KEM alone does not?
11. What goes into the X-Wing hash, and why the X25519 ciphertext and public key?
12. Why ML-KEM-768 and not 512 or 1024?
13. Why does the policy use SLH-DSA and commands ML-DSA-65?
14. Why not SLH-DSA-192s for the policy?
15. What does post-quantum protection add to a cold start, and to each kind of message?
16. Is post-quantum cryptography actually used today? Where?

### Answers

1. No. It is dramatically better only for a few problems with a hidden regular structure, such as finding the period
   behind factoring and discrete logarithms, which is exactly what today's public-key cryptography relies on.
2. It breaks X25519 and ECDSA (Shor). AES-256, SHA-256 and HMAC stay safe (only Grover applies), and ML-KEM is designed
   to resist both. Shor needs the hidden periodic structure that RSA and elliptic curves have; symmetric primitives and
   lattices do not have it.
3. Grover only takes a square root of the search: a 256-bit key still needs about 2¹²⁸ steps, and those steps cannot be
   spread efficiently over many machines. Tags and MACs keep their sizes.
4. An attacker stores today's encrypted traffic and decrypts it once a CRQC exists by breaking the recorded key
   exchange. Traffic that must still be secret then must use post-quantum key exchange from the start.
5. Forgery works live: the meter will still be accepting commands in 15–20 years, when a CRQC may exist. If it checks
   only ECDSA, an attacker then could forge commands to it. It must ship with post-quantum checking.
6. x (years the device must stay secure) is 15–20; y (years to migrate a fleet) is several; if x + y is larger than z
   (years to a CRQC), we are already late. For meters it is.
7. FIPS 203 ML-KEM (Kyber), key encapsulation; FIPS 204 ML-DSA (Dilithium), signatures; FIPS 205 SLH-DSA (SPHINCS+),
   hash-based signatures.
8. Lattice keys are big tables of noisy equations, and the hardness needs many numbers. An SLH-DSA signature must carry
   revealed one-time secrets plus the hash paths up through its trees.
9. ML-KEM-768: about 0.7 M cycles per operation against 4.5 M for an ECDSA verify. The real cost of post-quantum key
   exchange is bytes, not compute.
10. Using a classical and a post-quantum algorithm together so that an attacker must break both. It protects against
    a classical flaw being found in the young ML-KEM.
11. Both shared secrets, the X25519 ciphertext and public key, and a fixed label. The X25519 values tie the classical half
    to this exact exchange, so halves from different exchanges cannot be mixed.
12. 512 has the smallest margin for secrets that must last 15–20 years, for only a few hundred bytes saved; 1024 costs
    384–480 B more per object and 60% more cycles for no need. 768 is NIST's recommended default.
13. Rule P2: the policy key cannot be replaced in this build and signs rarely and offline, so it gets the most
    conservative scheme (hash-only), whose slow signing and big signature do not matter. The command key can be rotated
    through a new policy and signs often and online, so it gets the faster lattice scheme with smaller signatures.
14. Its 16,224-byte signature makes artifacts too big for devices with small packet limits (a 16,405-byte manifest was
    silently dropped), its verification is slower, and category 3 and 5 variants need SHA-512, which some meter hash
    hardware lacks.
15. A cold start goes from about 4.5 KB to about 11.3 KB (+6.7 KB) and about +65 ms of meter compute. TELEMETRY, ALERT
    and SETPOINT add nothing; each command, GRANT or broadcast adds about 3.2 KB for the bigger signature.
16. Yes, for key exchange: browsers (X25519MLKEM768 by default), OpenSSL 3.5, OpenSSH 10, Apple's systems, and most of
    the web traffic through Cloudflare. Post-quantum signatures and certificates are not yet widely deployed. (Outside
    the report.)

---

**Next: [Chapter 7, the problem, our approach and the objectives](Chapter-07-Problem-Approach-and-Objectives.md).**
What is missing in usual MQTT security, our approach on one page, what our design is built from, the problem
statement, the three objectives, and why Objective 1 comes first.
