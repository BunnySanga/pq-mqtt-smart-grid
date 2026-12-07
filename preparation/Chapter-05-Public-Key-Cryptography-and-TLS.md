# Chapter 5: Public-Key Cryptography and TLS 1.3

> **Scope checked 2026-12-03.** Objective 1 explanations and measured results below describe the standalone
> baseline. For the full project's implemented stateful Objective 3 recovery, use
> [the current contract](../docs/STATEFUL-PASR.md) and [file/evidence status](../CLAUDE.md).
> Earlier TLS lifetimes and performance figures are observations from that baseline, not universal guarantees.


**Goal of this chapter.** After this chapter you can explain:

- how two sides that have never met agree on a secret key over a network anyone can listen to;
- the three public-key tools: **key exchange**, the **KEM**, and the **digital signature**, and what each one proves;
- what a **certificate** is, and why our devices do not check certificate dates;
- the **TLS 1.3** handshake, message by message, as it runs on every hop of our system;
- what that handshake costs in bytes, and where those bytes go.

This chapter still uses the classical algorithms (X25519, ECDSA) as the main examples, because they are the easiest
way to learn the ideas. Chapter 6 explains why quantum computers break them and what replaces them. The post-quantum
algorithms do the **same jobs**; only their sizes and inner workings differ.

**Reading time:** about 50 minutes. No maths. New words are in **bold** the first time and collected in the word list
at the end.

**Where the facts come from:** the design document BalaMP-Master.md (§4.5, §6.1–§6.2, §7.1–§7.7, §8, §22.1), the
report's Table 2.1 of algorithm sizes, and the code:
[pqgrid/suite/hkem.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/suite/hkem.py>),
[pqgrid/suite/sig.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/suite/sig.py>),
[pqgrid/mqtt/tls.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/mqtt/tls.py>),
[pqgrid/mqtt/pki.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/mqtt/pki.py>) and
[pqgrid/mqtt/broker.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/mqtt/broker.py>). TLS sizes marked [DOCKER T5] come from the full
project's testbed, which used the same TLS setup as this build.

---

## 5.1 The problem: a secret over an open line

Chapter 4 ended with a question: symmetric cryptography needs both sides to hold the **same** secret key, but how do
they get it? The meter and the utility have never met, and every byte between them can be read by anyone on the path.

Sending the key would be useless: an eavesdropper would copy it. For centuries this was solved by couriers carrying
keys by hand. In 1976, Whitfield Diffie and Martin Hellman published a way to do it over an open line. Their idea, and
the ones that followed it, are called **public-key cryptography** (or asymmetric cryptography).

---

## 5.2 Key pairs: a padlock and its key

In public-key cryptography each party has a **key pair**:

- a **public key**, which it can give to anyone;
- a **private key**, which it never shows anybody.

The two are mathematically linked, but nobody can work out the private key from the public one (on an ordinary
computer).

**The padlock picture:** the public key is an open padlock. You can hand out thousands of copies. Anyone can snap one
shut on a box. Only you, with the private key, can open it again.

The three tools below all use key pairs, for three different jobs:

| Tool | Job | Classical example | Post-quantum example (Chapter 6) |
|---|---|---|---|
| Key exchange | Two sides agree on a fresh shared secret | X25519 | — (post-quantum key agreement comes as a KEM) |
| KEM | One side sends the other a fresh secret that only the other can open | X25519 used as a KEM | ML-KEM-768 |
| Digital signature | Prove who wrote a message, to anyone | ECDSA P-256 | ML-DSA-65, SLH-DSA |

---

## 5.3 Key exchange: X25519

**The paint picture.** Alice and Bob agree in public on a common colour, say yellow. Each secretly picks a private
colour: Alice red, Bob blue. Each mixes their private colour into yellow and sends the mixture in public (orange from
Alice, green from Bob). Each then adds their own private colour to the mixture they received. Alice gets
yellow + blue + red; Bob gets yellow + red + blue: **the same brown**. An eavesdropper saw yellow, orange and green,
but cannot "un-mix" paint to get red or blue, so cannot make the brown.

**X25519** is the modern version of this, using arithmetic on an elliptic curve instead of paint:

| Item | Size |
|---|---|
| Private key | 32 B (random) |
| Public key (the "mixture" you send) | 32 B |
| Shared secret (the "brown") | 32 B |

It is fast and tiny, and it is the classical half of every hybrid key exchange in our project (Chapter 6).

### Ephemeral keys and forward secrecy

A key pair made fresh for one conversation and thrown away right after is **ephemeral**. A key pair kept for years
(like the utility's) is **static** (or long-term).

If both sides use ephemeral keys and delete them afterwards, then even an attacker who later steals every long-term key
cannot rebuild the old shared secrets: the ephemeral private keys no longer exist anywhere. This property is called
**forward secrecy**. It is why TLS 1.3 uses ephemeral key exchange in every handshake, and why our end-to-end handshake
also has an ephemeral key pair (Chapter 10).

---

## 5.4 The KEM: a secret in a locked box

A **KEM** (key encapsulation mechanism) is a slightly different shape of the same idea. It has three steps:

```
 KeyGen()            → (public key pk, private key sk)       the receiver does this once
 Encaps(pk)          → (shared secret ss, ciphertext ct)     the sender: makes a fresh random secret,
                                                             locks it in a box with the receiver's padlock
 Decaps(sk, ct)      → ss                                     the receiver: opens the box with the private key
```

The sender sends only `ct` (the locked box). Both now hold the same `ss`. Nobody else can open the box.

**Why KEMs matter for us:**

1. **Post-quantum key agreement comes as KEMs.** NIST's post-quantum standard for this job, **ML-KEM**, is a KEM. So
   every post-quantum handshake, TLS and ours, is built from KEMs.
2. **X25519 can be used as a KEM too.** The sender makes an ephemeral X25519 key pair, combines it with the receiver's
   public key, and sends its ephemeral public key (32 B) as the "ciphertext". This is how our hybrid KEM combines the
   two (Chapter 6).
3. **A KEM also proves identity.** If I encapsulate a secret to **your** public key, only you can recover it. If you
   then prove you know the secret (with a MAC over the conversation), you have proved you hold your private key,
   **without signing anything**. This is exactly how our end-to-end handshake proves both the device and the utility
   (Chapter 10); our design took this idea from its base paper (Chapter 7).

| KEM | Public key | Ciphertext | Shared secret |
|---|---|---|---|
| X25519 (used as a KEM) | 32 B | 32 B | 32 B |
| ML-KEM-768 | 1,184 B | 1,088 B | 32 B |
| Our hybrid (X-Wing: ML-KEM-768 + X25519) | **1,216 B** | **1,120 B** | 32 B |

ML-KEM has one more property worth knowing: **implicit rejection**. If the ciphertext was tampered with, decapsulation
does not report an error; it returns a random-looking wrong secret. The tampering is then caught one step later,
when a MAC or AEAD tag made with that secret fails to check. An attacker learns nothing from the failure.

---

## 5.5 Digital signatures: a seal anyone can check

A **digital signature** works the other way round from a padlock:

```
 Sign(private key, message)            → signature           only the key owner can do this
 Verify(public key, message, sig)      → yes / no            anyone with the public key can do this
```

**The official-stamp picture:** a signature is like a government office's rubber stamp. Only the office holds the
stamp; anyone who has seen the stamp's pattern can check a document. Change one word of the document after stamping,
and the stamp no longer matches.

### Signature vs MAC: why commands are signed

Chapter 4's MAC also proves a message is genuine. So why do we need signatures at all? Because of **who** can make one:

| | MAC | Signature |
|---|---|---|
| Who can **make** a valid one | Everyone who holds the shared key | Only the holder of the private key |
| Who can **check** it | Everyone who holds the shared key | Everyone who has the public key |
| So a checker can also forge? | **Yes** | **No** |

A command protected only by the session's AEAD could be forged by anyone holding that session's keys: a hacked utility
front-end server, or someone who stole a session key. A command signed with the utility's **command key** can be made
only by whoever holds that one private key, which in production sits in a separate, hardened signing service (Chapter
8). Every device can check commands, but no device can make one. That is exactly the property a command needs, and the
reason the CONTROL tier carries a signature (Chapter 12).

Signatures also give **non-repudiation**: the utility cannot later deny having issued a command it signed, which helps
audits.

### The signatures in our project

| Algorithm | Public key | Signature | Signs what | Signed by |
|---|---|---|---|---|
| ECDSA P-256 | 64 B | 64 B (about 71 B in TLS's DER format) | TLS handshakes (CertificateVerify) and certificates | The broker, devices, utility, CA |
| **ML-DSA-65** | 1,952 B | **3,309 B** | Commands, GRANTs, demand-response events | The utility's command key |
| **SLH-DSA-SHA2-128s** | 32 B | **7,856 B** | The policy | The offline policy signer |

Chapter 6 explains why the two post-quantum signatures are so much larger, and why each was chosen for its job.

---

## 5.6 Certificates: whose public key is this?

Public keys solve the eavesdropper problem, but open a new one. When the broker sends its public key, how does the
meter know it really is the broker's, and not an attacker's who sits in the middle and sends **its own** key?

The answer is a **certificate**: a small document that says "this public key belongs to this name", signed by a
**certificate authority (CA)** that everyone trusts.

```
 ┌──────────────────────────── certificate ───────────────────────────┐
 │ name:        meter-0001                                            │
 │ public key:  (an ECDSA P-256 key)                                  │
 │ valid from … until …                                               │
 │ allowed use: client authentication                                 │
 │ CA's signature over all of the above                               │
 └────────────────────────────────────────────────────────────────────┘
```

Each side checks the other's certificate against the CA's public key, which it already holds. This is called the
**chain of trust**: you trust the CA, the CA vouches for the key, so you trust the key.

### Our certificates (design document §4.5; [pki.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/mqtt/pki.py>))

| Certificate | Algorithm | Name | Lifetime | Notes |
|---|---|---|---|---|
| CA | ECDSA P-256, self-signed | `pqgrid-ca` | 10 years | Kept offline in production. Its certificate is **pinned** in the signed policy (`ca_set`) |
| Broker | ECDSA P-256 | The broker's host name (in the SAN field) | Normal (e.g. about 2 years) | Rotated while two CAs overlap |
| Device | ECDSA P-256 | `CN = device ID`, e.g. `meter-0001` | **Never expires** (`99991231235959Z`) | The broker uses this name as the MQTT user name |
| Utility | ECDSA P-256 | `CN = utility` | Normal | |

A leaf certificate (broker or device) is **394–426 bytes** [DOCKER]. Both sides send one in every full TLS handshake.

**Pinned** means the device does not trust the long list of public CAs that a web browser trusts. It trusts only the
CA certificates listed in its installed, signed policy ([tls.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/mqtt/tls.py>),
`device_context_from_policy`). A new CA can be introduced later through a new signed policy (Chapter 13).

### The certificate-date problem, and our answer

Certificates have validity dates, and a normal TLS client refuses one that is "not yet valid" or "expired". That
assumes the client knows the date. Many meters do **not**: they have no battery-backed clock, so after a power cut
their clock may restart at 1 January 1970.

The full project's testbed showed what happens [DOCKER T4]:

| Case | Result |
|---|---|
| Normal device, correct clock | Connected |
| Device clock reset to 1970 | `certificate verify failed: certificate is not yet valid` |
| Same 1970 clock, date checks switched off | **Connected** |
| Device clock 3 years ahead | `certificate has expired` |
| Device certificate expired while the device was offline | The broker refuses it |
| Device certificate valid until 9999-12-31 | **Connected** |

This creates a **deadlock**: the device's clock is corrected by authenticated time from the utility, inside the
end-to-end handshake (Chapter 10), but that handshake runs only after TLS succeeds, and TLS fails because of the wrong
clock. So the design breaks the loop (§8.8):

1. **Devices do not check certificate dates.** They still check the chain to the pinned CA and the broker's name.
2. **Device certificates never expire.** A device that was offline for months is not locked out by its own
   certificate. A device is cut off by **revoking** it in the utility's registry, which removes its ACL block.
3. **The broker checks dates normally.** Its clock is trusted.

**The trade-off, stated honestly:** if the CA's private key were stolen, an expiry date would not limit the damage on
devices. This is covered by keeping the CA key offline, by pinning, and by being able to roll over to a new CA through
a signed policy.

---

## 5.7 The TLS 1.3 handshake, message by message

**TLS 1.3** (RFC 8446, 2018) is the protocol that protects every hop in our system: device ↔ broker and
utility ↔ broker. In our setup both sides present certificates (**mutual TLS**), and the key exchange is the hybrid
group **X25519MLKEM768**.

```
 device (client)                                                  broker (server)

 ClientHello: random, cipher suites, supported groups,
   key_share = X25519MLKEM768 (1,216 B)            ─────────────►
                                                   ◄─────────────  ServerHello: random, chosen suite,
                                                                     key_share (1,120 B)
                         ── both sides now compute the shared secret; everything below is encrypted ──
                                                   ◄─────────────  EncryptedExtensions
                                                   ◄─────────────  CertificateRequest ("send me yours")
                                                   ◄─────────────  Certificate (the broker's, about 400 B)
                                                   ◄─────────────  CertificateVerify (ECDSA signature over
                                                                     the transcript)
                                                   ◄─────────────  Finished (MAC over the transcript)
 Certificate (the device's, about 400 B)           ─────────────►
 CertificateVerify (ECDSA signature)               ─────────────►
 Finished                                          ─────────────►
 MQTT CONNECT (application data)                   ─────────────►
                                                   ◄─────────────  NewSessionTicket × 2, MQTT CONNACK
```

What each step does, in plain words:

| Message | What it does |
|---|---|
| ClientHello | "Here are the algorithms I support, and my half of the key exchange" (the hybrid key share: an ML-KEM-768 public key plus an X25519 public key) |
| ServerHello | "Here is my choice, and my half" (an ML-KEM-768 ciphertext plus an X25519 public key). Both sides can now compute the shared secret |
| EncryptedExtensions | Remaining settings, now already encrypted |
| CertificateRequest | The broker asks the device for its certificate (mutual TLS) |
| Certificate + CertificateVerify | "This is my certificate, and here is a signature over everything said so far, made with the matching private key." This proves the sender holds the private key of the certificate, **for this very conversation** |
| Finished | A MAC over the whole transcript with keys from the shared secret: proves nobody changed any earlier message |

Some things worth noticing:

- **One round trip.** The client sends its key share in the very first message, so the handshake needs only one round
  trip before data can flow. TLS 1.2 needed two.
- **Certificates travel encrypted.** An eavesdropper does not even see which device is connecting.
- **The transcript is signed and MACed.** Changing any message (for example, removing the hybrid group from the
  ClientHello to force a classical one) makes CertificateVerify and Finished fail.
- **Session tickets.** After the handshake the broker sends two **NewSessionTicket** messages. A ticket lets the device
  reconnect later with a cheaper handshake (§5.8).

### The cipher suite

The **cipher suite** names the AEAD and hash TLS uses for the records. Our broker accepts both
`TLS_AES_256_GCM_SHA384` and `TLS_CHACHA20_POLY1305_SHA256`. In our Python build every connection uses the library
default, AES-256-GCM, because Python's `ssl` module cannot choose TLS 1.3 suites. In the design a device's own TLS
library would offer only its class's suite (Chapter 4, §4.6).

---

## 5.8 Resumption: a cheaper reconnect

In the historical experiment, a device with a still-valid **two-hour TLS ticket** (7,200 s [DOCKER T2]) could **resume**: it sends the
ticket back in its ClientHello, and both sides skip the certificates and signatures. Two points matter:

- Our resumption mode is **psk_dhe_ke**: it still runs a fresh hybrid key exchange. So a resumed connection is still
  post-quantum and still has forward secrecy. It saves the certificates and the ECDSA signatures, not the key shares.
- OpenSSL puts the device's certificate **inside** the ticket, so the ticket itself is a few hundred bytes.

| TLS handshake | Bytes [DOCKER T5] |
|---|---|
| Full handshake only | **4,695 B** |
| Full + MQTT CONNECT/CONNACK + two tickets | **6,262 B** |
| Resumed handshake only | **3,613 B** |
| Resumed + CONNECT/CONNACK + new tickets | **4,438 B** |

After that ticket expires, full TLS is required. TLS resumption belongs to each broker-facing hop. Current
Objective 3 coordinates this standard mechanism with independent stateful E2E recovery; MQTT session persistence
is a third, separate kind of state. Offline duration alone does not establish eligibility.

---

## 5.9 Hybrid-only, TLS 1.3-only: closing the back doors

A default TLS server is polite: if a client offers only classical X25519, it accepts that. For us that would be a
hole: a device with an old or misconfigured TLS library (or an attacker's own client) could connect with classical key
exchange only, and its recorded traffic could later be decrypted by a quantum computer. That is a **downgrade**: a
weaker option is used although a stronger one exists. (An attacker who edits a normal device's ClientHello on the way
is caught by TLS 1.3 itself: the transcript, which both sides sign and MAC, would no longer match. The danger is a
client that never offered the hybrid group in the first place.)

So the broker is **pinned**: its OpenSSL configuration offers and accepts only the hybrid groups
`X25519MLKEM768:SecP256r1MLKEM768`, and only TLS 1.3 ([broker.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/mqtt/broker.py>),
`hybrid_openssl_cnf`). Python's `ssl` module cannot choose TLS 1.3 groups, so the pin at the broker is what enforces
it; OpenSSL 3.5 already offers X25519MLKEM768 first by default.

The live checks [DOCKER, `results/objective1.md`, N3]:

| TLS client | Result at our broker |
|---|---|
| A normal device | `Negotiated TLS1.3 group: X25519MLKEM768` |
| A client offering **only** classical X25519 | Refused: `alert handshake failure` |
| A client offering only TLS 1.2 | Refused: `alert protocol version` |

**Why TLS 1.2 must be refused too:** in TLS 1.2 there are no hybrid ML-KEM groups at all, and the full project's
testbed showed that a TLS 1.2 listener falls back to a classical key exchange even with the hybrid pin set [DOCKER T7].
So every listener is TLS 1.3 only, and the configuration validator refuses any other setting (Chapter 3, §3.11).

---

## 5.10 Byte by byte: where the 4,695 bytes of a TLS handshake go

The total is measured [DOCKER T5]. The split below is worked out from the message formats and the measured parts
[ANALYTICAL]:

| Part | Bytes | Share | Why it is there |
|---|---|---|---|
| Client key share: ML-KEM-768 public key 1,184 + X25519 public key 32 | 1,216 | 26% | The device's half of the hybrid key exchange |
| Server key share: ML-KEM-768 ciphertext 1,088 + X25519 public key 32 | 1,120 | 24% | The broker's half |
| Two leaf certificates (broker and device) | about 800–850 | about 18% | Prove whose keys these are (394–426 B each) |
| Everything else: the other hello fields (randoms, suites, extensions), two CertificateVerify signatures (about 70 B each), two Finished MACs, the certificate request, record headers | about 1,500 | about 32% | |
| **Total** | **4,695** | | |

**Half of a TLS handshake is the two hybrid key shares.** With classical X25519 alone, the key shares would be
32 + 32 = 64 B instead of 2,336 B, so the handshake would be about **2.3 KB smaller** [DOCKER T5].

**The +1,567 B to reach 6,262 B** are the MQTT CONNECT and CONNACK (a few hundred bytes with their TLS records) and,
above all, the two session tickets, which carry the device's certificate.

**Why not post-quantum certificates too?** They exist (ML-DSA certificates), and the full project measured them
[DOCKER]:

| Certificates | Leaf certificate | Full handshake | Resumed handshake |
|---|---|---|---|
| **ECDSA P-256 (our choice)** | 394 B | **4,695 B** | 3,613 B |
| ML-DSA-44 | 3,991 B | 23,809 B | 7,213 B |
| ML-DSA-65 | 5,520 B | 31,702 B | 8,749 B |

At 20 kbit/s, 23.8 KB takes about 9.5 s just to send [ANALYTICAL]. And there is a principled reason to keep ECDSA
for now (design principle P3, Chapter 8): certificates are checked **live**, at connection time. A future quantum
computer cannot go back and fake a handshake that already happened. What it **can** do is decrypt recorded traffic,
and that is prevented by the hybrid key exchange. So the key exchange must be post-quantum **today**; the
certificates must be replaced **before** quantum computers arrive, which the signed policy's CA set allows.

---

## 5.11 Connection cost and per-message cost: the public-key part

### Connection cost

| What | Bytes | Device compute on a 64 MHz Cortex-M4 [ANALYTICAL from LIT] |
|---|---|---|
| TLS full handshake (hybrid, mutual ECDSA) | 4,695 B (6,262 B with CONNECT and tickets) [DOCKER T5] | 13.9 M cycles, about 217 ms |
| TLS resumed (still hybrid) | 3,613 B (4,438 B) [DOCKER T5] | 2.6 M cycles, about 41 ms |
| Our end-to-end handshake (Chapter 10) | 4,998 B [DOCKER] | 5.8 M cycles, about 91 ms |
| **Cold start: both together** | about 11.3 KB plus wrapping | **19.7 M cycles, about 308 ms** |

Where the device's public-key time goes in a cold start (design document §22.1): **ML-KEM 21%, X25519 22%,
ECDSA 57%**. The classical ECDSA certificate checks and signatures are the largest compute cost, not the post-quantum
parts. Hardware ECC accelerators, present on some meter chips, reduce it.

### Per-message cost

| Message | Public-key cryptography in it | Bytes added | Device compute [ANALYTICAL from LIT] |
|---|---|---|---|
| TELEMETRY, ALERT, SETPOINT | **None**: only symmetric (Chapter 4) | 0 public-key bytes | microseconds |
| Command or GRANT | One ML-DSA-65 signature | **3,309 B** | verify 2.4–5.7 M cycles: 38–90 ms at 64 MHz |
| Demand-response event | One ML-DSA-65 signature | 3,309 B | the same |

This is the one place where public-key cryptography is paid **per message**, and it is why Objective 1 signs only
CONTROL messages. Chapter 12 shows how GRANT + SETPOINT avoids paying it for frequent set-points.

---

## 5.12 Where this lives in the code

| What | Where |
|---|---|
| The hybrid KEM: KeyGen, Encaps, Decaps (ML-KEM-768 + X25519, X-Wing combiner) | [pqgrid/suite/hkem.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/suite/hkem.py>) |
| ML-DSA-65 sign and verify; SLH-DSA-SHA2-128s verify (through OpenSSL 3.5) | [pqgrid/suite/sig.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/suite/sig.py>) |
| TLS contexts: TLS 1.3 minimum, pinned CA set, no date check on devices | [pqgrid/mqtt/tls.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/mqtt/tls.py>) |
| The ECDSA P-256 CA, broker and device certificates | [pqgrid/mqtt/pki.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/mqtt/pki.py>) |
| The broker's hybrid-only OpenSSL configuration | [pqgrid/mqtt/broker.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/mqtt/broker.py>), `hybrid_openssl_cnf` |
| TLS session reuse on the device | [pqgrid/mqtt/device_node.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/mqtt/device_node.py>), `_Client` |

The algorithms themselves come from the `cryptography` library (ML-KEM, ML-DSA, X25519, ECDSA) and from OpenSSL 3.5
(TLS, and SLH-DSA, which `cryptography` does not provide yet).

---

## 5.13 New words in this chapter

| Word | Meaning |
|---|---|
| Public-key (asymmetric) cryptography | Cryptography with key pairs: a public key and a private key |
| Key pair | A public key (shared with anyone) and its private key (kept secret) |
| Key exchange | Two sides agree on a shared secret over an open line (e.g. X25519) |
| X25519 | Classical elliptic-curve key exchange with 32-byte keys |
| Ephemeral key | A key pair made for one conversation and then deleted |
| Static (long-term) key | A key pair kept for a long time |
| Forward secrecy | Stealing long-term keys later does not reveal past conversations |
| KEM | Key encapsulation mechanism: KeyGen, Encaps (lock a fresh secret in a box), Decaps (open it) |
| Ciphertext (of a KEM) | The "locked box" that carries the encapsulated secret |
| Implicit rejection | ML-KEM returns a wrong random secret instead of an error for a tampered ciphertext |
| Digital signature | Proof, checkable by anyone with the public key, that the private-key holder approved a message |
| Non-repudiation | The signer cannot later deny having signed |
| ECDSA P-256 | Classical elliptic-curve signature; 64-byte signatures |
| Certificate | A CA-signed statement "this public key belongs to this name" |
| Certificate authority (CA) | The trusted party that signs certificates |
| Chain of trust | Trust in the CA extends to the keys it certifies |
| Pinning | Trusting only specific CA certificates, here those in the signed policy |
| Mutual TLS | Both sides present certificates |
| TLS 1.3 | The current TLS version (RFC 8446); one round trip; certificates encrypted |
| ClientHello / ServerHello | The first two TLS messages, carrying the key shares |
| Key share | One side's half of the TLS key exchange |
| CertificateVerify | A signature over the handshake so far, proving possession of the certificate's private key |
| Finished | A MAC over the whole handshake transcript |
| Cipher suite | The AEAD and hash TLS uses for records |
| X25519MLKEM768 | The hybrid TLS key-exchange group: ML-KEM-768 + X25519 |
| Session ticket / resumption | A token for a cheaper reconnect; psk_dhe_ke still does a fresh key exchange |
| Downgrade | Forcing a weaker option than both sides support |
| Group pin | A server setting that accepts only the listed key-exchange groups |

---

## 5.14 Check yourself

Try to answer each one out loud before you read the answers below.

1. Why can't the meter and the utility simply send each other a symmetric key?
2. Explain key exchange with the paint picture. What does the eavesdropper see, and why can't they get the secret?
3. What is forward secrecy, and what gives it?
4. What are the three steps of a KEM? How can a KEM prove who you are without a signature?
5. Why do commands carry a signature when they are already sealed with an AEAD?
6. What does a certificate say, and who signs it? What does "pinned" mean for our devices?
7. Why do our devices skip certificate date checks, and why do device certificates never expire? What is the
   trade-off?
8. Walk through the TLS 1.3 handshake. Which message proves the broker holds its certificate's private key?
9. Why is a resumed TLS connection still post-quantum?
10. What did the N3 test show, and why does the broker refuse TLS 1.2?
11. Where do the 4,695 bytes of a TLS handshake go? How much smaller would classical TLS be?
12. Why are our certificates still classical ECDSA, and why is that acceptable for now?
13. Which part of a cold start costs the device the most compute?
14. Which messages pay public-key cryptography per message, and how much?

### Answers

1. Every byte on the path can be read, so a key sent in the open would be copied by any eavesdropper.
2. Both agree on a common colour; each adds a private colour and sends the mixture; each adds its private colour to the
   other's mixture and gets the same final colour. The eavesdropper sees the common colour and the two mixtures but
   cannot "un-mix" them, so cannot get either private colour or the final one.
3. Past conversations stay secret even if long-term keys are stolen later. It comes from ephemeral key pairs that are
   deleted after use.
4. KeyGen (make a key pair), Encaps (make a fresh secret and lock it to a public key, giving a ciphertext), Decaps (open
   the ciphertext with the private key). If I encapsulate to your public key and you then show, with a MAC, that you
   know the secret, you have proved you hold the private key.
5. Anyone holding the session keys could forge an AEAD-sealed command (a hacked front-end, a stolen session key). A
   signature can be made only with the utility's command key, yet every device can check it.
6. "This public key belongs to this name", signed by the CA. Pinned: the device trusts only the CA certificates listed
   in its installed signed policy, nothing else.
7. Many devices lose the date after a power cut, and the date is corrected only by the end-to-end handshake, which runs
   after TLS: a deadlock. Skipping date checks (chain and name are still checked) and non-expiring device certificates
   break it; devices are cut off by revocation in the registry and ACL. Trade-off: a stolen CA key is not limited by
   expiry on devices; covered by an offline CA, pinning and CA roll-over through the signed policy.
8. ClientHello (key share) → ServerHello (key share) → encrypted: EncryptedExtensions, CertificateRequest, Certificate,
   CertificateVerify, Finished → client Certificate, CertificateVerify, Finished. The broker's CertificateVerify, a
   signature over the transcript with its private key.
9. It uses psk_dhe_ke: a fresh hybrid X25519MLKEM768 key exchange runs in every resumed handshake too; only the
   certificates and signatures are skipped.
10. A normal client negotiates X25519MLKEM768; a classical-only client gets `handshake failure`; a TLS 1.2-only client
    gets `protocol version`. TLS 1.2 has no hybrid groups and falls back to classical key exchange even with the pin.
11. Client key share 1,216 B and server key share 1,120 B (half), two certificates about 0.8 KB, everything else about
    1.5 KB. About 2.3 KB smaller with classical X25519 only.
12. Certificates are checked live, so a future quantum computer cannot fake a past handshake; recorded traffic is
    protected by the hybrid key exchange. ML-DSA certificates would make the handshake 5–7 times larger (23.8–31.7 KB).
    The CA set can be replaced through a signed policy before quantum computers arrive.
13. ECDSA: 57% of the cold start's public-key cycles (X25519 22%, ML-KEM 21%).
14. Commands, GRANTs and demand-response events: one 3,309-byte ML-DSA-65 signature each, and 38–90 ms of verification
    on a 64 MHz chip. Telemetry, alerts and set-points carry none.

---

**Next: [Chapter 6, the quantum threat and post-quantum cryptography](Chapter-06-Quantum-Threat-and-PQC.md).** What a
quantum computer breaks and what it does not, the new NIST algorithms, why we combine old and new (hybrid), and the
full cost comparison between classical and post-quantum.
