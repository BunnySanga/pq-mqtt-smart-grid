# Chapter 4: Symmetric Cryptography

> **Scope checked 2026-12-03.** Objective 1 explanations and measured results below describe the standalone
> baseline. For the full project's implemented stateful Objective 3 recovery, use
> [the current contract](../docs/STATEFUL-PASR.md) and [file/evidence status](../CLAUDE.md).
> Earlier TLS lifetimes and performance figures are observations from that baseline, not universal guarantees.


**Goal of this chapter.** After this chapter you can explain the tools that protect every message **after** the
handshake:

- the difference between keeping a message secret and keeping it unchanged;
- hashes (SHA-256), MACs (HMAC-SHA-256) and AEAD (AES-256-GCM, ChaCha20-Poly1305);
- nonces, and why one must never repeat;
- how many separate keys come out of one shared secret (HKDF);
- sequence numbers, and how a receiver refuses a replayed message;
- why all of this stays safe against quantum computers, so it does **not** grow in the post-quantum world.

That last point answers your question after Chapter 1 ("post-quantum objects are 37× and 52× bigger, so how can an
alert add only 73 bytes?"). Once you finish this chapter, the answer will be obvious.

**Reading time:** about 50 minutes. No maths beyond counting bytes. New words are in **bold** the first time and
collected in the word list at the end.

**Where the facts come from:** the design document BalaMP-Master.md (§6.5–§6.8, §7.8–§7.11, §9.5–§9.7) and the code:
[pqgrid/suite/aead.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/suite/aead.py>),
[pqgrid/suite/kdf.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/suite/kdf.py>),
[pqgrid/e2e/keys.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/e2e/keys.py>),
[pqgrid/e2e/replay.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/e2e/replay.py>),
[pqgrid/e2e/envelopes.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/e2e/envelopes.py>) and
[pqgrid/wire.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/wire.py>).

---

## 4.1 Three jobs: secret, unchanged, fresh

When the utility sends `CURTAIL 50%` to a solar controller, three different things must be true:

| Job | Question it answers | Technical name | What breaks without it |
|---|---|---|---|
| **Secret** | Can anyone else read it? | **Confidentiality** | The attacker learns the utility's plans |
| **Unchanged and genuine** | Did it arrive exactly as the utility sent it? Did the utility really send it? | **Integrity** and **authenticity** | `50%` becomes `0%` |
| **Fresh** | Is this a new message, or an old one sent again? | **Replay protection** | Yesterday's `CURTAIL` runs again today |

These are three separate jobs. A tool that does one does not automatically do the others. Keep the three apart as you
read on: most mistakes in security come from assuming that having one of them means you also have another.

---

## 4.2 Symmetric keys: one secret, shared by two

**Symmetric** cryptography means both sides hold the **same** secret key. Picture a lockbox that comes with two
identical keys: the device has one, the utility has the other, and nobody else has a copy.

- Our keys are **256 bits = 32 bytes** long.
- There are 2²⁵⁶ possible keys, a number with 78 digits. Trying them all is impossible, even for every computer on
  Earth for the age of the universe.

Symmetric cryptography is **fast and small**: sealing a short message takes a few microseconds and adds about 16
bytes. Its one weakness is the question "how did both sides get the same key in the first place, over a network
anyone can listen to?" That is the job of the handshake (public-key cryptography, Chapters 5, 6 and 10). The handshake
runs once; symmetric cryptography then protects every message after it.

**This split is the whole answer to "pay once vs pay per message":**

```
 once per session:   handshake (public-key, big: 4,998 B)  ──►  shared secret keys
 every message:      symmetric protection (small: +73 B for an alert) using those keys
```

---

## 4.3 Why encryption alone is not enough

Most modern ciphers work like this: from the key (and a number called the nonce, §4.7) they make a long stream of
random-looking bytes, the **keystream**, and combine it with the message using **XOR** (a bit operation: a bit flips
wherever the keystream has a 1).

```
 message:     C  U  R  T  A  I  L     5  0  %
 keystream:   (random-looking bytes, from the key)
 ciphertext:  message XOR keystream   ← what travels
```

Encryption hides the message. But an attacker who knows the **format** can still change it without knowing the key.
The character `5` is the byte 0x35 and `0` is 0x30; they differ in the bits 0x05. If the attacker flips those bits in
the ciphertext, the same bits flip in the message after decryption:

```
 ciphertext byte for "5"  XOR 0x05   ──►   decrypts to "0"
 CURTAIL 50%   becomes   CURTAIL 00%      (the attacker never knew the key)
```

This property is called **malleability**. It is why encryption alone never protects a command. We need a way to
**detect any change**: a tamper seal. The next three sections build one.

---

## 4.4 Hash functions: a fingerprint of any data

A **hash function** turns any amount of data into a short, fixed-size **fingerprint** (also called a **digest**). Ours
is **SHA-256**, whose fingerprint is 32 bytes.

Three properties make it useful:

1. **One-way**: from the fingerprint you cannot work back to the data.
2. **Collision-resistant**: nobody can find two different inputs with the same fingerprint.
3. **Avalanche**: change one bit of the input and about half the fingerprint's bits change.

A hash has **no key**. Anyone can compute it. So a hash alone does not stop an attacker: they change the message and
simply compute the new fingerprint. A hash is a building block, not a seal.

**Where we use hashes:**

| Hash | Where | Why |
|---|---|---|
| SHA-256 | The handshake **transcript** hash; the "associated data" of every envelope (§4.6); inside HKDF and HMAC; inside SLH-DSA | Standard, fast, often in hardware |
| SHA3-256 | The X-Wing combiner of our hybrid key exchange (Chapter 6); inside ML-KEM | Already needed by ML-KEM, so it costs no extra code |

**A detail in our code.** Our helper `h(*parts)` ([kdf.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/suite/kdf.py>)) hashes several
parts, and puts each part's 4-byte length in front of it. Why? Without lengths, the parts `"ab"` + `"c"` and `"a"` +
`"bc"` would give the same bytes, `abc`, and so the same fingerprint. With lengths they never can. An attacker cannot
move bytes from one field into the next and keep the same fingerprint.

---

## 4.5 MACs: a tamper seal that needs the key

A **MAC** (message authentication code) is a fingerprint that needs a **key** to compute. Ours is **HMAC-SHA-256**:
it mixes the key into SHA-256 in a standard way, and its output is 32 bytes.

- Only someone with the key can make a valid MAC for a message.
- The receiver, who has the same key, recomputes the MAC and compares. Any change to the message, even one bit, gives
  a completely different MAC.

So a MAC does the "unchanged and genuine" job. It does **not** hide anything: the message itself travels in the open
next to its MAC.

**Where we use HMAC-SHA-256** (design document §6.7):

| Use | What it proves |
|---|---|
| ALERT ACK (65 B) | "The utility really received alert number N" |
| Command status ACK (83 B) | "The device really got command C, and this is the outcome" |
| MAC_U, MAC_D in the handshake | "I hold the same new keys as you" (key confirmation, Chapter 10) |
| FIN | The utility's final key confirmation |
| Zone-key request (ZONESYNC, 83 B) | "This request really comes from the device's session" |

An ACK needs to be genuine, but there is nothing secret in "I got number 7". So a MAC is enough, and it is cheaper
than encryption.

### Comparing MACs: constant time

To check a MAC, the receiver compares two 32-byte values. The obvious way, "compare byte by byte and stop at the
first difference", is dangerous: a wrong MAC whose first 10 bytes are right takes a tiny bit longer to reject than one
whose first byte is wrong. An attacker who can measure that time can guess the right MAC one byte at a time. This is
a **timing attack**.

So every comparison of secret values in our code takes the same time whatever the input (`ct_eq`, built on Python's
`hmac.compare_digest`). The design document makes this a rule: all MAC comparisons are **constant-time**.

---

## 4.6 AEAD: secrecy and a tamper seal in one step

Doing encryption and a MAC separately is easy to get wrong (in which order? over which bytes?). Modern systems use an
**AEAD**: **A**uthenticated **E**ncryption with **A**ssociated **D**ata. One operation does both jobs:

```
 seal:  key (32 B) + nonce (12 B) + message + associated data
            ──►  ciphertext (same length as the message) + tag (16 B)

 open:  key + nonce + ciphertext + tag + associated data
            ──►  the message, or "authentication failed" (and nothing else)
```

- The **ciphertext** hides the message.
- The **tag** is the tamper seal: 16 bytes that only the key holder could have made. If one bit of the ciphertext, the
  tag or the associated data changes, opening fails. The flipped `5`→`0` attack of §4.3 is caught.
- The **associated data** (AAD) is extra information that is **checked but not hidden**. It does not travel inside the
  ciphertext; both sides must supply the same AAD, or opening fails.

### Our two AEADs

| AEAD | Built from | Best on | Used by |
|---|---|---|---|
| **AES-256-GCM** | The AES block cipher in counter mode + the GHASH authenticator | Chips with AES hardware (the utility, gateways, C3 chips) | `smart_meter` class |
| **ChaCha20-Poly1305** | The ChaCha20 stream cipher + the Poly1305 authenticator | Chips without AES hardware | `der_ctrl` and `c2_meter` classes |

Both use a 32-byte key, a 12-byte nonce and a 16-byte tag. Both are standard in TLS 1.3. **Why two?** AES in plain
software (without a hardware AES unit) is slow, and the usual software versions leak timing information. ChaCha20 is
fast and timing-safe in plain software. The policy names one AEAD per device class, and in the design that class uses
the **same** AEAD for its TLS connection and for its end-to-end messages, so the device carries only one cipher
implementation (design document §6.5, §8.4). (In our Python build the end-to-end messages follow the class AEAD
exactly. The TLS hop uses the library's default suite, AES-256-GCM, because Python's `ssl` module cannot choose TLS
1.3 suites; a device's own TLS library would apply the class AEAD there too.)

### How we use the associated data: binding an envelope to its place

Every ALERT is sealed with this associated data ([envelopes.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/e2e/envelopes.py>),
`seal_alert`):

```
 AAD = H( "ALERT", topic, sid, seq )
```

`topic` is the alert's MQTT topic, `sid` the 8-byte session identifier and `seq` the alert's message number. These are
not secret, but they are **locked to the ciphertext**. So a broker cannot:

- move a valid alert from meter A's topic to meter B's topic (the topic in the AAD would differ);
- move it into another session (the `sid` would differ);
- renumber it (the `seq` would differ).

Any of these makes opening fail. CONTROL envelopes use the same idea with the label `"CONTROL"`.

---

## 4.7 Nonces: the number that must never repeat

The **nonce** ("number used once") makes each sealing different, even for the same message under the same key. The
rule is absolute: **under one key, a nonce must never be used twice.**

What goes wrong if it is? With AES-GCM, two messages sealed under the same key and nonce use the same keystream. XOR
the two ciphertexts and the keystream cancels out, leaving the XOR of the two messages, which often reveals both. Worse,
it also leaks enough about GCM's authentication key to let the attacker **forge** tags. One repeated nonce can break
both secrecy and the tamper seal.

### Our nonces are counters, worked out and never sent

For ALERT and CONTROL envelopes, the 12-byte nonce is built from the message number
([aead.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/suite/aead.py>), `counter_nonce`):

```
 nonce = direction (1 B) ‖ 0x00 0x00 0x00 (3 B) ‖ msg_seq (8 B, big-endian)      = 12 B
         0x01 = ALERT, device → utility
         0x02 = CONTROL, utility → device
```

(`‖` means "followed by".) Three things make this safe:

1. **The counter only goes up.** Each new message in a session gets the next number, starting at 1.
2. **Each direction has its own key** (§4.8), and the direction byte is in the nonce too. So the device's alert
   number 5 and the utility's command number 5 can never collide.
3. **Keys and counters live only in RAM, and die together.** A session key is never written to flash. After a reboot
   the device has neither the old key nor the old counter; it makes a new session with new keys. So an old key can
   never come back with a reset counter (design document §9.7).

A bonus: because the receiver can rebuild the nonce from `msg_seq`, which is in the envelope anyway, **the nonce is
never sent**. That saves 12 bytes on every ALERT and CONTROL message.

### Where we use random nonces instead

| Where | Nonce | Why not a counter |
|---|---|---|
| The small encrypted parts of the handshake's CH and SH | 12 random bytes, sent | The key is brand new and used only once, so there is no counter to keep |
| Demand-response broadcasts | 12 random bytes, sent | The zone key is shared by a whole zone, and one event can be sealed again later, when it is re-sent to a member that reconnects (Chapter 12). A fresh random nonce for every sealing means no counter has to be kept for it |

A random 12-byte nonce has 2⁹⁶ possible values, so the chance of a repeat is negligible for the number of messages
these keys protect.

---

## 4.8 Key derivation: many keys from one secret (HKDF)

The handshake ends with one shared secret. But we want **separate** keys for separate jobs: one for alerts, one for
commands, one for each kind of ACK, and so on. Why separate? If one key were used for two jobs, a message made for one
job might be accepted in the other. With separate keys that is impossible. This is called **domain separation**.

**HKDF** (HMAC-based Key Derivation Function, RFC 5869) does this in two steps:

1. **Extract**: `PRK = HMAC(salt, input secret)`. It squeezes the input secret, which may be long and uneven, into
   one 32-byte key with full strength.
2. **Expand**: `key = HKDF-Expand(PRK, label)`. From that one key it draws as many keys as needed, each tied to its
   own **label** (a short text such as `"key|ALERT|up"`). Different labels give unrelated keys.

Picture a master key-cutting machine: one master blank, and each label is a different pattern. The keys it cuts all
come from the same blank, but none of them opens another's lock.

### The keys of one end-to-end session

From [keys.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/e2e/keys.py>) (labels are the exact texts in the code):

| Key | Made from | Label | Used for |
|---|---|---|---|
| K_B | the first shared secret (to the utility's key) | `early` | Hides the device's identity inside CH |
| K1 | two shared secrets | `k1` | Hides the inner part of SH |
| **K_master** | Extract(salt = transcript hash, all three shared secrets) | — | The root of the session |
| kc_U, kc_D | K_master | `kc_U`, `kc_D` | Key confirmation MACs (MAC_U, MAC_D) |
| sid | K_master | `sid` (8 bytes) | The session identifier carried in every envelope |
| fin | K_master | `fin` | The FIN message |
| ALERT key | K_master | `key\|ALERT\|up` | Alerts, device → utility |
| CONTROL key | K_master | `key\|CONTROL\|down` | Commands and other CONTROL, utility → device |
| ACK keys | K_master | `key\|ACK\|up`, `key\|ACK\|down` | Status ACKs and ALERT ACKs |
| SYNC key | K_master | `key\|SYNC\|up` | Zone-key requests (Chapter 12) |

Because the transcript hash is the **salt** of K_master, every one of these keys depends on everything said in the
handshake, including the policy's name and version (POLICY_INFO). Change one byte of the handshake and every key
changes. Chapter 9 uses this to stop downgrades; Chapter 10 walks through it.

---

## 4.9 Sequence numbers: refusing a replay

An AEAD proves a message is genuine. It does not prove it is **new**: a captured envelope, sent again, opens perfectly.
That is a **replay**. MQTT's QoS 1 even makes harmless duplicates normal (Chapter 3).

Our defence is the message number `msg_seq` in every envelope. The receiver remembers the highest number it has
accepted in this session and direction, and refuses anything not higher.

### The two-phase check

The order of the steps matters ([replay.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/e2e/replay.py>), used in `open_alert` and
`open_control`):

```
 1. validate:  is seq higher than the highest accepted so far?   if not → refuse ("replay")
 2. open the AEAD (check the tag)                                 if it fails → refuse; the highest stays as it was
 3. accept:    only now record seq as the highest accepted
```

Why not record the number in step 1? Because then an attacker could send a **forged** envelope with a huge number,
say 1,000,000. It would fail in step 2, but the receiver would already have raised its "highest" to 1,000,000, and
every genuine message after it would be refused as a replay. With the two-phase check a forgery can never use up a
number. Picture a ticket inspector who stamps a ticket only after checking that it is real.

### Two kinds of numbers: do not mix them up

| Number | Lives | Purpose |
|---|---|---|
| `msg_seq` | Per session, per direction, in RAM only; restarts at 1 in every new session | AEAD nonce and replay check for envelopes |
| `cmd_seq` (command number) | Per device, kept by the utility in its database for ever; never repeats | Says which **command** this is, across sessions and restarts (Chapter 12) |

---

## 4.10 The length-prefixed encoding

Every protocol message in our build, from the handshake to the policy, is encoded the same way
([wire.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/wire.py>)):

```
 field = length (4 bytes, big-endian) ‖ the field's bytes
 message = field₁ ‖ field₂ ‖ … ‖ fieldₙ
```

Decoding is **strict**:

- the decoder is told exactly how many fields to expect;
- leftover bytes at the end are refused;
- every length is checked against a 1 MiB limit before any memory is used;
- fixed-size numbers must have exactly the right width.

Why so strict? Parsers are a classic source of security bugs: a message that one side reads one way and the other
side reads another way can slip past a check. With one strict format there is exactly one way to read every message.
The design's fuzz tests sent 3,300 deliberately corrupted messages to 11 handlers (and 16,500 more with other random
seeds); all were refused cleanly (design document §12, "Binary Encoding").

**The price:** 4 bytes per field. You will see it in every byte breakdown: a 73-byte alert overhead contains 24 bytes
of length fields. A tighter encoding could save some of that, but one simple, strict format everywhere was judged
worth more than those bytes.

---

## 4.11 Is all this safe against quantum computers?

Yes, with 256-bit keys. Chapter 6 explains the quantum attacks in detail; here is the short version:

- The quantum attack that breaks public-key cryptography (**Shor's algorithm**) does **not** apply to AES, ChaCha20,
  SHA-256 or HMAC.
- The best known quantum attack on them (**Grover's algorithm**) only speeds up "try every key" by a square root. A
  256-bit key then still needs about 2¹²⁸ steps, which is out of reach. That is why we use 256-bit keys everywhere,
  even though 128-bit keys are enough against ordinary computers.

So **symmetric cryptography does not change size in the post-quantum world.** A 16-byte tag stays 16 bytes, a 32-byte
MAC stays 32 bytes. Only the **public-key** part (the handshake keys and the signatures) grows. That is the answer to
your question: an alert uses only symmetric cryptography, so it pays only symmetric costs per message. The 37× bigger
keys are paid **once**, in the handshake.

---

## 4.12 Byte by byte: the symmetric part of each message

### The ALERT envelope: 73 bytes on top of the content

For a 64-byte alert the envelope is 137 B [DOCKER]. Its format ([envelopes.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/e2e/envelopes.py>)):

```
 ALERT = enc[ 0x02, sid, msg_seq, AEAD( enc[alert_id, payload] ) ]
```

| Bytes | Field | Why it is there |
|---|---|---|
| 4 + 1 | Length + type byte `0x02` | "This is an ALERT envelope" |
| 4 + 8 | Length + `sid` | Which session's keys open it; also in the AAD |
| 4 + 8 | Length + `msg_seq` | The nonce is built from it; the replay check uses it |
| 4 | Length of the sealed part | |
| 4 + 16 | (inside the seal) length + `alert_id` | Lets the utility recognise a resent copy of the same alert (Chapter 11) |
| 4 | (inside the seal) length of the content | |
| 64 | (inside the seal) **the content** | The alert itself, hidden from the broker |
| 16 | AEAD tag | The tamper seal |
| **137** | | = 64 content + **73 overhead** |

The 73 bytes, grouped by purpose:

| Purpose | Bytes |
|---|---|
| Tamper seal (tag) | 16 |
| Session and message number (`sid` 8 + `msg_seq` 8) | 16 |
| Alert ID (for duplicates) | 16 |
| Type byte | 1 |
| Length fields (6 × 4) | 24 |
| Nonce | **0**: rebuilt from `msg_seq`, never sent |
| **Total** | **73** |

Only 16 of the 73 bytes are cryptography in the narrow sense (the tag); the rest is bookkeeping that makes the
envelope safe to route, deduplicate and check for replays.

### The ACKs

**ALERT ACK, 65 B** (utility → device, on the device's `control` topic):

```
 ACK = enc[ 0x05, sid, msg_seq, HMAC(ACK key, sid ‖ msg_seq) ]
```

| Bytes | Field |
|---|---|
| 4 + 1 | Length + type `0x05` |
| 4 + 8 | Length + `sid` |
| 4 + 8 | Length + the `msg_seq` being acknowledged |
| 4 + 32 | Length + HMAC-SHA-256 |
| **65** | |

**Command status ACK, 83 B** for the status `OK` (device → utility):

```
 STATUS = enc[ 0x06, sid, msg_seq, cmd_seq, status, HMAC(ACK key, sid ‖ msg_seq ‖ cmd_seq ‖ status) ]
```

6 length fields (24 B) + type 1 + `sid` 8 + `msg_seq` 8 + `cmd_seq` 8 + `OK` 2 + HMAC 32 = **83 B** [DOCKER]. The
status (the only field whose length varies) is placed last in the MAC input, so two different statuses can never
produce the same MAC input.

**Why a MAC and not an AEAD for ACKs?** Nothing in an ACK is secret; it only has to be genuine. An HMAC is simpler and
is computed with the same SHA-256 code the device already has.

### The TLS record: 22 bytes

TLS 1.3 uses the same kind of AEAD for every record on the hop (Chapter 5):

| Bytes | Field |
|---|---|
| 5 | Record header: type, version, length |
| 1 | The real content type, hidden inside the encryption |
| 16 | AEAD tag |
| **22** | added to every record [ANALYTICAL, from the TLS 1.3 standard] |

TLS also never sends its nonce: like us, it builds it from a record counter.

---

## 4.13 Connection cost and per-message cost: the symmetric part

### Per message: small, and the same as before quantum computers

| Message | Symmetric cryptography it carries | Bytes added | Laptop time [DOCKER] |
|---|---|---|---|
| Any message on a TLS hop | One AEAD tag per TLS record | 22 B per record | — |
| ALERT | AEAD tag 16 + sid, seq, alert ID, lengths | **73 B** | seal 0.0057 ms, open 0.0098 ms |
| ALERT ACK | HMAC 32 + sid, seq, lengths | **65 B** | — |
| Command status ACK | HMAC 32 + numbers, status, lengths | **83 B** | — |

These would be **exactly the same size** in a world without quantum computers: post-quantum security changed nothing
here.

### Once per session: the symmetric fields inside the 4,998-byte handshake

| Message | Symmetric fields | Bytes |
|---|---|---|
| CH | random `n_D` 32 + nonce 12 + tag 16 | 60 |
| SH | random `n_U` 32 + nonce 12 + tag 16 + MAC_U 32 | 92 |
| DF | MAC_D 32 | 32 |
| FIN | HMAC 32 | 32 |
| **Total** | | **216 B, about 4% of the handshake** |

Compare: the four hybrid public-key objects in the same handshake are 4,576 B, 92% (Chapter 10). The handshake is big
because of public-key cryptography, not symmetric.

### Compute: microseconds

On a laptop, sealing an alert takes about 6 µs and opening it about 10 µs [DOCKER]. Even on a small meter chip,
symmetric cryptography is never the slow part: Chapter 2 showed that for battery devices, the radio costs at least
20–25 times the cryptography per reconnect, and almost all of that cryptography is public-key.

---

## 4.14 Where this lives in the code

| What | Where |
|---|---|
| AES-256-GCM / ChaCha20-Poly1305, the counter nonce | [pqgrid/suite/aead.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/suite/aead.py>) |
| SHA-256 with length prefixes `h()`, HKDF, HMAC, constant-time compare, SHA3-256 | [pqgrid/suite/kdf.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/suite/kdf.py>) |
| The session's key schedule and labels | [pqgrid/e2e/keys.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/e2e/keys.py>) |
| Per-session keys and message counters (RAM only) | [pqgrid/e2e/session.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/e2e/session.py>) |
| The two-phase replay guard | [pqgrid/e2e/replay.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/e2e/replay.py>) |
| ALERT, CONTROL, ACK, STATUS and ZONESYNC envelopes | [pqgrid/e2e/envelopes.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/e2e/envelopes.py>) |
| The strict length-prefixed encoding | [pqgrid/wire.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/wire.py>) |

The AEADs, HKDF-Expand and HMAC come from the Python `cryptography` library (version 50.0.1) and Python's standard
library; we did not write any cipher ourselves. Never writing your own cipher is itself a security rule.

---

## 4.15 New words in this chapter

| Word | Meaning |
|---|---|
| Confidentiality | Only the intended receiver can read the message |
| Integrity / authenticity | The message was not changed / really comes from the claimed sender |
| Replay | Sending a captured genuine message again |
| Symmetric cryptography | Both sides use the same secret key |
| Keystream | The random-looking bytes a cipher makes from the key and nonce |
| XOR | A bit operation: flip a bit wherever the other input has a 1 |
| Malleability | An attacker can change the decrypted message in a controlled way without the key |
| Hash function / digest | A keyless fingerprint of any data; SHA-256 gives 32 bytes |
| Collision | Two different inputs with the same hash (must be impossible to find) |
| MAC | A fingerprint that needs a key: a tamper seal |
| HMAC-SHA-256 | The standard MAC built from SHA-256; 32-byte output |
| Timing attack | Learning a secret from how long a check takes |
| Constant-time | Code whose running time does not depend on secret values |
| AEAD | Authenticated encryption with associated data: secrecy and a tamper seal in one step |
| Tag | The AEAD's 16-byte tamper seal |
| Associated data (AAD) | Data checked by the AEAD but not hidden; must match on both sides |
| AES-256-GCM | An AEAD built on the AES cipher; fast with AES hardware |
| ChaCha20-Poly1305 | An AEAD that is fast and timing-safe in plain software |
| Nonce | A number that must never repeat under one key |
| Counter nonce | A nonce built from a message counter, so the receiver can rebuild it |
| HKDF | Turns one shared secret into many separate keys (extract, then expand with labels) |
| Domain separation | Giving each use its own key (label), so messages of one use are never accepted in another |
| Label | The short text that makes each derived key different |
| Transcript hash | A hash of every handshake message so far |
| sid | The 8-byte session identifier, derived from the session's keys |
| `msg_seq` | The per-session, per-direction message number |
| `cmd_seq` | The command number, unique per device for ever |
| Two-phase replay check | Check the number before opening, record it only after the tag is verified |
| Length-prefixed encoding | Every field is a 4-byte length followed by its bytes |
| Grover's algorithm | The quantum search attack; it halves the bit strength of symmetric keys |

---

## 4.16 Check yourself

Try to answer each one out loud before you read the answers below.

1. Name the three jobs a command's protection must do. Which tool in this chapter does each?
2. A command is encrypted but has no tag. Show how an attacker turns `CURTAIL 50%` into `CURTAIL 00%` without the key.
3. Why is a hash alone not a tamper seal?
4. What is the difference between a MAC and an AEAD? Why do our ACKs use a MAC?
5. What is the associated data of an ALERT, and which three broker tricks does it stop?
6. What happens if a nonce repeats under AES-GCM? How do we make sure it never does, even after a reboot?
7. Why is the nonce of an ALERT not sent? How many bytes does that save?
8. Why do we use separate keys for ALERT and CONTROL, and for each direction?
9. What are HKDF's two steps, in plain words?
10. Why is the replay check done in two phases? What would a forged envelope with `msg_seq` = 1,000,000 do otherwise?
11. What is the difference between `msg_seq` and `cmd_seq`?
12. Break the 73-byte ALERT overhead into its parts.
13. Why does symmetric cryptography not grow in the post-quantum world?
14. How many bytes of the 4,998-byte handshake are symmetric cryptography, and what is the rest?
15. Why are MACs compared in constant time?

### Answers

1. Secret (confidentiality): the AEAD's encryption. Unchanged and genuine (integrity, authenticity): the AEAD's tag, or
   a MAC (and, for commands, the signature of Chapter 5). Fresh (replay protection): sequence numbers with the
   two-phase check.
2. The cipher XORs a keystream into the message, so flipping a bit of the ciphertext flips the same bit of the
   message. `5` is 0x35 and `0` is 0x30; XOR the ciphertext byte at that position with 0x05 and it decrypts to `0`.
3. It has no key: anyone can change the message and compute the new hash.
4. A MAC only proves integrity and authenticity; the message travels in the open. An AEAD also hides the message. An ACK
   has nothing secret, so a MAC is enough, and simpler.
5. `H("ALERT", topic, sid, seq)`. It stops moving an alert to another device's topic, into another session, and
   renumbering it: each changes the AAD, so opening fails.
6. The two messages share a keystream, so XORing the ciphertexts reveals the XOR of the messages, and GCM's
   authentication key can leak, allowing forgeries. We use counter nonces (only going up), separate keys per tier and
   direction, and keys that live only in RAM, so a reboot always brings new keys rather than a reset counter.
7. The receiver rebuilds it from the direction and `msg_seq`, which the envelope carries anyway. It saves 12 bytes per
   message.
8. Domain separation: a message made for one use can never be accepted in another, and two counters starting at 1 can
   never produce the same nonce under the same key.
9. Extract squeezes the shared secrets into one strong 32-byte key; expand draws as many separate keys as needed from
   it, one per label.
10. So that a forgery can never use up a valid number. If the number were recorded before checking the tag, a forged
    envelope numbered 1,000,000 would raise the "highest" to 1,000,000, and every genuine message after it would be
    refused.
11. `msg_seq` numbers envelopes within one session and direction, in RAM, and restarts at 1 in each session. `cmd_seq`
    numbers commands for one device for ever, is kept in the utility's database and never repeats.
12. Tag 16 + `sid` 8 + `msg_seq` 8 + alert ID 16 + type byte 1 + six length fields 24 = 73. The nonce costs 0.
13. Shor's algorithm does not apply to symmetric ciphers, hashes or MACs, and Grover's algorithm only halves the bit
    strength; 256-bit keys still give about 128-bit strength. So tags, MACs and keys keep their sizes.
14. 216 B (nonces, randoms, tags, MACs), about 4%. The rest is mostly the four hybrid public-key objects (4,576 B,
    92%) plus labels and length fields.
15. A comparison that stops at the first wrong byte takes slightly longer for better guesses, so an attacker can find
    a MAC byte by byte by measuring time.

---

**Next: [Chapter 5, public-key cryptography and TLS 1.3](Chapter-05-Public-Key-Cryptography-and-TLS.md).** How two
sides agree on a secret over an open network, what a KEM and a signature are, what certificates prove, and the TLS 1.3
handshake byte by byte.
