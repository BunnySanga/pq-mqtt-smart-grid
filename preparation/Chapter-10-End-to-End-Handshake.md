# Chapter 10: The End-to-End Handshake

> **Scope checked 2026-12-03.** Objective 1 explanations and measured results below describe the standalone
> baseline. For the full project's implemented stateful Objective 3 recovery, use
> [the current contract](../docs/STATEFUL-PASR.md) and [file/evidence status](../CLAUDE.md).
> Earlier TLS lifetimes and performance figures are observations from that baseline, not universal guarantees.


**Goal of this chapter.** After this chapter you can walk through our end-to-end handshake step by step and byte by
byte:

- what the device and the utility know before it starts;
- the four messages CH, SH, DF and FIN: every field, every check, and why each is there;
- how one shared secret per KEM becomes the session's keys;
- why there are three KEMs, and what each one proves;
- how the handshake survives MQTT: duplicates, delays, lost replies and a utility restart;
- exactly where its 4,998 bytes go, and what it costs on the wire and on a meter chip.

This is the longest technical chapter. Take it in two sittings if you need to: §10.1–§10.8, then the rest.

**Reading time:** about 70 minutes. New words are in **bold** the first time and collected in the word list at the end.

**Current full-project note:** v3 adds the complete canonical policy digest and a new key-schedule domain;
its opaque-handle NT is 99 B for the documented fixture. The standalone Objective 1 transcript below is unchanged.

**Where the facts come from:** the report's Chapter 3 (§3.5); the design document BalaMP-Master.md (§9); the results
(§6); and the code: [pqgrid/e2e/handshake.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/e2e/handshake.py>),
[pqgrid/e2e/keys.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/e2e/keys.py>),
[pqgrid/suite/hkem.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/suite/hkem.py>),
[pqgrid/mqtt/device_node.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/mqtt/device_node.py>) and
[pqgrid/mqtt/utility_node.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/mqtt/utility_node.py>). The sizes are pinned by
[tests/unit/test_sizes.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/tests/unit/test_sizes.py>).

---

## 10.1 Why a second handshake, and what it must achieve

TLS protects each hop, and ends at the broker (Chapters 3, 5, 8). For ALERT and CONTROL we need keys that **only the
device and the utility** know. So after TLS is up, the device runs a second handshake with the utility. Its messages
travel through the broker as ordinary MQTT PUBLISHes, but the broker cannot learn the keys.

What it must achieve:

| Requirement | How (this chapter) |
|---|---|
| Keys the broker cannot learn | Three hybrid KEMs; the broker never holds a private key |
| Both sides proved, without signatures | Only the utility can open `ct_U`; only the device can open `ct_D` |
| Forward secrecy | A throw-away (ephemeral) key pair per handshake |
| The policy bound into the keys | POLICY_INFO inside CH and SH, and in the transcript |
| No replays, no tampering | Fresh randoms `n_D`, `n_U`; MACs over the whole transcript |
| Correct over MQTT | Identical replies to duplicates; one half-open handshake per device; stale replies refused |

---

## 10.2 What each side knows before it starts

| | The device (`meter-0001`) | The utility |
|---|---|---|
| Its own static hybrid key pair | Yes: X25519 + ML-KEM-768; the private part is 96 B in flash (a 64-byte ML-KEM seed + a 32-byte X25519 key) | Yes |
| The other side's public key | The utility's (`utility_kem_pk`, 1,216 B), from its **signed policy** | The device's (1,216 B), from its **registry** |
| The policy | Its installed policy (POLICY_INFO `nitk-grid|1`) | The current policy |
| Identity | Its ID `meter-0001` and class `smart_meter` | The registry: `meter-0001 → smart_meter`, active |

Nothing secret was ever sent over the network to set this up: the keys were put in at provisioning, and the policy was
handed over (Chapter 13).

---

## 10.3 The four messages at a glance

```
 Device D (meter-0001)                    broker relays only                     Utility U
 on pqgrid/hs/meter-0001/up  ─────────────────────────────────────────────►  subscribed to pqgrid/hs/+/up
 subscribed to …/down        ◄─────────────────────────────────────────────  publishes on pqgrid/hs/meter-0001/down

 1. CH   "here is a throw-away key, a secret for you, and who I am"   ──────────────►     2,493 B
 2. SH   ◄────────────  "secrets for you; my policy; your session's end; the time; proof I am U"  2,412 B
 3. DF   "proof I am D" (+ any alerts that waited for this session)   ──────────────►        46 B
 4. FIN  ◄────────────  "confirmed" (+ an ACK for each alert in DF)                          47 B
                                                                                   total 4,998 B
```

Two round trips. After SH the device already has the session keys; after DF the utility does; FIN confirms.

---

## 10.4 Step 1: the client hello (CH)

### What the device does ([handshake.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/e2e/handshake.py>), `DeviceEndpoint.client_hello`)

```
 (pk_e, sk_e) ← HKEM.KeyGen()                        a throw-away hybrid key pair     → forward secrecy
 (ss_U, ct_U) ← HKEM.Encaps(utility_kem_pk)          a secret only U can open          → will prove U
 n_D ← 32 random bytes;  nonce ← 12 random bytes
 K_B ← HKDF( ss_U,  "early" ‖ H(pk_e, ct_U, n_D) )   the early key
 body ← enc[ "meter-0001", "smart_meter", POLICY_INFO_D, fw_version, device_time ]
 CH = enc[ "CH", pk_e, ct_U, n_D, nonce, AEAD_KB(body, AAD = H("CH", pk_e, ct_U, n_D)) ]
```

**Why the body is sealed under K_B:** only the utility can open `ct_U`, so only it can derive `K_B`. The broker can
therefore neither read nor **change** the body. The field that matters most is POLICY_INFO: sealed this way, a broker
cannot swap it (attack A1 tried; "client hello failed authentication").

### What the utility checks (`UtilityEndpoint.on_client_hello`), in order

1. Is the topic's device (`meter-0001` from `pqgrid/hs/meter-0001/up`) in the registry and **active**? If not: refuse.
2. Has it answered **these exact bytes** within the last 120 s? Then send the same SH again (the duplicate cache, §10.12).
3. Decapsulate `ct_U` with its static private key → `ss_U`; derive `K_B`; open the body. Failure → "client hello failed
   authentication".
4. The ID in the body equals the topic's device ID.
5. The class in the body equals the class in the registry.
6. POLICY_INFO_D equals the **current** policy's. If not: "POLICY_INFO mismatch: device must install the current
   policy" (attack A4).
7. The device's clock value is noted for information only; it is never trusted (§10.13).

A refused hello gets **no answer at all**: the broker learns nothing from an error message.

### CH byte by byte: 2,493 B for `meter-0001` [DOCKER]

| Bytes | Field | Why it is there |
|---|---|---|
| 4 + 2 | `"CH"` | Message type |
| 4 + 1,216 | `pk_e`: throw-away ML-KEM-768 public key 1,184 + X25519 public key 32 | U encapsulates to it → forward secrecy |
| 4 + 1,120 | `ct_U`: ML-KEM-768 ciphertext 1,088 + X25519 public key 32 | The secret only U can open → proves U |
| 4 + 32 | `n_D`: device random | Makes every CH unique; enters the early key |
| 4 + 12 | AEAD nonce | Random: `K_B` is new for every CH |
| 4 + 87 | The sealed body: 71 B + 16 B tag | Identity and policy, readable and changeable only by U |
| | *inside the body (71 B):* 4 + 10 `meter-0001`, 4 + 11 `smart_meter`, 4 + 14 POLICY_INFO, 4 + 8 firmware version, 4 + 8 device time | |
| **2,493** | | |

For `der-0001` (class `der_ctrl`) CH is 2,488 B: the ID and the class name are 5 bytes shorter.

---

## 10.5 Step 2: the server hello (SH)

### What the utility does

```
 (ss_e, ct_e) ← HKEM.Encaps(pk_e)                     a secret for this session only    → forward secrecy
 (ss_D, ct_D) ← HKEM.Encaps(device's registered key)  a secret only D can open           → will prove D
 n_U ← 32 random bytes;  nonce2 ← 12 random bytes
 K1 ← HKDF( ss_e ‖ ss_U,  "k1" ‖ H(CH) )
 chain_expiry ← now + max_chain_age_s (7 days)        the session's last moment
 inner ← enc[ ct_D, POLICY_INFO_U, "NONE", chain_expiry, utility_time ]
 ct_inner ← AEAD_K1(inner, AAD = H("SH", ct_e, n_U))
 th2 ← H( CH, "SH", ct_e, n_U, nonce2, ct_inner )     the transcript hash
 K_master ← HKDF-Extract( salt = th2,  IKM = ss_e ‖ ss_U ‖ ss_D )
 MAC_U ← HMAC( kc_U, "U-finished" ‖ th2 )             proof that U holds K_master
 SH = enc[ "SH", ct_e, n_U, nonce2, ct_inner, MAC_U ]
```

The utility now keeps a **half-open** handshake for this device (at most one per device; forgotten after the class's
`pending_ttl_s`, 60 s), waiting for DF.

**Why `ct_D` travels inside the seal:** `K1` needs `ss_e`, which only the holder of the throw-away private key can
get. So only the device that made **this** CH can even see `ct_D`. The device's proof of identity is tied to this one
handshake.

### What the device checks (`DeviceEndpoint.on_server_hello`)

1. Is this a reply to my **current** hello, and is that hello still young enough (§10.12)? A reply to an old hello is
   refused, so a broker cannot hold an SH back for hours and use it to set the device's clock back.
2. Decapsulate `ct_e` with the throw-away key → `ss_e`; derive `K1`; open the inner part. Failure → "server hello failed
   authentication" (attack A2).
3. POLICY_INFO_U equals my own. Otherwise refuse ("POLICY_INFO mismatch").
4. The resume mode (`NONE`) equals what my own policy says for my class.
5. Decapsulate `ct_D` with **my static** key → `ss_D`.
6. Compute `th2` and `K_master` exactly as the utility did, and verify `MAC_U`. Failure → "utility key confirmation
   failed" (attack A2b).
7. Set my clock from the authenticated `utility_time` (§10.13).

Check 6 is where the device learns that it is talking to the **real** utility: only the real utility could open `ct_U`
and so compute a `K_master` that makes `MAC_U` correct. It also proves that nobody changed CH or SH on the way, because
both are inside `th2`.

### SH byte by byte: 2,412 B [DOCKER]

| Bytes | Field | Why it is there |
|---|---|---|
| 4 + 2 | `"SH"` | Message type |
| 4 + 1,120 | `ct_e`: ciphertext to the throw-away key | Forward secrecy |
| 4 + 32 | `n_U`: utility random | Makes every SH unique |
| 4 + 12 | AEAD nonce | Random: `K1` is new for every handshake |
| 4 + 1,190 | The sealed inner part: 1,174 B + 16 B tag | |
| | *inside (1,174 B):* 4 + 1,120 `ct_D`; 4 + 14 POLICY_INFO_U; 4 + 4 resume mode `NONE`; 4 + 8 session end (`chain_expiry`); 4 + 8 utility time | |
| 4 + 32 | `MAC_U` | Proves U holds `K_master`; protects the whole transcript |
| **2,412** | | Same for every class |

---

## 10.6 How the keys come out: the key schedule

```
          ss_U ──► HKDF( "early" ‖ H(pk_e, ct_U, n_D) ) ──► K_B        seals the CH body
   ss_e ‖ ss_U ──► HKDF( "k1"    ‖ H(CH) )              ──► K1         seals the SH inner part

   ss_e ‖ ss_U ‖ ss_D ──► HKDF-Extract( salt = th2 = H(the whole transcript) ) ──► K_master
                                                                                     │
          ┌──────────┬──────────┬──────────┬──────────┬───────────┬────────────┬───┴──────────┐
          ▼          ▼          ▼          ▼          ▼           ▼            ▼              ▼
        kc_U       kc_D        sid        fin    key|ALERT|up key|CONTROL|down key|ACK|up/down key|SYNC|up
       (MAC_U)    (MAC_D)    (8 B id)    (FIN)      alerts      commands        ACKs        zone-key requests
```

([keys.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/e2e/keys.py>)). Three things to notice:

1. **`K_master` needs all three secrets.** Missing any one of them, you cannot compute it.
2. **Its salt is the transcript hash `th2`**, which covers CH and SH completely, including both POLICY_INFOs. Change
   one byte of either message and every key changes.
3. **Every key has its own label** (domain separation, Chapter 4, §4.8).

---

## 10.7 Step 3: device finished (DF)

```
 bundle ← the alerts that waited for a session, sealed under the new keys  (empty = 0 bytes)
 MAC_D ← HMAC( kc_D, "D-finished" ‖ H(th2, MAC_U, H(bundle)) )
 DF = enc[ "DF", MAC_D, bundle ]
```

`MAC_D` proves the device holds `K_master`, which needed `ss_D`, which only the device could open. **This is where the
utility learns that it is talking to the real `meter-0001`.**

### "Finished carries data": why alerts ride inside DF

Suppose the meter detected a tamper while it was offline. The alert waits in its flash outbox (Chapter 11). Why not
publish it as a normal ALERT right after DF? Because MQTT keeps order only **within one topic** (Chapter 3). DF goes on
`pqgrid/hs/meter-0001/up`; an ALERT goes on `grid/smart_meter/meter-0001/alert`. The alert could reach the utility
**before** DF, when the utility has no session yet, and be refused as "unknown session". So the waiting alerts travel
**inside** DF.

`MAC_D` covers the bundle too. So nobody can remove, cut or add alerts in DF without breaking `MAC_D`.

How many alerts may ride in DF is limited by the **reply**: FIN carries one 69-byte ACK per alert, and FIN must fit the
device's packet limit. So DF carries at most `min(64, (max_packet − 109) ÷ 69)` alerts
([envelopes.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/e2e/envelopes.py>), `df_alert_limit`): 64 for our 65,536-byte classes, 57 for
`c2_meter` (4,096 B). Any others are sent as normal ALERTs right after FIN.

### What the utility checks (`on_finished`), in order

1. Has it seen **these exact DF bytes** in the last 120 s? Then resend the same FIN, and do **not** open the alerts
   again.
2. Is there a half-open handshake for this device, not yet expired? Otherwise refuse.
3. **Verify `MAC_D` before touching the bundle.** Failure → "device key confirmation failed", and nothing in the bundle
   is opened.
4. Is the session's POLICY_INFO still the current policy? A new policy might have become active between SH and DF
   (Chapter 13). If so: refuse; the device must handshake again under the new policy.
5. Has the session's 7-day end already passed? Has the device been re-provisioned since CH? Either → refuse.
6. **Install the session.** If the device had an older live session, close it: **one live session per device**.
7. Open each alert in the bundle (with the normal ALERT checks, Chapter 11), and make an ACK for each.

### DF byte by byte: 46 B with no alerts [DOCKER]

| Bytes | Field |
|---|---|
| 4 + 2 | `"DF"` |
| 4 + 32 | `MAC_D` |
| 4 + 0 | The empty bundle |
| **46** | |

With one 64-byte alert inside, DF is **193 B** [ANALYTICAL, pinned by `test_sizes.py`]: 46 + the list count (4 + 2) +
the alert's length field (4) + the 137-byte ALERT envelope.

---

## 10.8 Step 4: finished (FIN)

```
 FIN = enc[ "FIN", HMAC( fin key, sid ), ACK bundle ]
```

FIN is the utility's final key confirmation: an HMAC over the session identifier, with a key only the two ends hold.
It also carries an ACK for each alert DF carried. The device verifies FIN, marks the session **confirmed**, and deletes
the acknowledged alerts from its outbox.

| Bytes | Field |
|---|---|
| 4 + 3 | `"FIN"` |
| 4 + 32 | HMAC |
| 4 + 0 | The empty ACK bundle |
| **47** | With one ACK: 122 B (47 + 6 + 4 + 65) |

**Right after FIN** the utility sends, on the device's `control` topic: the device's queued commands (Chapter 12), its
zone keys, and any still-valid demand-response events. And the device sends any alerts that did not fit in DF.

**FIN in this build, NT in the full project.** In the full three-objective design, the last message is NT (about 270
B in the historical sealed-ticket layout), which also carries a ticket for session resumption (Objective 3). Our build ends with FIN (47 B), so the full
handshake here is 4,998 B instead of 5,221 B. CH, DF and the envelopes are the same; SH carries the resume mode `NONE`.

---

## 10.9 Why three KEMs?

| KEM | Encapsulated by | To whose key | Only … can open it | What it gives |
|---|---|---|---|---|
| `ct_U` | the device | the utility's **static** key (from the signed policy) | the real utility | **Proves the utility** |
| `ct_D` | the utility | the device's **static** key (from the registry) | the real device | **Proves the device** |
| `ct_e` | the utility | the device's **throw-away** key | this handshake only | **Forward secrecy** |

What an attacker learns if they steal one secret later:

| Stolen | Consequence |
|---|---|
| The utility's static private key | Can open `ct_U` of **future** handshakes, so can read new sessions of devices still using that key, until a new policy names a new key. **Cannot** read past sessions (it would also need `ss_e`, whose throw-away key was deleted) and **cannot** forge commands (that needs the command key) |
| A device's static private key | Can pretend to be **that** device; revoke it in the registry |
| A throw-away key | It no longer exists after the handshake |

**No signatures anywhere in this handshake.** Signing on the device would cost much more memory and time than a KEM
operation (the design document notes 50–120 KB of RAM for ML-DSA signing in reference code on a small chip, §9.3). Our
device only encapsulates and decapsulates.

---

## 10.10 What the handshake guarantees: a checklist

| Property | Why it holds |
|---|---|
| **The broker cannot learn the keys** | `K_master` needs `ss_U`, `ss_D` and `ss_e`; the broker holds none of the private keys |
| **Utility authenticated** | Only it can open `ct_U`; `MAC_U` proves it did |
| **Device authenticated** | Only it can open `ct_D`; `MAC_D` proves it did |
| **Forward secrecy** | `ss_e` comes from a throw-away key pair |
| **Post-quantum, and still classical-safe** | Every KEM is hybrid ML-KEM-768 + X25519 (X-Wing): an attacker must break both |
| **Policy bound** | POLICY_INFO is sealed in CH and SH, checked by both sides, and inside `th2`, which salts `K_master` |
| **No tampering** | `th2` covers CH and SH; `MAC_U` and `MAC_D` cover `th2`; `MAC_D` also covers the bundle |
| **No replay** | Fresh `n_D` and `n_U`; an old CH gets at most its old SH back (useless without the old throw-away key); an old DF has no matching half-open state |
| **Identity bound to the topic** | The ID inside CH must equal the device ID in the topic, so a device cannot handshake for another |

---

## 10.11 When does a full handshake happen?

The session's keys live **only in RAM** (Chapter 4, §4.7). A new full handshake is needed when (Chapter 2, §2.9):

| Event | Why |
|---|---|
| First start | No session yet |
| Reboot or power cut | The keys were in RAM |
| A new policy becomes active | The session is bound to the old POLICY_INFO |
| A resync hint from the utility | The utility lost its sessions (a restart) |
| The session reaches its end (`chain_expiry`, 7 days) | Sessions are capped, so keys are refreshed at least weekly |
| The device is re-provisioned | Its old sessions are closed |

**A network drop alone does not need one.** The device keeps its session in RAM and reconnects with TLS only.

---

## 10.12 Surviving MQTT: duplicates, delays, lost replies

MQTT QoS 1 makes duplicates normal, links are slow, and replies can be lost (Chapter 3). The handshake is built for it
(design document §10.6; DR-053):

| Situation | What happens | Code |
|---|---|---|
| A reply does not come within 3 s | The device resends the **identical** CH (or DF) bytes, up to 3 times | `DeviceMqtt._exchange` |
| The utility receives the same CH twice (a resend, or a QoS 1 duplicate) | It answers with the **identical** SH from its duplicate cache (kept for the class's `dup_window_s`, 120 s), so a resend never starts a second key exchange | `_DupCache` |
| The utility receives the same DF twice | Identical FIN; the alerts in it are **not** delivered twice | `on_finished` |
| A device sends a new CH while an old one is half-open | The old half-open state is dropped: **at most one per device** | `on_client_hello` |
| DF arrives after the half-open state expired (60 s) | Refused: "no pending handshake"; the device starts again | `on_finished` |
| An SH or FIN arrives for a hello older than 120 s (`max(dup_window, pending_ttl)`) | Refused as **stale**, and the device builds a fresh CH. So a broker that holds a genuine SH back for hours cannot use its old `utility_time` to set the device's clock back | `_refuse_if_stale` |
| A refused CH (unknown device, wrong policy, …) | No answer is sent | `UtilityMqtt._handshake` |
| A failed establishment | The device waits a random time (full jitter, doubling up to 300 s) before trying again, so thousands of devices do not all retry at once | `_connection_step` |

### After a utility restart: the resync hint

The utility keeps sessions in RAM too. After it restarts, a device still sends alerts under its old session. The
utility cannot open them ("unknown session"), so it answers with a **resync hint** on the device's `down` topic:

```
 hint = enc[ 0x07, sid ]          = 4 + 1 + 4 + 8 = 17 B
```

The hint is not authenticated (the utility has lost the keys it would need), so the device treats it carefully: it
only drops its session and makes a **new full handshake**, which is itself fully authenticated; and it does so at most
once every 30 s. The unacknowledged alert is still in the device's outbox, so it rides in the new DF. Nothing is lost.

---

## 10.13 The device's clock

Many meters lose the time in a power cut (Chapter 5, §5.6). The handshake repairs it:

- The **device's** time in CH is for information only. Nothing depends on it.
- The **utility's** time in SH is sealed under `K1` and covered by `MAC_U`. The device sets its clock offset from it.
- The device writes this authenticated time to flash as a **time floor**, at most once a day. After a reboot its clock
  starts at `max(its own clock, the time floor)`, so it never starts before the last authenticated time.
- Commands' expiry times are judged only with authenticated time, which is always available because commands arrive
  only inside a session.

So **nothing in connecting depends on the device's clock** (design principle P6), and a broker cannot roll the clock
back with an old SH (§10.12).

---

## 10.14 Byte by byte: where the 4,998 bytes go

| Group | Bytes | Share | What |
|---|---|---|---|
| **Hybrid KEM objects** | **4,576** | **92%** | `pk_e` 1,216 + `ct_U` 1,120 + `ct_e` 1,120 + `ct_D` 1,120 |
| Symmetric cryptography | 216 | 4% | randoms 32 + 32, nonces 12 + 12, tags 16 + 16, `MAC_U`, `MAC_D`, FIN's HMAC (32 each) |
| Length fields | 112 | 2% | 28 fields × 4 B |
| Identity, policy and time | 85 | 2% | ID 10, class 11, POLICY_INFO 14 + 14, firmware version 8, device time 8, resume mode 4, session end 8, utility time 8 |
| Message types | 9 | <1% | `CH`, `SH`, `DF`, `FIN` |
| **Total** | **4,998** | | [DOCKER] |

**If X25519 alone replaced each hybrid object** (32 B each instead of 1,216 or 1,120), the handshake would be about
**550 B** [ANALYTICAL], but not post-quantum. The 4.4 KB difference is the price of post-quantum security, and it is
paid **once per session**, not per message.

### On the wire

Each message travels in an MQTT PUBLISH (QoS 1) on its handshake topic, inside a TLS record, and is acknowledged with a
PUBACK [ANALYTICAL from the formats in Chapter 3; PUBACK 27 B with TLS, DOCKER T5]:

| Message | Handshake bytes | MQTT PUBLISH | + TLS record | + PUBACK |
|---|---|---|---|---|
| CH (`pqgrid/hs/meter-0001/up`) | 2,493 | 2,524 | 2,546 | 27 |
| SH (`…/down`) | 2,412 | 2,445 | 2,467 | 27 |
| DF | 46 | 76 | 98 | 27 |
| FIN | 47 | 79 | 101 | 27 |
| **Total on the meter's link** | **4,998** | | **5,212** | **108** → **about 5.3 KB** |

---

## 10.15 Connection cost: time and compute

| Measure | Value | Label |
|---|---|---|
| Laptop compute, whole handshake | device **0.275 ms**, utility **0.203 ms** (median of 180 runs) | [DOCKER] |
| Device public-key operations | ML-KEM-768: 1 key generation, 1 encapsulation, 2 decapsulations; 5 X25519 multiplications | design document §22.1 |
| On a Cortex-M4 | about **5.8 M cycles: 91 ms at 64 MHz**, 243 ms at 24 MHz | [ANALYTICAL from LIT] |
| On a Cortex-M0+ at 125 MHz | about 222 ms | [ANALYTICAL from LIT] |
| Round trips | 2 (CH→SH, DF→FIN) | — |
| Radio time at 20 kbit/s | about 2.1 s for 5.3 KB [ANALYTICAL], plus 2 round trips, each up to about 10 s on poor NB-IoT | [ANALYTICAL; LIT 3GPP] |

**The lesson again:** on a slow cellular link, the handshake's cost is its bytes and round trips, not its computation.
That is why Objective 3 aims to avoid repeating it, and why a device should not reconnect more often than it must.

Per message, after this handshake, everything is symmetric (Chapter 4): +73 B for an alert, and a signature only on
commands.

---

## 10.16 Where this lives in the code

| What | Where |
|---|---|
| Device side: `client_hello`, `on_server_hello`, `finished`, `on_final`, `on_resync_hint`, `end_expired_chain` | [pqgrid/e2e/handshake.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/e2e/handshake.py>), `DeviceEndpoint` |
| Utility side: `on_client_hello`, `on_finished`, duplicate cache, half-open states, `install_policy`, revocation | [pqgrid/e2e/handshake.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/e2e/handshake.py>), `UtilityEndpoint` |
| The key schedule | [pqgrid/e2e/keys.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/e2e/keys.py>) |
| The hybrid KEM | [pqgrid/suite/hkem.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/suite/hkem.py>) |
| Resending identical bytes; establishment; back-off | [pqgrid/mqtt/device_node.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/mqtt/device_node.py>), `establish`, `_exchange`, `_connection_step` |
| Answering on the `down` topic; the resync hint; the flush after FIN | [pqgrid/mqtt/utility_node.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/pqgrid/mqtt/utility_node.py>), `_handshake`, `_alert_topic`, `_flush` |
| Tests | [tests/security/test_handshake.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/tests/security/test_handshake.py>), [tests/unit/test_sizes.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/tests/unit/test_sizes.py>), [tests/security/test_restart.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/tests/security/test_restart.py>), [tests/security/test_time_freshness.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/tests/security/test_time_freshness.py>), [tests/security/test_chain_expiry.py](<https://github.com/BunnySanga/pq-mqtt-smart-grid-objective1/blob/c0b168fe9e7768f39f142f37bec6067b08aed652/tests/security/test_chain_expiry.py>) |

---

## 10.17 New words in this chapter

| Word | Meaning |
|---|---|
| CH / SH / DF / FIN | Client hello / server hello / device finished / finished: the four handshake messages |
| Static key | A long-lived key pair (the device's, the utility's) |
| Ephemeral (throw-away) key | A key pair made for one handshake and then deleted |
| `ss_U`, `ss_D`, `ss_e` | The three shared secrets: to the utility's key, to the device's key, to the throw-away key |
| `K_B` | The early key from `ss_U`; seals the CH body |
| `K1` | The key from `ss_e` and `ss_U`; seals the SH inner part |
| `K_master` | The session's root key, from all three secrets with the transcript hash as salt |
| Transcript hash (`th2`) | A hash of CH and SH, exactly as sent |
| Key confirmation | A MAC proving "I hold the same new keys" (`MAC_U`, `MAC_D`, FIN) |
| Half-open handshake | The utility's state between SH and DF; one per device, expires after 60 s |
| Duplicate cache | Recent replies kept so an identical request gets an identical reply |
| Finished carries data | Queued alerts ride inside DF, so they cannot overtake it |
| Bundle | The list of envelopes inside DF (or of ACKs inside FIN) |
| Stale reply | A reply to a hello older than the attempt lifetime (120 s); refused |
| Resync hint | `0x07 ‖ sid` (17 B): "I lost your session, handshake again" |
| Chain expiry | The session's last moment: its handshake time + 7 days |
| Time floor | The last authenticated time, kept in flash so the clock never restarts before it |
| One live session per device | A new session replaces the device's old one |

---

## 10.18 Check yourself

Try to answer each one out loud before you read the answers below.

1. Why does the device need a second handshake when TLS already runs?
2. What does each side know before the handshake, and where did it get it?
3. List the fields of CH. Why is the body sealed under `K_B`?
4. Give the utility's seven checks on CH, in order.
5. List the fields of SH. Why is `ct_D` inside the seal?
6. At which step does the device learn it is talking to the real utility? And the utility to the real device?
7. Draw the key schedule. Why is the transcript hash used as the salt?
8. Why do queued alerts travel inside DF and not as normal ALERTs?
9. Why does the utility verify `MAC_D` before opening anything in the bundle?
10. What does the utility send right after FIN?
11. Why three KEMs? What happens if the utility's static private key is stolen?
12. Name the events that need a new full handshake. Does a network drop?
13. The same CH arrives twice. What does the utility do, and why?
14. A broker holds back a genuine SH for three hours and then delivers it. What happens, and why does it matter?
15. What is the resync hint, and why does the device not trust it more?
16. How does the device get the right time, and why is its own time never trusted?
17. Where do the 4,998 bytes go? What would an X25519-only handshake cost?
18. What does the handshake cost on the meter's link with MQTT and TLS, and on a 64 MHz chip?

### Answers

1. TLS ends at the broker, so its keys are known to the broker. ALERT and CONTROL need keys that only the device and
   the utility know.
2. The device: its static hybrid key pair (in flash), the utility's public key and POLICY_INFO (from its signed policy),
   its ID and class. The utility: its static key pair, the device's public key, class and status (from its registry),
   and the current policy.
3. `"CH"`, `pk_e`, `ct_U`, `n_D`, nonce, and the sealed body (ID, class, POLICY_INFO, firmware version, device time).
   Only the utility can derive `K_B`, so the broker can neither read nor change the body, above all its POLICY_INFO.
4. Device known and active; identical CH seen recently (answer from the cache); decapsulate and open (else
   authentication failed); ID equals the topic's ID; class equals the registry's; POLICY_INFO is current; device time
   noted only.
5. `"SH"`, `ct_e`, `n_U`, nonce, the sealed inner part (`ct_D`, POLICY_INFO_U, resume mode, session end, utility time),
   `MAC_U`. Inside the seal, `ct_D` is visible only to the device that made this CH, tying the device's proof to this
   handshake.
6. The device: when `MAC_U` verifies (only the real utility could open `ct_U`). The utility: when `MAC_D` verifies (only
   the real device could open `ct_D`).
7. See §10.6. The salt makes every key depend on the exact CH and SH, including both POLICY_INFOs; any change gives
   different keys.
8. MQTT orders messages only within one topic; an ALERT on its own topic could arrive before DF and find no session.
9. So that nothing from an unauthenticated device is ever processed; `MAC_D` also covers the bundle, so it cannot have
   been changed.
10. The device's queued commands, its zone keys and any still-valid demand-response events, all on its control topic.
11. One proves the utility, one proves the device, one gives forward secrecy. A stolen utility key lets the thief read
    new sessions of devices still using it, until a new policy names a new key; not past sessions and not commands.
12. First start, reboot or power cut, a new active policy, a resync hint, the 7-day session end, re-provisioning. A
    network drop alone does not.
13. It answers with the identical SH from its duplicate cache (within 120 s), so a resend or QoS 1 duplicate never
    starts a second key exchange.
14. The device refuses it as stale (its hello is older than 120 s) and builds a new CH. Otherwise the old `utility_time`
    inside it could set the device's clock back, making expired commands look fresh.
15. `0x07 ‖ sid`, sent when the utility lost the device's session. It cannot be authenticated, so it only makes the
    device do a new full (authenticated) handshake, at most once every 30 s.
16. From the authenticated `utility_time` in SH, kept as a time floor in flash. The device's own time could be wrong
    after a power cut, and an attacker could not be stopped from faking it, so nothing depends on it.
17. 4,576 B hybrid KEM objects (92%), 216 B symmetric, 112 B length fields, 85 B identity/policy/time, 9 B types. About
    550 B with X25519 alone.
18. About 5.3 KB on the meter's link (5,212 B of TLS records plus four 27-byte PUBACKs); about 5.8 M cycles, 91 ms, on
    a 64 MHz Cortex-M4; 0.275 ms on a laptop.

---

**Next: [Chapter 11, the ALERT tier](Chapter-11-ALERT-Tier.md).** How an alarm is sealed, numbered, kept in flash until
acknowledged, carried inside DF after an outage, and recognised when it arrives twice.
