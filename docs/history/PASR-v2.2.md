# Superseded v2.2 PASR design

Historical excerpt from the pre-migration master at GitHub commit 7b7acfe3cb38c35cfb4550cc67240a3e33ae40c8.
It is not the current implementation. See [current contract](../STATEFUL-PASR.md). Relative links inside the
excerpt retain their original master-document context.

# 14. PASR

## 14.1 Problem

After an outage, a reboot or a key expiry, a device would repeat the full E2E handshake:
- 5,221 B [DOCKER, v2.2 code] (v2.1: 5,212 B);
- ~5.8 M device cycles [ANALYTICAL];
- 2 round trips.

After a feeder-wide outage, **thousands of devices** do this at once. Existing PQ-MQTT work repeats the full
handshake on every reconnection (report gap 2). Standard TLS 1.3 resumption exists on the hop, but it:
- is not policy-aware;
- is not bound to firmware;
- does not check revocation;
- protects only the hop, not the E2E session.

## 14.2 Original Design

The report (§3.5) specified:
- a **broker-held** ticket key;
- `K = KDF(K_ticket, nonces)` (eq. 3.8), with no forward-secrecy option;
- "control-tier topics excluded from resumption".

That last rule cannot be implemented, because one MQTT connection carries all tiers. v2 moved the ticket
issuer to the **utility**, because a ticket resumes a session and must be issued by whoever holds that
session's secret. v2 also added a binder, single use, modes and invalidation.

## 14.3 Why Stateless Tickets

| Option | Verdict |
|---|---|
| **Stateless sealed tickets (STEK)** | **Chosen.** The utility stores only the used-ticket set, with no per-device session state. Scales, and survives utility restarts when the STEK is persisted |
| Stateful session cache at the utility | Memory grows with the fleet; lost on restart unless persisted anyway |
| Device-side resumption secret only (no ticket) | The utility would need the per-device psk: stateful again |
| TLS 1.3 resumption on the hop only | Does not cover the E2E session; not policy- or firmware-bound (still used on the hop as standard behaviour) |

**Ticket (sealed; about 250 B):**

`0x01 ‖ kid ‖ nonce(12) ‖ ChaCha20-Poly1305(STEK[kid], pt, AAD = 0x01 ‖ kid)`

where the plaintext `pt` is:

`ticket_id(16) ‖ device_id ‖ class ‖ POLICY_INFO ‖ fw_version ‖ resume_mode ‖ issued_at ‖ expires_at ‖ chain_expires_at ‖ psk(32)`

**v2.2:** `kid` is 16 bits (v2.1: 8 bits, with wrap-around after 256 rotations).

## 14.4 STEK

| Rule | Value |
|---|---|
| Rotation | Every 24 h |
| Retirement | **Automatic**, once every ticket it sealed has expired: rotation time + maximum ticket lifetime (≤ 7 days) |
| Storage | **HSM in production.** In the prototype: SQLite (§16), written before any ticket is sealed under it |
| Loss | A lost STEK invalidates every ticket in the fleet at once, so all devices do full handshakes together (tested counterfactual) |
| Theft | A stolen STEK lets an attacker mint tickets (RISK test, shown succeeding on purpose). Hence the HSM. Revocation is still checked on every resume |

## 14.5 Single-use Enforcement

**The 9 checks, in order.** Any failure means a full handshake, never a weaker session:
1. `kid` is live;
2. the ticket decrypts and authenticates;
3. device ID in the ticket = the topic's = the claimed one;
4. registered and **not revoked**;
5. the ticket and its chain are unexpired (utility clock);
6. POLICY_INFO = the **current** policy;
7. firmware version matches;
8. mode = the requested mode = the current policy's mode for the class (and PSK_KEM carries a fresh key);
9. the **binder** is valid (proves possession of the psk); **then** the ticket is unused, and it is
   consumed.

**Consumption rules**

| Rule | Why | Evidence |
|---|---|---|
| Consume **after** the binder | A stolen blob cannot burn the genuine device's ticket | P2 |
| **Persist "used", then respond** (v2.2) | A crash after RS but before persisting would otherwise forget the consumption and reopen replay | **S3/S4 [DOCKER]** |
| Duplicate RH within DUP_WINDOW gets the **identical** RS | QoS 1 duplicates | v2.1 fix |
| Device keeps and **resends the identical RH** (+ its ephemeral key for PSK_KEM) until RS or a timeout | A *rebuilt* RH after the first was processed gets "ticket already used", then a full handshake | **S5 [DOCKER]** |
| Used records expire with the ticket | Bounded storage | — |

## 14.6 Ticket Binding

| A ticket is bound to | Invalidated when |
|---|---|
| Device (checks 3, 4) | Revocation |
| POLICY_INFO (check 6) | A new policy is activated |
| Firmware version (check 7) | New firmware is committed |
| Resume mode (check 8) | The policy mode changes |
| STEK kid (check 1) | The STEK retires |
| Expiry and chain expiry (check 5) | Ticket lifetime; chain age ≤ 7 days forces a full handshake |

**Modes and the invariant:**
- PSK is cheapest, with no forward secrecy.
- PSK_KEM adds a fresh hybrid KEM, so it has forward secrecy.
- **Classes that receive unicast control resume only with PSK_KEM, or not at all** (validator; A13).

There is **no 0-RTT data**: a resume carries data only after both key confirmations (v2.2: data rides
*inside* DF, after MAC_D is verified), so resumption can never replay a command.

## 14.7 Persistence

**Utility (SQLite WAL, `synchronous = FULL`):**
- `used_tickets(ticket_id PK, expires_at)`, pruned by expiry;
- `stek(kid PK, key, created_at, retire_at)`, or an HSM.

**Device (flash record store, §16):** the ticket, its psk, the expiry and the mode. Written on NT. It is
single-use, so it is cleared from RAM on RS and replaced on NT.

**v2.1 → v2.2** [DOCKER S3, S4]:
- v2.1 wrote JSON files with `open(path, "w")` (truncate, then write, with no fsync), and rewrote the
  **whole used set on every resume**.
- A torn write stopped the utility restarting.
- At 100,000 outstanding tickets each rewrite was 4.8 MB and 41.9 ms (in the container), i.e. ~480 GB/day
  if each device resumes daily.
- SQLite with an index keyed by ticket makes it **one small insert per resume**.

## 14.8 Reconnection Measurements

**Compute and bytes** (laptop container). Compute: [DOCKER, v2.1 bench]. Bytes: [DOCKER, v2.2 code]:

| Mode | Device | Utility | Bytes | vs full |
|---|---|---|---|---|
| Full handshake | 0.278 ms | 0.229 ms | 5,221 | — |
| PSK | 0.021 ms | 0.030 ms | 761 | −92% / −87% / −85% |
| PSK+KEM | 0.144 ms | 0.103 ms | 3,097 | −47% / −54% / −41% |

**Time to the first protected message over modelled links** [SIM T6]. One-way delay plus serialisation plus
the TCP handshake RTT; the proxy terminates TCP; no radio scheduling or loss; parameters **assumed**. n = 3,
and n = 1 for the poor link.

| Scenario | LTE-M-like (0.2 s, 200 kbit/s) | NB-IoT-good (1 s, 20 kbit/s) | NB-IoT-poor (4 s, 2 kbit/s) | Bytes |
|---|---|---|---|---|
| A · cold: full TLS + SUBSCRIBE + full E2E | 1.72 s | 10.77 s | 71.2 s | 11,870 |
| B · reboot (v2.1): full TLS + SUBSCRIBE + PSK | 1.53 s | 8.98 s | 53.4 s | 7,414 |
| C · wake (v2.1): TLS resumed + SUBSCRIBE + PSK | 1.46 s | 8.25 s | 46.1 s | 5,590 |
| C′ · wake (v2.1): TLS resumed + SUBSCRIBE + PSK+KEM | 1.55 s | 9.18 s | 55.5 s | 7,933 |
| **D · v2.2**: TLS resumed + persistent session + 1-RTT PSK | **1.02 s** | **6.02 s** | **35.9 s** | 5,866 (includes the first alert and its ACK) |
| E · floor: telemetry-only wake | 1.00 s | 5.84 s | 34.2 s | 4,579 |

**Reading:**
- PASR cuts bytes 37–53% and device public-key work to zero (PSK).
- On high-latency links, **time** falls only 17–23% (B/C vs A), because round trips dominate: both full and
  resumed E2E take 2 of them.
- v2.2's D removes two round trips: −27% (NB-IoT-good) and −22% (poor) against C, and −44% / −50% against a
  cold start.
- D lands within 3–5% of the floor E.

## 14.9 Why the Original "60–70%" Claim Was Removed

The report (§4.2.3) *expected* "reconnection latency reduced by 60–70%". The evidence says:

1. On the laptop, **compute** fell 92% and **bytes** 85% (PSK). Those are real, but they are not latency.
2. On simulated NB-IoT, **latency** fell only **17–23%** from PASR alone, because latency is dominated by
   round trips, which PASR does not remove.
3. With v2.2's persistent session and 1-RTT resume, latency fell **44–50%** against a cold start. That is
   still below 60–70%, and it depends on assumed link parameters.

So no single latency percentage is claimed. The project reports **measured** E2/E4/T6 values, each with its
environment label and link parameters (§26).

## 14.10 Persistent MQTT + 1-RTT Resume

The three v2.2 mechanisms, measured together as scenario D:
1. **Persistent MQTT session** (`clean_start = false`, Session Expiry per class): no SUBSCRIBE per wake; the
   broker queues commands for sleeping devices (§10.4).
2. **1-RTT resume:** DF carries the first envelopes (§9.4).
3. **Pipelining** CONNECT and the first publish (telemetry-only wakes).

**Status:** (1) and (3) are standard MQTT behaviour, used in T6. (2) was simulated **size-equivalently** in T6
(it measures link time, not the protocol code). (2) is implemented in `pqgrid` and tested functionally in process
and over the broker [SIM, DOCKER] (§9.4); its **latency** on the protocol code over real or modelled links has not
been measured. (3) is not implemented in the Python prototype (a prototype choice; paho 2.1 could do it, §25 L17).

## 14.11 Trade-offs

| Choice | Gain | Cost / risk |
|---|---|---|
| PSK mode | −92% compute, −85% bytes | No forward secrecy within a chain; capped at 7 days; forbidden for unicast-control classes |
| PSK_KEM mode | Forward secrecy per resume | 3,097 B and 2.6 M device cycles |
| Stateless tickets | Scales; survives restarts | STEK theft → ticket minting (HSM) |
| Single use | Clone detection ("already used" alarm) | A rebuilt RH after a crash costs a full handshake |
| Persist before respond | No replay after a crash | ~ms fsync per resume at the utility |
| Persistent MQTT sessions | −1 RTT per wake; command queuing | Broker per-device state; queue limits |
| Finished carries data | −1 RTT | A lost DF means resent alerts (the outbox covers it) |

---

