# Stateful PASR implementation and operating contract

Status: implemented prototype; validation evidence is recorded in [CLAUDE.md](../CLAUDE.md).
Decision date: 3 December 2026. Scope: the MQTT-only topology, with a potentially malicious broker.

## Selected approach

Use **stateful per-device PSK authentication with a fresh hybrid exchange** for E2E recovery.
The device and utility separately use standard TLS 1.3 resumption with a fresh hybrid exchange for
their connections to the broker. These are three independent security relationships.

| Relationship | Authentication | Key establishment | Durable recovery state |
|---|---|---|---|
| Device–broker TLS | Certificate on full connection; standard TLS PSK proof on resume | X25519MLKEM768 or SecP256r1MLKEM768 | OpenSSL session credential in device flash |
| Utility–broker TLS | Certificate on full connection; standard TLS PSK proof on resume | Same hybrid TLS requirement | OpenSSL session credential in utility SQLite |
| Device–utility E2E, relayed by MQTT | Independent static X-Wing credentials on full establishment; HMAC-based PSK proof on resume | Fresh X-Wing contribution in PSK_KEM | Device credential; one current utility record per device |

TLS uses ECDSA certificates: hybrid key establishment does not make the certificate authentication
post-quantum. X-Wing is the E2E combiner and is not the TLS hybrid group.

The selected deployment policy uses `PSK_KEM`. `PSK` remains an explicitly configured comparison
profile for non-control classes; it is not an automatic downgrade or an adaptive offline-duration rule.
`NONE` remains supported for the standalone Objective 1 baseline. The library has no implicit
deployment policy: operators sign the class profiles. Mixed-mode test fixtures deliberately exercise all modes.

## Recovery decisions

| Situation | Action |
|---|---|
| TCP/TLS connection lost; E2E keys and counters remain valid in RAM | Reconnect only the affected TLS link; reuse the E2E context |
| TLS and E2E RAM lost; durable credentials remain valid | Resume the affected TLS links and run stateful E2E PSK_KEM recovery |
| Missing, expired, superseded or incompatible E2E credential | Independent full E2E authentication |
| TLS ticket rejected or cache unavailable | Full hybrid TLS at that hop; E2E recovery is decided separately |
| Device revoked | Reject full and resumed E2E authentication; remove broker authorization separately |
| Policy contents, firmware or provisioning changes | Reject the old credential; establish under the new authorized state |
| Restore fence missing or mismatched | Refuse utility authority until trusted recovery reconciles the state |
| Recorded traffic only | Cannot produce the fresh Finished proof |
| Secret PSK stolen | May impersonate that relationship; revoke and recover using independent uncompromised credentials |

MQTT Session Present describes subscriptions/queued messages, not authenticated TLS or E2E state.
The wire still uses RH, RS, DF and NT, but the v3 key schedule and handle format are incompatible with v2.

## Credential record and storage

The public handle is exactly **17 bytes**: `0x02 || random_128_bit_id`. It contains no PSK and grants
no authority without a valid binder and Finished proof. The utility stores:

- device identity and class, firmware version and permitted resume mode;
- policy ID/version plus SHA-256 of the complete canonical policy;
- provisioning generation, authentication generation and rotation generation;
- issued time, credential expiry and absolute chain expiry;
- the random handle and 32-byte derived PSK.

The new PSK is derived from the established session master secret and new random ID; it is not
transmitted in NT. NT is encrypted and authenticated under the new session.

The SQL table has one row per device, with a unique indexed handle. A rotation uses an atomic
compare-and-swap against the authenticated parent handle. RAM pending handshakes are capped at one
per device and expire; the duplicate cache is globally capped at 4,096 entries. WAL, audit logs,
commands, backups and revoked registry records are separate storage costs: O(devices) is a claim
about current resumption credentials, not the entire utility database.

The prototype protects database files with owner-only permissions. It does not encrypt the database
at rest or provide an HSM. The database contains secrets for many devices and the utility's private
keys; its compromise is a different, much larger threat than capture of one device.

## Handshake and commit order

1. RH names the handle and carries a fresh device nonce, policy information, firmware, mode,
   ephemeral X-Wing public key and binder.
2. The utility looks up the current record, checks authorization, exact policy digest, provisioning,
   firmware, expiry and mode, then verifies the binder. **It does not consume the credential.**
3. RS contributes a fresh utility nonce and hybrid ciphertext. The transcript and complete policy
   digest bind the new keys. The device checks the utility Finished proof.
4. DF proves possession of the new keys and authenticates its bundled alerts. The utility rechecks
   current policy, authorization, provisioning and expiry.
5. The utility atomically replaces the current credential, before installing the new session,
   reporting accepted alerts or sending NT. A stale concurrent parent cannot overwrite a newer credential.
6. NT delivers the replacement handle and expiry. The device stores it only after the complete
   authenticated response and acknowledgements validate.

Full authentication supersedes all earlier resumption authority for that device. A full establishment
with mode NONE invalidates an old resumption record too. Revocation prevents both paths.

The key-schedule domain is `pqgrid/v3/stateful-pasr`.
`Policy.digest()` hashes the canonical encoding, so reusing an ID/version with different content
cannot silently reuse the previous security context. The digest is included in full and resumed
transcript derivation and the resume binder.

## Lost messages and crashes

| Failure point | Recovery |
|---|---|
| RH or RS lost | Retry within the attempt window; the credential remains current |
| Device reboots before DF | Discard pending ephemeral state; make a fresh RH with the current credential |
| DF lost before utility commit | Retry identical DF while pending state exists; otherwise retry recovery |
| NT lost while duplicate cache survives | Identical DF returns identical NT, without delivering alerts twice |
| Utility committed, but NT and pending/cache state are lost | Device has a stale handle; independent full authentication recovers |
| Device receives corrupt NT | Keep its prior durable credential; do not install the replacement |
| Old DF after a later full/resumed session | Reject; cached responses cannot revive superseded authority |
| Database transaction aborts before fence advance | No credential replacement; retry or full authentication |
| Crash after external fence advance but before SQLite COMMIT | Refuse service on restart; operator reconciliation is required |

This is a deliberately simple availability tradeoff. There is no indefinite previous-credential grace
period, persistent traffic key, or distributed two-phase rotation protocol. A stale-handle event is
not proof of cloning: it can also result from a lost NT or an unauthenticated random handle.
`credential_misses` records this as a bounded recovery diagnostic, never a clone alarm. Investigate repeated
events alongside independently authenticated evidence.

## Restore fencing and deployment

`open_utility(..., fence_path="/separate-trusted-state/utility.fence")` accepts an external fence path.
Every durable transaction advances the protected external counter and fsyncs it before SQLite commits
the matching generation. Startup and subsequent authority checks require exact agreement.

The default adjacent `.fence` file makes local tests convenient. **It does not protect against restoring
the database and that file together.** Production placement must be outside the database's rollback and
backup domain, with a trusted monotonic service or equivalent operational protection. The implementation
is a single utility writer prototype, not a distributed fencing service.

Never fix a mismatch by copying the old counter back. A recovery procedure must reconcile the
authoritative current registry, revocations, keys, command history and policy. Re-enroll a new trusted
database/fence pair only after that review, invalidate resumption credentials, and require independent
device authentication. If authoritative revocation state is unavailable, do not accept restored identities.
There is deliberately no automatic “trust this backup” switch.

Opening an unfenced legacy database for the first migration assumes the operator has selected a trusted
current database. Fencing cannot retroactively detect a rollback that preceded initial enrollment.

## TLS adapter and lifecycle

The pinned backend is pyOpenSSL 26.5.1 with cryptography 51.0.0 (official wheels bundle OpenSSL 4.1.1).
This replaces the earlier 50.0.1/OpenSSL 4.0.2 build after advisory review. TLS messages, ticket authentication,
binders and Finished proofs are OpenSSL mechanisms. A small adapter isolates OpenSSL session
serialization/deserialization, using the pinned binding's private CFFI access; dependency upgrades
must rerun the real-broker tests.

Both MQTT clients use the same wrapper. It pins the offered hybrid groups, requires TLS 1.3, refuses the OpenSSL option allowing
PSK-only exchange, and checks the negotiated hybrid group before sending application data.
Hostname and configured CA verification remain required. Failed TLS setup closes the socket immediately,
and a refused MQTT CONNACK never marks either connection ready. The existing device-only certificate-date
exception remains; the utility checks certificate dates. No operational 0-RTT data is sent.

A TLS cache is bound to the CA set, client certificate, verification mode, hybrid profile, broker hostname
and port. Its local lifetime is at most 24 hours and its full-authentication age at most seven days,
checked using the connection owner's clock. The broker still enforces its own ticket lifetime and
authorization. Local client limits are not a substitute for server-side revocation or absolute-age policy.

The cache holds at most a 1,536-byte serialized TLS session and 64 bytes of framing/binding metadata.
Larger credentials are not persisted; that connection falls back to full TLS on restart.
Device flash uses two hash-matched records to fit existing pages. An interrupted update yields either a
complete credential or no usable cache. Both records receive the existing secret-scrub treatment.
TLS session credentials contain resumption secrets; they are not traffic-key/counter snapshots.
The record store serializes reads, writes, compaction and scrubbing with a shared reentrant lock. This is
required because TLS ticket capture runs on the MQTT network thread while the device application writes
alerts, credentials and firmware state.

The Python TLS allow-list contains AES-256-GCM and ChaCha20-Poly1305; it does not select exactly one
suite per class or negotiate max_fragment_length. Those constrained-MCU targets remain unimplemented.

## Lifetime policy

E2E lifetimes come from the signed class profile. Existing fixtures use 24-hour credentials and a
seven-day absolute chain cap. These remain prototype/example parameters, not validated optimums.
A resumed session inherits its chain deadline; renewal never starts a new full-authentication clock.
The utility also rechecks credential expiry at DF commit.

TLS 1.3 limits an individual ticket to seven days. That TLS rule is separate from the custom E2E
policy cap and the local TLS cache settings. Offline duration alone is never sufficient to decide eligibility.

## Device compromise and containment

A stolen device PSK does not derive another device's PSK or the utility database credentials.
Identity/topic binding prevents using it as another device. A fresh KEM gives fresh session material
but does not repair authentication after the PSK is stolen. Because the credential is symmetric,
the thief may also impersonate the utility to that device's resumed E2E connection.

A compromised device can forge its own reports, abuse its authorized MQTT access, learn its current
zone secrets and attempt denial of service. False data can have operational consequences elsewhere.
Software vulnerabilities, shared firmware flaws, shared group keys and excessive permissions can
enable lateral harm; per-device secrets do not prove network-wide isolation.

Revoke the device, disable its broker access, rotate affected group keys and remove malware.
Independent full authentication suffices only if the long-term identity and endpoint are still trusted.
If long-term private keys were stolen, reprovision independent keys. Fresh KEM alone is not compromise recovery.
The malicious broker can still suppress or delay recovery indefinitely.

## Code and validation map

| Area | Implementation | Main validation |
|---|---|---|
| Credential lookup, binding and CAS | `pqgrid/pasr/tickets.py` | `test_pasr.py`, `test_resume.py`, `test_stateful_rotation.py` |
| Handshake and duplicate handling | `pqgrid/e2e/handshake.py`, `keys.py`, `session.py` | handshake, freshness, policy race, expiry and replay tests |
| Complete policy binding | `pqgrid/policy/model.py` | same-ID/version changed-content rejection |
| SQLite and restore fencing | `pqgrid/persistence/utility_db.py` | restart, CAS, revocation, restore-generation and injected-failure tests |
| Device persistence | `pqgrid/persistence/device.py`, `tls_cache.py` | capacity, compaction, power loss and cache tests |
| Both broker-facing TLS links | `pqgrid/mqtt/tls.py`, `client.py`, both node modules | real Mosquitto cold-resumption and certificate tests |
| Dependencies | `requirements.txt`, `docker/pqgrid-tests.Dockerfile` | pinned backend tests |
| Reproducible E2E measurements | `tools/bench_objective3.py` | emits fresh labeled measurements; never overwrites reports |

The current sample wire sizes, without MQTT/TLS framing and without bundled alerts, are:

| Mode / fixture | RH | RS | DF | NT | Total |
|---|---:|---:|---:|---:|---:|
| PSK comparison: meter-0001 / smart_meter | 166 | 106 | 46 | 99 | 417 |
| Selected PSK_KEM: der-0001 / der_ctrl | 1,384 | 1,226 | 46 | 99 | 2,755 |

These are byte counts, not measured speedups. The latter fixture's full and resumed costs must be
compared using the same identity, class, transport and persistence configuration. Reconnection latency
also includes TCP, TLS, MQTT CONNECT/SUBSCRIBE, retries and utility fsyncs.

Old sealed-ticket results (761 / 3,097 bytes, earlier Docker timing and simulated network savings) remain
historical evidence only. MCU RAM, energy, endurance, outage-scale load, WAN latency and formal
security analysis remain required before production or comparative research claims.

The per-layer coverage audit and outstanding TLS/E2E comparison matrix are specified in
[Objective3-Layered-Metrics-Plan.md](../codex_research/Objective3-Layered-Metrics-Plan.md).
The [detailed execution plan](../codex_research/Objective3-Layered-Evaluation-Execution-Plan.md) supplies
ordered implementation/evaluation steps and completion gates; its new instrumentation and experiments remain pending.
TLS resumption correctness tests are not a complete TLS-only performance benchmark; connection-phase timings
include MQTT, and E2E allocation tracing does not measure the whole system's native memory.

## Migration and rollback

Upgrade device and utility together; v3 full handshakes use a new cryptographic domain.
The device discards obsolete v2 persisted credentials. The utility retires the old STEK/spent-ticket
tables, and all devices initially use independent full authentication. Keep the established identities,
signed policy, command state, outbox, FOTA state and firmware counters.

Back up and protect legacy secrets before a planned migration if operational policy requires a backup.
Dropping SQLite tables is not secure erasure of old pages, WAL or backups. Retire old copies using the
storage system's sanitization process. Do not run v2 and v3 writers against the same database.
A rollback is a deliberate migration with independently validated current authorization, not restoring
an old snapshot and its fence.

## Sources

- [RFC 9846, TLS 1.3](https://www.rfc-editor.org/rfc/rfc9846.html)
- [RFC 9325, secure TLS recommendations](https://www.rfc-editor.org/rfc/rfc9325.html)
- [RFC 10024, hybrid TLS key agreement](https://www.rfc-editor.org/rfc/rfc10024.html)
- [X-Wing draft 11](https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem-11)
- [OpenSSL session acquisition](https://docs.openssl.org/3.5/man3/SSL_get_session/)
- [OpenSSL negotiated groups, including PSK-only caveat](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/)

Standards support the components; they do not constitute a security proof of this custom E2E composition.
